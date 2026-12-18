/**
 * URL-level evaluation: every dataset row becomes a URL string (never fetched),
 * analysed by the real engine under configurations C0–C3 (see engine-setup.mjs).
 *
 * Slices of the Taiwanese scam lists (temporal split of the domain model, read from
 * evaluation/results/domain-model-metrics.json):
 *   all            every analysable row
 *   before_test    listed before the model's test start date
 *   test_period    listed on/after the test start date
 *   test_new       test_period and ml_split = test: the registrable domain was first
 *                  listed (in any of the three lists) in the test period, so neither
 *                  the model nor a list frozen at the training cutoff knew it
 *   headline       test_new and eval_split = test (the reported number; dev may tune)
 *   test_new_dev   test_new and eval_split = dev
 *   test_relisted  test_period but first listed earlier (or excluded from the model
 *                  as a popular abused platform)
 *   eval_test / eval_dev, and headline_cat:<category> / headline_month:<YYYY-MM>
 * Global phishing feeds have no temporal relation to the model: all / eval_test /
 * eval_dev. Benign sets: all / eval_test / eval_dev (+ source:<list> for tw_sites).
 */
import { BLOCKLIST_SOURCES, sourcesOf, urlForRow } from './datasets.mjs';
import { blocklistAsOf, buildListingIndex, countPrefixCollisions, localBlocklistContext } from './blocklist-sim.mjs';
import { engineFor } from './engine-setup.mjs';
import { analyzeTimed, createAccumulator, EVAL_NOW } from './evaluator.mjs';

const DAY_MS = 86_400_000;

/**
 * Slice keys of one row.
 * @param {Record<string, string>} row
 * @param {import('./datasets.mjs').DatasetDef} def
 * @param {{testStart: string}} temporal
 */
export function sliceKeysOf(row, def, temporal) {
  const keys = [row.eval_split === 'test' ? 'eval_test' : 'eval_dev'];
  if (def.kind === 'benign') {
    if (def.name === 'tw_sites') for (const source of sourcesOf(row)) keys.push(`source:${source}`);
    return keys;
  }
  if (def.group !== 'taiwan') return keys;
  const listed = String(row.listed_date ?? '');
  if (listed === '' || listed < temporal.testStart) {
    keys.push('before_test');
    return keys;
  }
  keys.push('test_period');
  if (row.ml_split === 'test') {
    keys.push('test_new');
    if (row.eval_split === 'test') {
      keys.push('headline', `headline_month:${listed.slice(0, 7)}`);
      if (row.category) keys.push(`headline_cat:${row.category}`);
    } else {
      keys.push('test_new_dev');
    }
  } else {
    keys.push('test_relisted');
  }
  return keys;
}

/**
 * Simulated reputation for configuration C3 (MODA rows only): the RDAP creation date
 * is the dataset's 詐騙網站創建日期 and the clock is the 接獲通報日期, i.e. the age the
 * backend would have reported when the site was reported. Not a live RDAP query.
 * @param {Record<string, string>} row
 * @returns {{reputation: object, now: number, ageDays: number}|null}
 */
export function simulatedReputation(row) {
  const created = String(row.created_date ?? '');
  const listed = String(row.listed_date ?? '');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(created) || !/^\d{4}-\d{2}-\d{2}$/.test(listed) || !row.domain) return null;
  const createdMs = Date.parse(`${created}T00:00:00Z`);
  const listedMs = Date.parse(`${listed}T00:00:00Z`);
  if (!Number.isFinite(createdMs) || !Number.isFinite(listedMs)) return null;
  const ageDays = Math.floor((listedMs - createdMs) / DAY_MS);
  return {
    ageDays,
    now: listedMs,
    reputation: {
      domain: row.domain,
      rdap: { status: 'ok', created: `${created}T00:00:00Z`, age_days: Math.max(0, ageDays), registrar: null, statuses: [], source: null },
      safe_browsing: { status: 'disabled', threats: [] },
      blocklist: { status: 'unavailable', listed: false, sources: [] },
      cached: false,
      checked_at: `${listed}T00:00:00Z`,
    },
  };
}

/** Simulated domain-age buckets, in display order (see ageBucket). */
export const AGE_BUCKET_ORDER = Object.freeze(['negative', '<30d', '30-89d', '90-179d', '180-364d', '1-2y', '>=2y']);

function ageBucket(days) {
  if (days < 0) return 'negative';
  if (days < 30) return '<30d';
  if (days < 90) return '30-89d';
  if (days < 180) return '90-179d';
  if (days < 365) return '180-364d';
  if (days < 730) return '1-2y';
  return '>=2y';
}

/**
 * Evaluates one loaded dataset under one configuration.
 * @param {object} args
 * @param {{def: object, rows: Array<Record<string, string>>}} args.dataset
 * @param {object} args.engine
 * @param {import('./engine-setup.mjs').EvalConfig} args.config
 * @param {Map<string, string[]>|null} args.blocklist
 * @param {object} args.temporal
 * @param {number} [args.topN]
 */
export function evaluateDataset({ dataset, engine, config, blocklist, temporal, topN = 20 }) {
  const { def, rows } = dataset;
  const sampleSlice = def.group === 'taiwan' ? 'headline' : def.kind === 'scam' ? 'eval_test' : 'all';
  const acc = createAccumulator({ kind: def.kind, topN, sampleN: 20, sampleSlice });
  const simulation = { rows: 0, withAge: 0, rejected: 0, ageBuckets: {} };
  for (const row of rows) {
    const url = urlForRow(row);
    if (url === null) {
      acc.skip('no_url');
      continue;
    }
    const host = engine.parseHost(url);
    const context = { now: EVAL_NOW };
    if (config.blocklist && !host.skip) context.localBlocklist = localBlocklistContext(blocklist, host.registrableDomain);
    let reputation = null;
    if (config.age) {
      simulation.rows += 1;
      const sim = simulatedReputation(row);
      if (sim !== null) {
        reputation = sim.reputation;
        context.now = sim.now;
        simulation.withAge += 1;
        const bucket = ageBucket(sim.ageDays);
        simulation.ageBuckets[bucket] = (simulation.ageBuckets[bucket] ?? 0) + 1;
      }
    }
    const result = analyzeTimed(engine, { url, reputation, context }, acc);
    if (result === null) continue;
    if (reputation !== null && !result.verdict.usedReputation) simulation.rejected += 1;
    acc.add(result.verdict, sliceKeysOf(row, def, temporal), result.latencyMs, {
      key: row.domain || row.host,
      label: { category: row.category || null, listedDate: row.listed_date || null, source: row.source || null },
    });
  }
  return { ...acc.toJSON(), ...(config.age ? { ageSimulation: simulation } : {}) };
}

/**
 * Builds the blocklists used by C2/C3 and their descriptions.
 * @param {Record<string, Array<Record<string, string>>>} rowsBySource
 * @param {object} temporal
 * @param {Array<{def: object, rows: Array<Record<string, string>>}>} loaded
 */
export function prepareBlocklists(rowsBySource, temporal, loaded) {
  const index = buildListingIndex(rowsBySource);
  const atCutoff = blocklistAsOf(index, temporal.cutoff);
  const atTestStart = blocklistAsOf(index, temporal.testStart);
  const full = blocklistAsOf(index, null);
  const bySource = Object.fromEntries(BLOCKLIST_SOURCES.map((s) => [s, [...atCutoff.values()].filter((sources) => sources.includes(s)).length]));
  const relisted = {};
  const collisions = {};
  for (const { def, rows } of loaded) {
    if (def.group === 'taiwan') {
      const inTest = rows.filter((row) => row.listed_date >= temporal.testStart);
      relisted[def.name] = {
        testPeriodRows: inTest.length,
        inListAtCutoff: inTest.filter((row) => atCutoff.has(row.domain)).length,
        inListAtTestStart: inTest.filter((row) => atTestStart.has(row.domain)).length,
        headlineInListAtCutoff: inTest.filter((row) => row.ml_split === 'test' && row.eval_split === 'test' && atCutoff.has(row.domain)).length,
      };
    }
    if (def.kind === 'benign') {
      const domains = rows.map((row) => row.domain).filter(Boolean);
      collisions[def.name] = { listedAtCutoff: domains.filter((d) => atCutoff.has(d)).length, prefixCollisions: countPrefixCollisions(atCutoff, domains) };
    }
  }
  return {
    atCutoff,
    full,
    meta: {
      cutoffExclusive: temporal.cutoff,
      testStart: temporal.testStart,
      domainsAtCutoff: atCutoff.size,
      domainsAtCutoffBySource: bySource,
      domainsFullList: full.size,
      testPeriodRowsAlreadyListed: relisted,
      benignOverlap: collisions,
      note: '只用截止日（不含）前列管的 165／數位部網域；測試期才首次列管的網域依定義不在清單內。後端實際只同步最近 12 個月的列管資料，模擬未套用此視窗。',
    },
  };
}

/**
 * Runs every dataset under every requested configuration.
 * @param {object} args
 * @param {Array<{def: object, rows: Array<Record<string, string>>, missing: boolean}>} args.loaded
 * @param {{withoutModel: object, withModel: object}} args.engines
 * @param {Array<import('./engine-setup.mjs').EvalConfig>} args.configs
 * @param {object} args.temporal
 * @param {(msg: string) => void} [args.log]
 */
export function runUrlEvaluation({ loaded, engines, configs, temporal, log = () => {} }) {
  const present = loaded.filter((d) => !d.missing);
  const rowsBySource = Object.fromEntries(present.filter((d) => BLOCKLIST_SOURCES.includes(d.def.name)).map((d) => [d.def.name, d.rows]));
  const lists = prepareBlocklists(rowsBySource, temporal, present);
  const results = {};
  for (const config of configs) {
    const engine = engineFor(config, engines);
    const datasets = {};
    for (const dataset of present) {
      if (config.age && !dataset.rows.some((row) => row.created_date)) continue; // C3: MODA rows only
      const started = Date.now();
      datasets[dataset.def.name] = evaluateDataset({ dataset, engine, config, blocklist: config.blocklist ? lists.atCutoff : null, temporal });
      log(`  ${config.id} ${dataset.def.name}: ${dataset.rows.length} rows in ${((Date.now() - started) / 1000).toFixed(1)} s`);
    }
    results[config.id] = { datasets, ...(config.blocklist ? { blocklist: lists.meta } : {}) };
    if (config.id === 'C2') {
      // Circular reference: the complete current list contains every listed domain.
      const full = {};
      for (const dataset of present.filter((d) => d.def.group === 'taiwan')) {
        full[dataset.def.name] = evaluateDataset({ dataset, engine, config, blocklist: lists.full, temporal });
      }
      results[config.id].fullListReference = full;
    }
  }
  return results;
}
