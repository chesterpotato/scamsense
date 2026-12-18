/**
 * Page-level evaluation (URL + PageSignals) with configuration C1 (rules + domain
 * model; no 165 list, no reputation), for
 *   - the synthetic test set (evaluation/data/synthetic/*.jsonl), and
 *   - the crawled benign homepages (evaluation/data/cache/crawl/*.jsonl).
 * Each set is also evaluated URL-only (same URLs, no signals) so that the report can
 * separate what the page rules add.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { failedOnLocalNetwork } from './crawler.mjs';
import { sourcesOf } from './datasets.mjs';
import { analyzeTimed, createAccumulator, EVAL_NOW } from './evaluator.mjs';

/**
 * Reads a JSONL file. Blank lines are ignored; a malformed line throws (with its number).
 * @param {string} file
 * @returns {object[]}
 */
export function readJsonl(file) {
  const rows = [];
  readFileSync(file, 'utf8').split('\n').forEach((line, index) => {
    if (line.trim() === '') return;
    try {
      rows.push(JSON.parse(line));
    } catch (error) {
      throw new Error(`${file}:${index + 1}: invalid JSON (${error.message})`);
    }
  });
  return rows;
}

/** Look-alike host variants that make up the synthetic headline number. */
export const SYNTHETIC_LOOKALIKE_VARIANTS = Object.freeze(['typo', 'homoglyph', 'combo', 'subdomain', 'tld_swap', 'free_hosting']);

function syntheticSlices(row) {
  const keys = [`template:${row.template}`, `variant:${row.variant}`];
  if (row.label === 'scam') {
    keys.push(SYNTHETIC_LOOKALIKE_VARIANTS.includes(row.variant) ? 'lookalike' : 'unbranded');
    if (SYNTHETIC_LOOKALIKE_VARIANTS.includes(row.variant)) keys.push(`lookalike_template:${row.template}`);
  } else {
    keys.push(`group:${row.group}`);
  }
  return keys;
}

function evaluateRows(engine, rows, { kind, withSignals, sliceKeys, keyOf, labelOf, urlOf = (row) => row.url, sampleSlice = 'all' }) {
  const acc = createAccumulator({ kind, topN: 20, sampleN: 20, sampleSlice });
  for (const row of rows) {
    const url = urlOf(row);
    if (typeof url !== 'string') {
      acc.skip('no_url');
      continue;
    }
    const result = analyzeTimed(engine, { url, signals: withSignals ? row.signals : null, context: { now: EVAL_NOW } }, acc);
    if (result === null) continue;
    acc.add(result.verdict, sliceKeys(row), result.latencyMs, { key: keyOf(row), label: labelOf(row) });
  }
  return acc.toJSON();
}

/**
 * Evaluates the synthetic set.
 * @param {object} engine  C1 engine (with the domain model)
 * @param {{scam: object[], benign: object[], manifest?: object}} set
 */
export function evaluateSynthetic(engine, set) {
  const common = { sliceKeys: syntheticSlices, keyOf: (row) => row.id, labelOf: (row) => ({ template: row.template, variant: row.variant, brand: row.brand, group: row.group }) };
  return {
    counts: { scam: set.scam.length, benign: set.benign.length },
    manifest: set.manifest ? { seed: set.manifest.seed, generator: set.manifest.generator, counts: set.manifest.counts, skipped: set.manifest.skipped?.length ?? 0 } : null,
    page: {
      scam: evaluateRows(engine, set.scam, { ...common, kind: 'scam', withSignals: true, sampleSlice: 'lookalike' }),
      benign: evaluateRows(engine, set.benign, { ...common, kind: 'benign', withSignals: true }),
    },
    urlOnly: {
      scam: evaluateRows(engine, set.scam, { ...common, kind: 'scam', withSignals: false, sampleSlice: 'lookalike' }),
      benign: evaluateRows(engine, set.benign, { ...common, kind: 'benign', withSignals: false }),
    },
  };
}

/** Loads the synthetic set, or null when it has not been built. */
export function loadSynthetic(dir) {
  const scamFile = path.join(dir, 'scam.jsonl');
  const benignFile = path.join(dir, 'benign.jsonl');
  if (!existsSync(scamFile) || !existsSync(benignFile)) return null;
  const manifestFile = path.join(dir, 'manifest.json');
  return {
    scam: readJsonl(scamFile),
    benign: readJsonl(benignFile),
    manifest: existsSync(manifestFile) ? JSON.parse(readFileSync(manifestFile, 'utf8')) : null,
  };
}

/** Crawl records of every <dataset>.jsonl in `dir`, or null when there are none. */
export function loadCrawl(dir) {
  if (!existsSync(dir)) return null;
  const files = readdirSync(dir).filter((name) => name.endsWith('.jsonl')).sort();
  if (files.length === 0) return null;
  const records = [];
  let recrawled = 0;
  for (const name of files) {
    // Keep the last record per (dataset, domain): a resumed or retried crawl repeats a site.
    const byDomain = new Map();
    const lines = readJsonl(path.join(dir, name));
    for (const record of lines) byDomain.set(record.domain, { ...record, dataset: record.dataset ?? name.replace(/\.jsonl$/, '') });
    const counts = new Map();
    for (const record of lines) counts.set(record.domain, (counts.get(record.domain) ?? 0) + 1);
    recrawled += [...counts.values()].filter((count) => count > 1).length;
    records.push(...[...byDomain.values()].sort((a, b) => (a.domain < b.domain ? -1 : 1)));
  }
  const progressFile = path.join(dir, 'progress.json');
  return { records, files, recrawled, progress: existsSync(progressFile) ? JSON.parse(readFileSync(progressFile, 'utf8')) : null };
}

function pageUrlOf(record) {
  for (const candidate of [record.finalUrl, record.url]) {
    if (typeof candidate !== 'string') continue;
    try {
      const { protocol } = new URL(candidate);
      if (protocol === 'http:' || protocol === 'https:') return candidate;
    } catch {
      // try the next one
    }
  }
  return null;
}

/**
 * Evaluates crawled benign homepages.
 * @param {object} engine  C1 engine
 * @param {{records: object[], progress: object|null}} crawl
 * @param {Map<string, object>} [rowsByKey]  `${dataset}\t${domain}` -> dataset row (for tw_sites sources)
 */
export function evaluateCrawl(engine, crawl, rowsByKey = new Map()) {
  const collected = crawl.records.filter((r) => r.signals !== null && r.signals !== undefined && pageUrlOf(r) !== null);
  const failures = {};
  for (const record of crawl.records) {
    if (record.signals === null || record.signals === undefined) failures[record.errorKind ?? 'other'] = (failures[record.errorKind ?? 'other'] ?? 0) + 1;
  }
  const sliceKeys = (record) => {
    const keys = [`dataset:${record.dataset}`];
    const status = Number(record.status);
    keys.push(Number.isFinite(status) && status >= 200 && status < 300 ? 'status_2xx' : 'status_other');
    if (record.timedOut) keys.push('timed_out');
    const row = rowsByKey.get(`${record.dataset}\t${record.domain}`);
    if (record.dataset === 'tw_sites' && row) for (const source of sourcesOf(row)) keys.push(`source:${source}`);
    return keys;
  };
  const common = {
    kind: 'benign',
    sliceKeys,
    keyOf: (record) => `${record.dataset}:${record.domain}`,
    labelOf: (record) => ({ dataset: record.dataset, domain: record.domain, finalUrl: record.finalUrl, status: record.status }),
    urlOf: pageUrlOf,
  };
  const offDomain = collected.filter((r) => {
    try {
      const host = new URL(pageUrlOf(r)).hostname;
      return host !== r.domain && !host.endsWith(`.${r.domain}`);
    } catch {
      return false;
    }
  }).length;
  const byDataset = {};
  for (const record of crawl.records) {
    const d = (byDataset[record.dataset] ??= { attempted: 0, collected: 0 });
    d.attempted += 1;
    if (record.signals) d.collected += 1;
  }
  return {
    crawl: {
      attempted: crawl.records.length,
      collected: collected.length,
      failures,
      byDataset,
      redirectedToOtherSite: offDomain,
      timedOutButCollected: collected.filter((r) => r.timedOut).length,
      excludedAsListed: crawl.progress?.excluded ?? null,
      // Requests to scam-list hosts aborted by the crawler (null: crawl made before the guard).
      blockedListedRequests: crawl.records.some((r) => 'blockedRequests' in r) ? crawl.records.reduce((sum, r) => sum + (r.blockedRequests ?? 0), 0) : null,
      sitesWithBlockedRequests: crawl.records.some((r) => 'blockedRequests' in r) ? crawl.records.filter((r) => (r.blockedRequests ?? 0) > 0).length : null,
      // Sites whose last record failed because the crawling machine was offline.
      localNetworkFailures: crawl.records.filter(failedOnLocalNetwork).length,
      // Sites with more than one record (resumed / retried crawl): only the last one counts.
      recrawledSites: crawl.recrawled ?? 0,
      finished: crawl.progress?.finished ?? null,
    },
    page: evaluateRows(engine, collected, { ...common, withSignals: true }),
    urlOnly: evaluateRows(engine, collected, { ...common, withSignals: false }),
  };
}
