#!/usr/bin/env node
/**
 * ScamSense evaluation runner (design spec §7).
 *
 * Runs the REAL engine (extension/src/core/engine.js) with the data files shipped in
 * extension/data on three kinds of input:
 *
 *   url        every row of the normalised datasets as a URL string (never fetched)
 *              under configurations C0–C3 (see lib/engine-setup.mjs)
 *   synthetic  the synthetic look-alike pages (URL + PageSignals), configuration C1
 *   pages      the crawled benign homepages (URL + PageSignals), configuration C1
 *
 * and writes evaluation/results/eval-<config>.json, eval-synthetic.json,
 * eval-pages.json and the zh-TW report evaluation/results/summary.md (rebuilt from
 * every result file present, so `--pages` alone refreshes only that part).
 *
 * Usage:
 *   node evaluation/run-eval.mjs [--only url,synthetic,pages] [--url] [--synthetic] [--pages]
 *        [--configs C0,C1,C2,C3] [--datasets-dir DIR] [--results-dir DIR]
 *        [--synthetic-dir DIR] [--crawl-dir DIR] [--limit N] [--summary-only]
 *
 * Optional datasets (openphish.csv is git-ignored) are skipped with a message.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { containsPrefix, domainPrefix } from '../extension/src/background/blocklist.js';
import { blocklistAsOf, buildListingIndex, prefix32 } from './lib/blocklist-sim.mjs';
import { BLOCKLIST_SOURCES, DATASETS, loadDataset, urlForRow } from './lib/datasets.mjs';
import { CONFIGS, createEngines, ENGINE_VERSION, loadEngineData, loadTemporalSplit } from './lib/engine-setup.mjs';
import { EVAL_NOW, warmUp } from './lib/evaluator.mjs';
import { evaluateCrawl, evaluateSynthetic, loadCrawl, loadSynthetic } from './lib/page-eval.mjs';
import { CRAWL_DIR, DATASETS_DIR, MODEL_METRICS_PATH, repoRelative, RESULTS_DIR, SYNTHETIC_DIR } from './lib/paths.mjs';
import { summarizeLatency } from './lib/stats.mjs';
import { buildSummary } from './lib/summary.mjs';
import { runUrlEvaluation } from './lib/url-eval.mjs';

export const PARTS = Object.freeze(['url', 'synthetic', 'pages']);
export const SYNTHETIC_FILE = 'eval-synthetic.json';
export const PAGES_FILE = 'eval-pages.json';
export const SUMMARY_FILE = 'summary.md';
const FORMAT = 'scamsense-eval';

function environment() {
  return { node: process.version, platform: `${process.platform}-${process.arch}` };
}

function writeJson(file, value) {
  writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
}

function readJsonIfExists(file) {
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
}

function datasetInfo(loaded) {
  return Object.fromEntries(
    loaded.map((d) => [
      d.def.name,
      {
        label: d.def.label,
        file: repoRelative(d.path),
        sha256: d.sha256,
        rows: d.rows.length,
        missing: d.missing,
        ...(d.def.note ? { note: d.def.note } : {}),
      },
    ]),
  );
}

/**
 * Local-blocklist lookup latency with the extension's own functions (SHA-256 prefix
 * + binary search over the sorted prefix array), on listed and benign domains.
 * @param {Map<string, string[]>} list
 * @param {string[]} probes
 */
export async function measureBlocklistLookup(list, probes) {
  const prefixes = Uint32Array.from(new Set([...list.keys()].map(prefix32))).sort();
  const { subtle } = globalThis.crypto;
  for (const domain of probes.slice(0, 500)) containsPrefix(prefixes, await domainPrefix(domain, subtle));
  const times = [];
  let hits = 0;
  for (const domain of probes) {
    const started = performance.now();
    if (containsPrefix(prefixes, await domainPrefix(domain, subtle))) hits += 1;
    times.push(performance.now() - started);
  }
  return { prefixes: prefixes.length, probes: probes.length, hits, blocklistLookupMs: summarizeLatency(times) };
}

function everyNth(items, count) {
  if (items.length <= count) return items;
  const step = items.length / count;
  return Array.from({ length: count }, (_, i) => items[Math.floor(i * step)]);
}

async function runUrlPart({ engines, temporal, configs, datasetsDir, resultsDir, limit, log }) {
  const loaded = DATASETS.map((def) => {
    const d = loadDataset(def, { datasetsDir });
    return limit === null ? d : { ...d, rows: d.rows.slice(0, limit) };
  });
  const missingDatasets = loaded.filter((d) => d.missing).map((d) => ({ name: d.def.name, hint: d.def.missingHint ?? null }));
  for (const m of missingDatasets) log(`略過選用資料集 ${m.name}：${m.hint ?? '檔案不存在'}`);
  const present = loaded.filter((d) => !d.missing);

  // JIT warm-up so that latencies describe steady-state analysis.
  const sampleUrls = present.flatMap((d) => everyNth(d.rows, 500)).map(urlForRow).filter(Boolean);
  warmUp(engines.withoutModel, sampleUrls);
  warmUp(engines.withModel, sampleUrls);

  const results = runUrlEvaluation({ loaded, engines, configs, temporal, log });

  let lookup = null;
  if (results.C2) {
    const rowsBySource = Object.fromEntries(present.filter((d) => BLOCKLIST_SOURCES.includes(d.def.name)).map((d) => [d.def.name, d.rows]));
    const full = blocklistAsOf(buildListingIndex(rowsBySource), null);
    const benignDomains = present.filter((d) => d.def.kind === 'benign').flatMap((d) => d.rows.map((r) => r.domain)).filter(Boolean);
    const probes = [...everyNth([...full.keys()].sort(), 2500), ...everyNth(benignDomains, 2500)];
    lookup = await measureBlocklistLookup(full, probes);
    log(`  本機清單查詢：${lookup.prefixes} 個前綴、${lookup.probes} 次查詢，p95 ${lookup.blocklistLookupMs.p95} ms`);
  }

  const info = datasetInfo(loaded);
  for (const config of configs) {
    const engine = config.model ? engines.withModel : engines.withoutModel;
    const file = path.join(resultsDir, config.file);
    writeJson(file, {
      format: FORMAT,
      formatVersion: 1,
      config,
      engineVersion: ENGINE_VERSION,
      dataVersions: engine.dataVersions,
      environment: environment(),
      evalClock: new Date(EVAL_NOW).toISOString(),
      temporal,
      datasetInfo: info,
      missingDatasets,
      ...results[config.id],
      ...(config.id === 'C2' && lookup ? { blocklistLookup: lookup } : {}),
    });
    log(`已寫入 ${repoRelative(file)}`);
  }
}

function runSyntheticPart({ engines, syntheticDir, resultsDir, log }) {
  const set = loadSynthetic(syntheticDir);
  if (set === null) {
    log(`找不到合成測試集（${syntheticDir}）：請先執行 node evaluation/build-synthetic.mjs`);
    return;
  }
  warmUp(engines.withModel, set.scam.slice(0, 200).map((r) => r.url));
  const result = evaluateSynthetic(engines.withModel, set);
  const file = path.join(resultsDir, SYNTHETIC_FILE);
  writeJson(file, { format: FORMAT, formatVersion: 1, config: CONFIGS.find((c) => c.id === 'C1'), engineVersion: ENGINE_VERSION, dataVersions: engines.withModel.dataVersions, environment: environment(), ...result });
  log(`已寫入 ${repoRelative(file)}（詐騙頁 ${set.scam.length}、正常頁 ${set.benign.length}）`);
}

function runPagesPart({ engines, crawlDir, datasetsDir, resultsDir, log }) {
  const crawl = loadCrawl(crawlDir);
  if (crawl === null) {
    log(`找不到爬取結果（${crawlDir}）：請先執行 node evaluation/crawl.mjs`);
    return;
  }
  if (crawl.progress && crawl.progress.finished === false) log('注意：爬取尚未完成（progress.json 的 finished=false），結果只含已完成的網站。');
  const rowsByKey = new Map();
  for (const def of DATASETS.filter((d) => d.kind === 'benign')) {
    const loaded = loadDataset({ ...def, optional: true }, { datasetsDir });
    for (const row of loaded.rows) rowsByKey.set(`${def.name}\t${row.domain}`, row);
  }
  const result = evaluateCrawl(engines.withModel, crawl, rowsByKey);
  const file = path.join(resultsDir, PAGES_FILE);
  writeJson(file, { format: FORMAT, formatVersion: 1, config: CONFIGS.find((c) => c.id === 'C1'), engineVersion: ENGINE_VERSION, dataVersions: engines.withModel.dataVersions, environment: environment(), ...result });
  log(`已寫入 ${repoRelative(file)}（${result.crawl.collected}／${result.crawl.attempted} 個首頁）`);
}

/** Rebuilds summary.md from the result files in `resultsDir`. */
export function writeSummary(resultsDir) {
  const urlResults = {};
  let meta = null;
  for (const config of CONFIGS) {
    const result = readJsonIfExists(path.join(resultsDir, config.file));
    if (result === null) continue;
    urlResults[config.id] = result;
    if (meta === null || config.id === 'C1') {
      meta = {
        engineVersion: result.engineVersion,
        dataVersions: result.dataVersions,
        environment: result.environment,
        temporal: result.temporal,
        datasets: result.datasetInfo,
        missingDatasets: result.missingDatasets,
      };
    }
  }
  const synthetic = readJsonIfExists(path.join(resultsDir, SYNTHETIC_FILE));
  const pages = readJsonIfExists(path.join(resultsDir, PAGES_FILE));
  const c2 = urlResults.C2;
  const summary = buildSummary({
    urlResults,
    synthetic,
    pages,
    latency: c2?.blocklistLookup ?? null,
    meta: { ...(meta ?? {}), configs: CONFIGS },
  });
  const file = path.join(resultsDir, SUMMARY_FILE);
  writeFileSync(file, summary, 'utf8');
  return file;
}

function parseParts(values) {
  const parts = new Set();
  if (values.only) {
    for (const part of values.only.split(',').map((s) => s.trim()).filter(Boolean)) {
      if (!PARTS.includes(part)) throw new Error(`--only：未知的部分 ${part}（可用 ${PARTS.join(', ')}）`);
      parts.add(part);
    }
  }
  for (const part of PARTS) if (values[part]) parts.add(part);
  return parts.size === 0 ? new Set(PARTS) : parts;
}

/**
 * CLI entry point (exported for tests).
 * @param {string[]} argv
 * @param {{log?: (msg: string) => void}} [io]
 */
export async function main(argv, { log = (msg) => console.error(msg) } = {}) {
  const { values } = parseArgs({
    args: argv,
    options: {
      only: { type: 'string' },
      url: { type: 'boolean', default: false },
      synthetic: { type: 'boolean', default: false },
      pages: { type: 'boolean', default: false },
      configs: { type: 'string' },
      'datasets-dir': { type: 'string', default: DATASETS_DIR },
      'results-dir': { type: 'string', default: RESULTS_DIR },
      'synthetic-dir': { type: 'string', default: SYNTHETIC_DIR },
      'crawl-dir': { type: 'string', default: CRAWL_DIR },
      'metrics-file': { type: 'string', default: MODEL_METRICS_PATH },
      limit: { type: 'string' },
      'summary-only': { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (values.help) {
    log('用法：node evaluation/run-eval.mjs [--only url,synthetic,pages] [--url] [--synthetic] [--pages] [--configs C0,C1,C2,C3] [--datasets-dir DIR] [--results-dir DIR] [--synthetic-dir DIR] [--crawl-dir DIR] [--limit N] [--summary-only]');
    return 0;
  }
  const resultsDir = path.resolve(values['results-dir']);
  mkdirSync(resultsDir, { recursive: true });
  if (!values['summary-only']) {
    const parts = parseParts(values);
    const configs = values.configs ? values.configs.split(',').map((id) => {
      const config = CONFIGS.find((c) => c.id === id.trim());
      if (!config) throw new Error(`--configs：未知的設定 ${id}`);
      return config;
    }) : [...CONFIGS];
    const limit = values.limit === undefined ? null : Number(values.limit);
    if (limit !== null && (!Number.isInteger(limit) || limit < 1)) throw new Error('--limit 必須是正整數');
    const engines = createEngines(loadEngineData());
    const temporal = loadTemporalSplit(values['metrics-file']);
    const started = Date.now();
    if (parts.has('url')) await runUrlPart({ engines, temporal, configs, datasetsDir: path.resolve(values['datasets-dir']), resultsDir, limit, log });
    if (parts.has('synthetic')) runSyntheticPart({ engines, syntheticDir: path.resolve(values['synthetic-dir']), resultsDir, log });
    if (parts.has('pages')) runPagesPart({ engines, crawlDir: path.resolve(values['crawl-dir']), datasetsDir: path.resolve(values['datasets-dir']), resultsDir, log });
    log(`評估完成（${((Date.now() - started) / 1000).toFixed(1)} 秒）`);
  }
  const summary = writeSummary(resultsDir);
  log(`已寫入 ${repoRelative(summary)}`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error) => {
      console.error(error instanceof Error ? error.stack : error);
      process.exit(1);
    },
  );
}
