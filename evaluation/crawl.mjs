#!/usr/bin/env node
/**
 * Crawls the homepages of BENIGN popular sites (Tranco top 1,000 and the Taiwanese
 * site list) and stores the PageSignals produced by the extension's real collector,
 * for the page-level false-positive test (`node evaluation/run-eval.mjs --pages`).
 *
 *   node evaluation/crawl.mjs [--datasets tranco_top1000,tw_sites] [--input FILE.csv]
 *        [--out DIR] [--concurrency 6] [--timeout 20000] [--settle 1500]
 *        [--limit N] [--fresh] [--retry-network-errors] [--profile-root DIR] [--chrome PATH]
 *        [--dry-run]
 *
 * Output (git-ignored): evaluation/data/cache/crawl/<dataset>.jsonl, one line per site
 *   {dataset, domain, url, finalUrl, status, contentType, timedOut, signals, error,
 *    errorKind, attempts, blockedRequests, elapsedMs}
 * plus progress.json (updated after every site). Without --fresh, sites already in the
 * output are skipped (resume); --retry-network-errors also re-crawls sites that failed
 * only because the local network was down (ERR_INTERNET_DISCONNECTED, ...).
 *
 * SAFETY: only benign lists are accepted. Input files whose name contains 165, moda,
 * openphish or phishtank are refused, any site whose host appears in a scam dataset
 * is left out, and every request (redirect or sub-resource) to a host listed in a
 * scam dataset, or a subdomain of one, is aborted inside Chrome. Only the homepage is
 * opened: no clicks, logins or forms. A fresh temporary Chrome profile is used and
 * deleted afterwards.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { buildTargets, crawlAll, DEFAULTS, failedOnLocalNetwork, findChrome, launchBrowser } from './lib/crawler.mjs';
import { parseCsvObjects } from './lib/csv.mjs';
import { DATASETS, datasetByName, isScamListFileName, loadDataset, urlForRow } from './lib/datasets.mjs';
import { CRAWL_DIR, DATASETS_DIR, repoRelative } from './lib/paths.mjs';

export const DEFAULT_DATASETS = Object.freeze(['tranco_top1000', 'tw_sites']);

/** Error raised for invalid or unsafe input (exit code 2). */
export class CrawlInputError extends Error {}

/**
 * Resolves --datasets / --input into benign row lists, refusing scam lists.
 * @param {{datasets: string[], inputs: string[], datasetsDir?: string}} spec
 * @returns {Array<{dataset: string, rows: object[]}>}
 */
export function resolveInputs({ datasets, inputs, datasetsDir = DATASETS_DIR }) {
  const out = [];
  for (const name of datasets) {
    if (isScamListFileName(name)) throw new CrawlInputError(`拒絕爬取詐騙／釣魚清單：${name}（只允許正常網站清單）`);
    const def = datasetByName(name);
    if (!def) throw new CrawlInputError(`未知的資料集：${name}`);
    if (def.kind !== 'benign') throw new CrawlInputError(`拒絕爬取非正常網站資料集：${name}`);
    if (isScamListFileName(def.file)) throw new CrawlInputError(`拒絕爬取詐騙／釣魚清單：${def.file}`);
    const loaded = loadDataset(def, { datasetsDir });
    if (loaded.missing) throw new CrawlInputError(`找不到資料集檔案：${loaded.path}`);
    out.push({ dataset: name, rows: loaded.rows });
  }
  for (const file of inputs) {
    if (isScamListFileName(file)) throw new CrawlInputError(`拒絕爬取詐騙／釣魚清單：${path.basename(file)}（只允許正常網站清單）`);
    if (!existsSync(file)) throw new CrawlInputError(`找不到輸入檔：${file}`);
    const { rows } = parseCsvObjects(readFileSync(file, 'utf8'));
    if (rows.length > 0 && !('domain' in rows[0])) throw new CrawlInputError(`${file} 缺少 domain 欄位`);
    out.push({ dataset: path.basename(file).replace(/\.csv$/i, ''), rows });
  }
  return out;
}

/** Bare hosts (no "www.") of every scam / phishing dataset present (strings only). */
export function loadScamHosts({ datasetsDir = DATASETS_DIR } = {}) {
  const hosts = new Set();
  for (const def of DATASETS.filter((d) => d.kind === 'scam')) {
    const loaded = loadDataset({ ...def, optional: true }, { datasetsDir });
    for (const row of loaded.rows) {
      for (const value of [row.host, row.domain]) {
        const host = String(value ?? '').trim().toLowerCase().replace(/^www\./, '');
        if (host !== '') hosts.add(host);
      }
    }
  }
  return hosts;
}

/**
 * Domains already crawled (resume). With `retryNetworkErrors`, sites whose last record
 * failed on the local network are crawled again (the new record supersedes the old one).
 */
export function readDone(file, { retryNetworkErrors = false } = {}) {
  const last = new Map();
  if (!existsSync(file)) return new Set();
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (line.trim() === '') continue;
    try {
      const record = JSON.parse(line);
      last.set(record.domain, record);
    } catch {
      // a line cut by an interrupted run: that site is crawled again
    }
  }
  return new Set([...last].filter(([, record]) => !(retryNetworkErrors && failedOnLocalNetwork(record))).map(([domain]) => domain));
}

function parseIntOption(value, name, min, max) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new CrawlInputError(`--${name} 必須是 ${min}–${max} 的整數`);
  return n;
}

async function main(argv) {
  const { values } = parseArgs({
    args: argv,
    options: {
      datasets: { type: 'string' },
      input: { type: 'string', multiple: true, default: [] },
      out: { type: 'string', default: CRAWL_DIR },
      concurrency: { type: 'string', default: String(DEFAULTS.concurrency) },
      timeout: { type: 'string', default: String(DEFAULTS.timeoutMs) },
      settle: { type: 'string', default: String(DEFAULTS.settleMs) },
      limit: { type: 'string' },
      fresh: { type: 'boolean', default: false },
      'retry-network-errors': { type: 'boolean', default: false },
      'profile-root': { type: 'string', default: os.tmpdir() },
      chrome: { type: 'string' },
      'dry-run': { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (values.help) {
    console.log('用法：node evaluation/crawl.mjs [--datasets tranco_top1000,tw_sites] [--input FILE.csv] [--out DIR] [--concurrency 6] [--timeout 20000] [--settle 1500] [--limit N] [--fresh] [--retry-network-errors] [--profile-root DIR] [--chrome PATH] [--dry-run]');
    return 0;
  }
  const datasets = values.datasets !== undefined ? values.datasets.split(',').map((s) => s.trim()).filter(Boolean) : values.input.length > 0 ? [] : [...DEFAULT_DATASETS];
  const options = {
    concurrency: parseIntOption(values.concurrency, 'concurrency', 1, 12),
    timeoutMs: parseIntOption(values.timeout, 'timeout', 1000, 120_000),
    settleMs: parseIntOption(values.settle, 'settle', 0, 30_000),
  };
  const limit = values.limit === undefined ? Infinity : parseIntOption(values.limit, 'limit', 1, 1_000_000);

  const benign = resolveInputs({ datasets, inputs: values.input });
  const scamHosts = loadScamHosts();
  const { targets: all, excluded } = buildTargets(benign, scamHosts, urlForRow);
  const outDir = path.resolve(values.out);
  mkdirSync(outDir, { recursive: true });
  const outFile = (dataset) => path.join(outDir, `${dataset}.jsonl`);
  if (values.fresh) for (const { dataset } of benign) writeFileSync(outFile(dataset), '');
  const done = new Map(benign.map(({ dataset }) => [dataset, readDone(outFile(dataset), { retryNetworkErrors: values['retry-network-errors'] })]));
  const targets = all.filter((t) => !done.get(t.dataset).has(t.domain)).slice(0, limit);

  console.log(`目標 ${all.length} 個首頁（已完成 ${all.length - all.filter((t) => !done.get(t.dataset).has(t.domain)).length}、本次 ${targets.length}；因出現在詐騙清單而排除 ${excluded.length}：${excluded.map((e) => e.domain).join(', ') || '無'}）`);
  if (values['dry-run'] || targets.length === 0) return 0;

  const chromePath = findChrome(values.chrome);
  if (chromePath === null) {
    console.error('找不到 Chrome／Chromium：請用 --chrome 或環境變數 CHROME_PATH 指定執行檔路徑。');
    return 1;
  }
  const profileRoot = path.resolve(values['profile-root']);
  mkdirSync(profileRoot, { recursive: true });

  const progressFile = path.join(outDir, 'progress.json');
  const progress = { startedAt: new Date().toISOString(), updatedAt: null, total: targets.length, done: 0, ok: 0, failed: 0, timedOutButCollected: 0, byErrorKind: {}, blockedListedRequests: 0, excluded: excluded.length, finished: false };
  const writeProgress = () => {
    progress.updatedAt = new Date().toISOString();
    writeFileSync(progressFile, `${JSON.stringify(progress, null, 2)}\n`);
  };
  writeProgress();

  const session = await launchBrowser((await import('puppeteer-core')).default, { chromePath, profileRoot });
  let stopping = false;
  const onSignal = () => {
    stopping = true;
    console.error('收到中斷訊號：完成進行中的網站後結束（已寫入的結果會保留，可再執行以續跑）。');
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  try {
    await crawlAll(session.browser, session.userAgent, targets, {
      ...options,
      scamHosts,
      shouldStop: () => stopping,
      onRecord: (record) => {
        appendFileSync(outFile(record.dataset), `${JSON.stringify(record)}\n`);
        progress.done += 1;
        if (record.signals !== null) progress.ok += 1;
        else progress.failed += 1;
        if (record.signals !== null && record.timedOut) progress.timedOutButCollected += 1;
        if (record.errorKind) progress.byErrorKind[record.errorKind] = (progress.byErrorKind[record.errorKind] ?? 0) + 1;
        progress.blockedListedRequests += record.blockedRequests ?? 0;
        writeProgress();
      },
    });
  } finally {
    await session.close();
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
  }
  progress.finished = !stopping;
  progress.profileRemoved = !existsSync(session.profileDir);
  writeProgress();
  console.log(`完成 ${progress.done} 個：成功 ${progress.ok}、失敗 ${progress.failed}（${JSON.stringify(progress.byErrorKind)}）；攔下前往詐騙清單主機的請求 ${progress.blockedListedRequests} 次；暫存設定檔已刪除：${progress.profileRemoved ? '是' : '否'} → ${repoRelative(outDir)}`);
  return stopping ? 130 : 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error) => {
      console.error(error instanceof Error ? error.message : error);
      process.exit(error instanceof CrawlInputError ? 2 : 1);
    },
  );
}

