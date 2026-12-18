/**
 * End-to-end run of evaluation/run-eval.mjs on small temporary inputs: a subset of
 * every required dataset (optional ones such as the git-ignored openphish.csv are
 * absent on purpose), a small synthetic set and a fake crawl. Checks the result files,
 * the handling of missing datasets, crawl aggregation and that the zh-TW summary only
 * shows scam domains defanged. Dataset rows are strings; nothing is resolved.
 *
 * Run: node --test tests/unit/eval-run.test.mjs
 */
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';

import { buildSyntheticSet, renderFiles } from '../../evaluation/build-synthetic.mjs';
import { parseCsvObjects } from '../../evaluation/lib/csv.mjs';
import { DATASET_COLUMNS, DATASETS } from '../../evaluation/lib/datasets.mjs';
import { CONFIGS, loadEngineData, loadTemporalSplit } from '../../evaluation/lib/engine-setup.mjs';
import { loadCrawl } from '../../evaluation/lib/page-eval.mjs';
import { DATASETS_DIR } from '../../evaluation/lib/paths.mjs';
import { main, PAGES_FILE, SUMMARY_FILE, SYNTHETIC_FILE } from '../../evaluation/run-eval.mjs';

const tmp = mkdtempSync(path.join(os.tmpdir(), 'scamsense-runeval-'));
after(() => rmSync(tmp, { recursive: true, force: true }));
const dirs = Object.fromEntries(['datasets', 'results', 'synthetic', 'crawl', 'empty'].map((name) => [name, path.join(tmp, name)]));
for (const dir of Object.values(dirs)) mkdirSync(dir, { recursive: true });

const quote = (value) => (/[",\r\n]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value);
const toCsv = (rows) => [DATASET_COLUMNS.join(','), ...rows.map((row) => DATASET_COLUMNS.map((c) => quote(String(row[c] ?? ''))).join(','))].join('\n') + '\n';
const readRows = (file) => parseCsvObjects(readFileSync(path.join(DATASETS_DIR, file), 'utf8')).rows;

const temporal = loadTemporalSplit();
const scamDomains = new Set();
const logs = [];

before(() => {
  // Datasets: the test period matters for the headline slice, so take both periods.
  const pick = {
    '165_dns_suspended.csv': (rows) => [...rows.filter((r) => r.listed_date >= temporal.testStart && r.ml_split === 'test' && r.eval_split === 'test').slice(0, 60), ...rows.filter((r) => r.listed_date < temporal.testStart).slice(0, 40)],
    '165_fake_investment.csv': (rows) => rows.slice(0, 40),
    'moda_fraud_urls.csv': (rows) => [...rows.filter((r) => r.listed_date >= temporal.testStart && r.created_date).slice(0, 40), ...rows.slice(0, 20)],
    'tranco_top1000.csv': (rows) => rows.slice(0, 80),
    'tw_sites.csv': (rows) => rows.slice(0, 80),
  };
  for (const [file, select] of Object.entries(pick)) {
    const rows = select(readRows(file));
    writeFileSync(path.join(dirs.datasets, file), toCsv(rows));
    if (file.startsWith('165') || file.startsWith('moda')) for (const row of rows) if (row.domain) scamDomains.add(row.domain);
  }

  // Small synthetic set.
  const set = buildSyntheticSet({ brandsPerTemplate: 1, pagesPerVariant: 1, benignCounts: { official: 1, generic_shop: 3, news_awareness: 2, finance_blog: 2 }, data: loadEngineData() });
  for (const [name, content] of Object.entries(renderFiles(set))) writeFileSync(path.join(dirs.synthetic, name), content);

  // Fake crawl: three collected pages (signals of synthetic benign pages), one DNS failure,
  // and an older record of the same site that must be superseded by the later one.
  const pages = set.benign.filter((r) => r.group !== 'official').slice(0, 3);
  const record = (row, extra = {}) => {
    const domain = new URL(row.url).hostname;
    return { dataset: 'tranco_top1000', domain, url: row.url, finalUrl: row.url, status: 200, contentType: 'text/html', timedOut: false, signals: row.signals, error: null, errorKind: null, attempts: [], blockedRequests: 2, elapsedMs: 100, ...extra };
  };
  const lines = [
    record(pages[0], { signals: null, errorKind: 'timeout', blockedRequests: 0 }), // superseded
    ...pages.map((row) => record(row)),
    { dataset: 'tranco_top1000', domain: 'unreachable.example', url: 'https://unreachable.example/', finalUrl: null, status: null, contentType: null, timedOut: false, signals: null, error: 'net::ERR_NAME_NOT_RESOLVED', errorKind: 'dns', attempts: [], blockedRequests: 0, elapsedMs: 10 },
  ];
  writeFileSync(path.join(dirs.crawl, 'tranco_top1000.jsonl'), lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
  writeFileSync(path.join(dirs.crawl, 'progress.json'), JSON.stringify({ total: 4, done: 4, excluded: 1, finished: true }));
});

describe('run-eval end to end (temporary inputs)', () => {
  let summary = '';

  test('runs every part and writes all result files', async () => {
    const code = await main(['--datasets-dir', dirs.datasets, '--results-dir', dirs.results, '--synthetic-dir', dirs.synthetic, '--crawl-dir', dirs.crawl], { log: (msg) => logs.push(msg) });
    assert.equal(code, 0);
    for (const config of CONFIGS) assert.ok(existsSync(path.join(dirs.results, config.file)), config.file);
    for (const file of [SYNTHETIC_FILE, PAGES_FILE, SUMMARY_FILE]) assert.ok(existsSync(path.join(dirs.results, file)), file);
    summary = readFileSync(path.join(dirs.results, SUMMARY_FILE), 'utf8');
  });

  test('missing optional datasets are reported, not fatal', () => {
    const c1 = JSON.parse(readFileSync(path.join(dirs.results, 'eval-C1-rules-model.json'), 'utf8'));
    const optional = DATASETS.filter((d) => d.optional).map((d) => d.name).sort();
    assert.deepEqual(c1.missingDatasets.map((m) => m.name).sort(), optional);
    assert.ok(logs.some((msg) => msg.includes('openphish')));
    assert.match(summary, /openphish/i);
    assert.equal(c1.datasets['165_dns_suspended'].slices.headline.n, 60);
  });

  test('C2 measures the local blocklist lookup and C3 simulates the domain age', () => {
    const c2 = JSON.parse(readFileSync(path.join(dirs.results, 'eval-C2-list-cutoff.json'), 'utf8'));
    assert.ok(c2.blocklistLookup.prefixes > 0);
    assert.ok(c2.blocklistLookup.blocklistLookupMs.p95 >= 0);
    const c3 = JSON.parse(readFileSync(path.join(dirs.results, 'eval-C3-domain-age.json'), 'utf8'));
    assert.ok(c3.datasets.moda_fraud_urls.ageSimulation.withAge > 0);
  });

  test('crawl records: last record per site wins, failures and blocked requests are counted', () => {
    const crawl = loadCrawl(dirs.crawl);
    assert.equal(crawl.records.length, 4);
    const pages = JSON.parse(readFileSync(path.join(dirs.results, PAGES_FILE), 'utf8'));
    assert.equal(pages.crawl.attempted, 4);
    assert.equal(pages.crawl.collected, 3);
    assert.deepEqual(pages.crawl.failures, { dns: 1 });
    assert.equal(pages.crawl.blockedListedRequests, 6);
    assert.equal(pages.crawl.sitesWithBlockedRequests, 3);
    assert.equal(pages.crawl.recrawledSites, 1);
    assert.equal(pages.crawl.localNetworkFailures, 0);
    assert.equal(pages.page.slices.all.n, 3);
    assert.equal(pages.urlOnly.slices.all.n, 3);
  });

  test('the zh-TW summary shows scam domains only defanged', () => {
    assert.match(summary, /^# /);
    assert.match(summary, /## 7\. 實際爬取的正常網站首頁/);
    assert.ok(scamDomains.size > 100);
    const leaked = [...scamDomains].filter((domain) => summary.includes(domain));
    assert.deepEqual(leaked, []);
  });

  test('--summary-only on an empty results directory still writes a report', async () => {
    const code = await main(['--summary-only', '--results-dir', dirs.empty], { log: () => {} });
    assert.equal(code, 0);
    assert.match(readFileSync(path.join(dirs.empty, SUMMARY_FILE), 'utf8'), /無法測量/);
  });

  test('invalid options are rejected', async () => {
    await assert.rejects(main(['--only', 'nope', '--results-dir', dirs.empty], { log: () => {} }), /未知的部分/);
    await assert.rejects(main(['--configs', 'C9', '--results-dir', dirs.empty], { log: () => {} }), /未知的設定/);
  });
});
