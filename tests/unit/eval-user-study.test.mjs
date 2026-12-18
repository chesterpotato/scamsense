/**
 * User-study aggregation (evaluation/analyze-user-study.mjs, lib/user-study.mjs) on the
 * hand-written FIXTURE exports in tests/fixtures/eval/user-study/ (not real
 * participants; reserved .example domains). Checks the documented metrics of
 * docs/user-study.md and that the report never contains a domain.
 *
 * Run: node --test tests/unit/eval-user-study.test.mjs
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { readExports, renderReport } from '../../evaluation/analyze-user-study.mjs';
import { analyzeExports, histogramPercentile, participantId, ratesOf, shareBelow, validateExport } from '../../evaluation/lib/user-study.mjs';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const FIXTURE_DIR = path.join(ROOT, 'tests', 'fixtures', 'eval', 'user-study');
const tmp = mkdtempSync(path.join(os.tmpdir(), 'scamsense-us-'));
after(() => rmSync(tmp, { recursive: true, force: true }));

const { files, unreadable } = readExports(FIXTURE_DIR);
const result = analyzeExports(files);

describe('user study helpers', () => {
  test('participant codes come from participant-<code>.json', () => {
    assert.equal(participantId('participant-P07.json'), 'P07');
    assert.equal(participantId('participant_P07.json'), 'P07');
    assert.equal(participantId('alice.json'), 'alice');
  });

  test('only ScamSense exports of format version 1 are accepted', () => {
    assert.equal(validateExport({ format: 'scamsense-local-stats', formatVersion: 1, stats: { schema: 1, counters: {} } }).ok, true);
    assert.equal(validateExport({ format: 'scamsense-local-stats', formatVersion: 2, stats: { schema: 1, counters: {} } }).ok, false);
    assert.equal(validateExport({ hello: 'world' }).ok, false);
    assert.equal(validateExport(null).ok, false);
  });

  test('histogram percentiles use the nearest-rank bucket', () => {
    const hist = { '0-4': 700, '5-9': 200, '10-19': 80, '20-49': 15, '50-99': 5, '100-249': 0, '250-499': 0, '500-999': 0, '1000+': 0 };
    assert.equal(histogramPercentile(hist, 0.5), '0-4');
    assert.equal(histogramPercentile(hist, 0.95), '10-19');
    assert.equal(histogramPercentile({ ...hist, '0-4': 0, '5-9': 0, '10-19': 0, '20-49': 0, '50-99': 0 }, 0.5), null);
    assert.equal(shareBelow({ ...hist, '1000+': 20 }, 1000).k, 1000);
  });
});

describe('fixture aggregation', () => {
  test('keeps the latest export per participant and skips invalid files', () => {
    assert.deepEqual(result.participants.map((p) => p.id), ['F1', 'F2']);
    assert.equal(result.duplicates, 1);
    assert.deepEqual(result.skipped.map((s) => s.fileName), ['not-an-export.json']);
    assert.deepEqual(unreadable, []);
    assert.equal(result.participants[0].totalPages, 1000, 'the newer F1 export (1,000 pages) wins');
    assert.equal(result.participants[0].days, 7);
  });

  test('per-participant counts', () => {
    const [f1, f2] = result.participants;
    assert.deepEqual(f1.pages, { safe: 900, low: 60, medium: 30, high: 10 });
    assert.equal(f1.flaggedDomains, 4, 'distinct medium/high domains of F1');
    assert.equal(f1.fpReportedFlaggedDomains, 1, 'shop-b reported twice counts once; the low-level report is excluded');
    assert.equal(f1.fpReportedDomainsAnyLevel, 2);
    assert.deepEqual(f1.reports, { falsePositive: 3, missedScam: 1 });
    assert.equal(f2.flaggedDomains, 2);
    assert.equal(f2.fpReportedFlaggedDomains, 1);
  });

  test('overall metrics of docs/user-study.md', () => {
    const all = result.overall;
    const r = ratesOf(all);
    assert.equal(all.totalPages, 1500);
    assert.deepEqual(all.pages, { safe: 1350, low: 90, medium: 45, high: 15 });
    assert.equal(r.measuredFpRate.k, 2);
    assert.equal(r.measuredFpRate.n, 6);
    assert.ok(Math.abs(r.warningsPer100Pages - (100 * 58) / 1500) < 1e-9);
    assert.ok(Math.abs(r.fullWarningsPer100Pages - 0.8) < 1e-9);
    assert.deepEqual([r.proceedShare.k, r.proceedShare.n], [3, 12]);
    assert.deepEqual([r.proceedAmongDecisions.k, r.proceedAmongDecisions.n], [3, 10]);
    assert.equal(r.analysisP50, '0-4');
    assert.equal(r.analysisP95, '10-19');
    assert.equal(r.cachedP95, '5-9');
    assert.deepEqual([r.cachedUnder1s.k, r.cachedUnder1s.n], [68, 70]);
  });

  test('the report is zh-TW and contains no domain', () => {
    const md = renderReport(result, { unreadable });
    assert.match(md, /^# 一週實測彙整/);
    assert.match(md, /實測誤報率/);
    assert.match(md, /33\.3%/);
    assert.doesNotMatch(md, /\.example/);
    for (const domain of ['shop-a', 'shop-b', 'bank-c', 'invest-f', 'fake-z']) assert.ok(!md.includes(domain), domain);
    assert.match(md, /略過 not-an-export\.json/);
  });

  test('CLI writes the summary file', () => {
    const out = path.join(tmp, 'user-study-summary.md');
    const run = spawnSync(process.execPath, [path.join(ROOT, 'evaluation', 'analyze-user-study.mjs'), FIXTURE_DIR, '--out', out], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.match(readFileSync(out, 'utf8'), /參與人數 \| 2/);
    const missing = spawnSync(process.execPath, [path.join(ROOT, 'evaluation', 'analyze-user-study.mjs'), path.join(tmp, 'nope'), '--out', out], { encoding: 'utf8' });
    assert.equal(missing.status, 1);
  });
});
