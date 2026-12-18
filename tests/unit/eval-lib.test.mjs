/**
 * Evaluation helpers (evaluation/lib): CSV reader, statistics, Markdown sanitising,
 * PRNG, dataset registry, simulated blocklist, URL-level slices and the simulated
 * domain age of configuration C3. Pure functions on hand-written inputs; the scam
 * strings used here are made up and never resolved.
 *
 * Run: node --test tests/unit/eval-lib.test.mjs
 */
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';

import { blocklistAsOf, buildListingIndex, countPrefixCollisions, localBlocklistContext, prefix32 } from '../../evaluation/lib/blocklist-sim.mjs';
import { parseCsv, parseCsvObjects } from '../../evaluation/lib/csv.mjs';
import { DATASET_COLUMNS, DATASETS, datasetByName, isScamListFileName, loadDataset, sourcesOf, urlForRow } from '../../evaluation/lib/datasets.mjs';
import { atLeast, createAccumulator } from '../../evaluation/lib/evaluator.mjs';
import { cell, code, defang, ms, num, pct, rateWithCi, table } from '../../evaluation/lib/markdown.mjs';
import { createRng, seedFrom } from '../../evaluation/lib/prng.mjs';
import { percentile, proportion, summarizeLatency, wilsonInterval } from '../../evaluation/lib/stats.mjs';
import { AGE_BUCKET_ORDER, simulatedReputation, sliceKeysOf } from '../../evaluation/lib/url-eval.mjs';

const tmp = mkdtempSync(path.join(os.tmpdir(), 'scamsense-evallib-'));
after(() => rmSync(tmp, { recursive: true, force: true }));
const close = (actual, expected, eps = 1e-4) => assert.ok(Math.abs(actual - expected) < eps, `${actual} != ${expected}`);

describe('csv', () => {
  test('quoted fields, doubled quotes, CRLF, BOM and a missing final newline', () => {
    assert.deepEqual(parseCsv('\ufeffa,b\r\n"x,1","say ""hi"""\n"multi\nline",\n3,4'), [
      ['a', 'b'],
      ['x,1', 'say "hi"'],
      ['multi\nline', ''],
      ['3', '4'],
    ]);
    assert.deepEqual(parseCsv('a\n'), [['a']]);
    assert.throws(() => parseCsv('"open'), /unterminated/);
  });

  test('objects keyed by header, with column checks', () => {
    assert.deepEqual(parseCsvObjects('domain,rank\nexample.com,1\n').rows, [{ domain: 'example.com', rank: '1' }]);
    assert.throws(() => parseCsvObjects('a,b\n1\n'), /line 2 has 1 fields/);
    assert.throws(() => parseCsvObjects('a,b\n', { expectedColumns: ['a', 'c'] }), /unexpected columns/);
  });
});

describe('stats', () => {
  test('Wilson interval matches reference values', () => {
    const [lo, hi] = wilsonInterval(15, 950);
    close(lo, 0.0096);
    close(hi, 0.0259);
    const [lo0, hi0] = wilsonInterval(0, 950);
    close(lo0, 0, 1e-12);
    close(hi0, 0.004);
    const [loAll, hiAll] = wilsonInterval(52, 52);
    close(loAll, 0.9312);
    assert.equal(hiAll, 1);
    assert.equal(wilsonInterval(0, 0), null);
    assert.throws(() => wilsonInterval(3, 2), RangeError);
  });

  test('proportion and percentiles', () => {
    assert.deepEqual(proportion(1, 4), { k: 1, n: 4, rate: 0.25, ci95: [0.045587, 0.699358] });
    assert.equal(proportion(0, 0).rate, null);
    assert.equal(percentile([1, 2, 3, 4], 50), 2.5);
    close(percentile([1, 2, 3, 4], 95), 3.85, 1e-12);
    assert.equal(percentile([], 50), null);
    assert.deepEqual(summarizeLatency([3, 1, 2, Number.NaN]), { n: 3, mean: 2, p50: 2, p95: 2.9, p99: 2.98, max: 3 });
  });
});

describe('markdown', () => {
  test('cells cannot break the table, inject HTML, links or images', () => {
    const out = cell('a|b\n<script>x</script> [click](https://evil.example/) ![i](http://t.example/p.png) www.evil.example \u202e');
    assert.doesNotMatch(out, /(?<!\\)\|/);
    assert.doesNotMatch(out, /<|>|\n|\u202e/);
    assert.doesNotMatch(out, /(?<!\\)\[/);
    assert.doesNotMatch(out, /https?:\/\/|www\.evil/);
    assert.equal([...cell('x'.repeat(500))].length, 300);
  });

  test('code spans and defanging', () => {
    assert.equal(code('a`b|c'), '`aˋb\\|c`');
    assert.equal(defang('https://scam.example.com/x'), 'hxxps://scam[.]example[.]com/x');
    assert.equal(table(['h1', 'h2'], [['a', { raw: '`b`' }]], ['l', 'r']), '| h1 | h2 |\n| --- | ---: |\n| a | `b` |');
  });

  test('number formatting', () => {
    assert.equal(pct(0.1234), '12.3%');
    assert.equal(pct(null), '—');
    assert.equal(rateWithCi(proportion(1, 4)), '25.0%（4.6–69.9%）');
    assert.equal(rateWithCi(proportion(0, 0)), '—');
    assert.equal(num(12345), '12,345');
    assert.equal(ms(0.01234), '0.012 ms');
    assert.equal(ms(12.345), '12.35 ms');
    assert.equal(ms(1234), '1234 ms');
  });
});

describe('prng', () => {
  test('deterministic per seed, independent per sample id', () => {
    const a = createRng(seedFrom('seed/sample-1'));
    const b = createRng(seedFrom('seed/sample-1'));
    const c = createRng(seedFrom('seed/sample-2'));
    const draw = (rng) => [rng.int(1000), rng.between(5, 9), rng.chance(0.5), rng.pick(['x', 'y', 'z']), rng.chars('abc', 5), rng.shuffle([1, 2, 3, 4])];
    const first = draw(a);
    assert.deepEqual(first, draw(b));
    assert.notDeepEqual(first, draw(c));
    const rng = createRng(1);
    for (let i = 0; i < 200; i += 1) {
      const v = rng.between(5, 9);
      assert.ok(v >= 5 && v <= 9 && Number.isInteger(v));
    }
    assert.deepEqual(createRng(7).sample([1, 2, 3, 4, 5], 5).sort(), [1, 2, 3, 4, 5]);
    assert.equal(createRng(3).weighted([['only', 1]]), 'only');
  });
});

describe('datasets', () => {
  test('scam list file names are recognised (crawler guard)', () => {
    for (const name of ['165_dns_suspended.csv', 'x165.csv', 'moda_fraud_urls.csv', 'OpenPhish.csv', '/a/b/phishtank.csv', 'MODA.CSV']) assert.ok(isScamListFileName(name), name);
    for (const name of ['tranco_top1000.csv', 'tw_sites.csv', 'tranco_train_negatives.csv', '/data/165/tranco.csv']) assert.equal(isScamListFileName(name), false, name);
    // Every scam dataset of the registry has a guarded file name; no benign one does.
    for (const def of DATASETS) assert.equal(isScamListFileName(def.file), def.kind === 'scam', def.name);
  });

  test('urlForRow keeps the listed URL or builds https://host/', () => {
    assert.equal(urlForRow({ url: 'http://scam.example.com:8080/a?b=1', host: 'scam.example.com', domain: 'example.com' }), 'http://scam.example.com:8080/a?b=1');
    assert.equal(urlForRow({ url: '', host: 'www.example.com', domain: 'example.com' }), 'https://www.example.com/');
    assert.equal(urlForRow({ url: 'javascript:alert(1)', host: '', domain: 'example.com' }), 'https://example.com/');
    assert.equal(urlForRow({ url: '', host: '', domain: '' }), null);
    assert.deepEqual(sourcesOf({ source: 'tranco; gov_tw_agencies' }), ['tranco', 'gov_tw_agencies']);
  });

  test('optional datasets may be missing, required ones may not; filters apply', () => {
    const header = DATASET_COLUMNS.join(',');
    writeFileSync(path.join(tmp, 'tranco_train_negatives.csv'), `${header}\na.com,a.com,,tranco,,,,1001,test,dev\nb.com,b.com,,tranco,,,,1002,train,dev\n`);
    const longtail = loadDataset(datasetByName('tranco_longtail_test'), { datasetsDir: tmp });
    assert.deepEqual(longtail.rows.map((r) => r.domain), ['a.com']);
    assert.match(longtail.sha256, /^[0-9a-f]{64}$/);
    const openphish = loadDataset(datasetByName('openphish'), { datasetsDir: tmp });
    assert.equal(openphish.missing, true);
    assert.deepEqual(openphish.rows, []);
    assert.throws(() => loadDataset(datasetByName('tranco_top1000'), { datasetsDir: tmp }), /not found/);
    writeFileSync(path.join(tmp, 'tranco_top1000.csv'), 'domain,rank\nexample.com,1\n');
    assert.throws(() => loadDataset(datasetByName('tranco_top1000'), { datasetsDir: tmp }), /unexpected columns/);
  });
});

describe('simulated blocklist (C2)', () => {
  const rows = {
    '165_dns_suspended': [
      { domain: 'old-scam.example', listed_date: '2026-03-01' },
      { domain: 'new-scam.example', listed_date: '2026-10-01' },
      { domain: 'old-scam.example', listed_date: '2026-01-15' },
    ],
    moda_fraud_urls: [{ domain: 'new-scam.example', listed_date: '2026-08-20' }, { domain: 'no-date.example', listed_date: '' }],
    openphish: [{ domain: 'ignored.example', listed_date: '2026-01-01' }],
  };
  const index = buildListingIndex(rows);

  test('index keeps the earliest date per source and ignores other lists', () => {
    assert.deepEqual([...index.keys()].sort(), ['new-scam.example', 'old-scam.example']);
    assert.equal(index.get('old-scam.example').get('165_dns_suspended'), '2026-01-15');
  });

  test('cut-off is exclusive; null keeps everything', () => {
    const atCutoff = blocklistAsOf(index, '2026-09-01');
    assert.deepEqual([...atCutoff].sort(), [['new-scam.example', ['moda_fraud_urls']], ['old-scam.example', ['165_dns_suspended']]]);
    assert.equal(blocklistAsOf(index, '2026-01-15').size, 0);
    assert.deepEqual(blocklistAsOf(index, null).get('new-scam.example'), ['165_dns_suspended', 'moda_fraud_urls']);
    assert.deepEqual(localBlocklistContext(atCutoff, 'old-scam.example'), { listed: true, sources: ['165_dns_suspended'] });
    assert.equal(localBlocklistContext(atCutoff, 'benign.example'), null);
    assert.equal(localBlocklistContext(null, 'old-scam.example'), null);
  });

  test('32-bit SHA-256 prefixes as in the extension', () => {
    // SHA-256("example.com") = a379a6f6...
    assert.equal(prefix32('example.com'), 0xa379a6f6);
    assert.equal(countPrefixCollisions(blocklistAsOf(index, null), ['old-scam.example', 'benign.example']), 0);
  });
});

describe('URL-level slices and C3 age simulation', () => {
  const temporal = { testStart: '2026-09-01' };
  const scam = datasetByName('165_dns_suspended');

  test('headline = listed in the test period, model test split, evaluation test split', () => {
    const row = { listed_date: '2026-10-05', ml_split: 'test', eval_split: 'test', category: '假投資' };
    assert.deepEqual(sliceKeysOf(row, scam, temporal), ['eval_test', 'test_period', 'test_new', 'headline', 'headline_month:2026-10', 'headline_cat:假投資']);
    assert.deepEqual(sliceKeysOf({ ...row, eval_split: 'dev' }, scam, temporal), ['eval_dev', 'test_period', 'test_new', 'test_new_dev']);
    assert.deepEqual(sliceKeysOf({ ...row, ml_split: 'train' }, scam, temporal), ['eval_test', 'test_period', 'test_relisted']);
    assert.deepEqual(sliceKeysOf({ ...row, listed_date: '2026-08-31' }, scam, temporal), ['eval_test', 'before_test']);
    assert.deepEqual(sliceKeysOf({ eval_split: 'test', source: 'tranco;gov_tw_agencies' }, datasetByName('tw_sites'), temporal), ['eval_test', 'source:tranco', 'source:gov_tw_agencies']);
    assert.deepEqual(sliceKeysOf({ eval_split: 'dev' }, datasetByName('openphish'), temporal), ['eval_dev']);
  });

  test('simulated reputation: age at report time, never negative in the response', () => {
    const sim = simulatedReputation({ domain: 'scam.example', created_date: '2026-10-01', listed_date: '2026-10-11' });
    assert.equal(sim.ageDays, 10);
    assert.equal(sim.now, Date.UTC(2026, 9, 11));
    assert.equal(sim.reputation.rdap.age_days, 10);
    assert.equal(sim.reputation.rdap.created, '2026-10-01T00:00:00Z');
    assert.equal(simulatedReputation({ domain: 'scam.example', created_date: '2026-10-12', listed_date: '2026-10-11' }).reputation.rdap.age_days, 0);
    assert.equal(simulatedReputation({ domain: 'scam.example', created_date: '', listed_date: '2026-10-11' }), null);
    assert.equal(simulatedReputation({ domain: '', created_date: '2026-10-01', listed_date: '2026-10-11' }), null);
    assert.equal(AGE_BUCKET_ORDER[0], 'negative');
  });
});

describe('accumulator', () => {
  test('threshold order', () => {
    assert.equal(atLeast('high', 'medium'), true);
    assert.equal(atLeast('medium', 'medium'), true);
    assert.equal(atLeast('low', 'medium'), false);
    assert.equal(atLeast('safe', 'low'), false);
  });

  test('counts flagged items per slice, keeps the top false positives and samples misses', () => {
    const verdict = (score, level) => ({ url: 'https://x.example/', registrableDomain: 'x.example', score, level, findings: [{ id: 'rule_a', points: score, title: 'T', detail: 'D' }], positives: [] });
    const acc = createAccumulator({ kind: 'benign', topN: 2 });
    acc.add(verdict(10, 'safe'), ['s1'], 0.1, { key: 'a' });
    acc.add(verdict(45, 'medium'), ['s1'], 0.2, { key: 'b' });
    acc.add(verdict(80, 'high'), [], 0.3, { key: 'c' });
    acc.add(verdict(25, 'low'), [], 0.4, { key: 'd' });
    acc.skip('not_http');
    const result = acc.toJSON();
    assert.equal(result.slices.all.n, 4);
    assert.equal(result.slices.all.flagged.medium.k, 2);
    assert.equal(result.slices.all.flagged.low.k, 3);
    assert.equal(result.slices.s1.flagged.high.k, 0);
    assert.deepEqual(result.slices.all.ruleHits, { rule_a: 4 });
    assert.deepEqual(result.topFalsePositives.map((i) => i.key), ['c', 'b']);
    assert.deepEqual(result.skipped, { not_http: 1 });
    assert.equal(result.latencyMs.n, 4);

    const scam = createAccumulator({ kind: 'scam', sampleN: 5, sampleSlice: 'headline' });
    scam.add(verdict(30, 'low'), ['headline'], 0.1, { key: 'missed-in-slice' });
    scam.add(verdict(30, 'low'), [], 0.1, { key: 'missed-elsewhere' });
    scam.add(verdict(75, 'high'), ['headline'], 0.1, { key: 'caught' });
    const scamResult = scam.toJSON();
    assert.deepEqual(scamResult.missedSample.map((i) => i.key), ['missed-in-slice']);
    assert.equal(scamResult.missedSampleSlice, 'headline');
    assert.equal(scamResult.slices.headline.flagged.medium.k, 1);
  });
});
