/**
 * Keeps docs/demo-guide.md and the demo-page table of docs/demo-script.md in step with
 * demo/sites/hosts.json, and checks the E2E helpers that do not need a browser.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';

import { loadHostMap } from '../../demo/lib/host-map.mjs';
import { ROOT } from './lib/offline-verdicts.mjs';
import { displayWidth, percentile, pngSize, summarize, table } from './lib/report.mjs';
import { parseArgs } from './run-e2e.mjs';

const hostMap = loadHostMap();
const GUIDE = readFileSync(path.join(ROOT, 'docs', 'demo-guide.md'), 'utf8');
const SCRIPT = readFileSync(path.join(ROOT, 'docs', 'demo-script.md'), 'utf8');
const LEVEL_TEXT = { safe: '安全', low: '低風險', medium: '中風險', high: '高風險' };
const SIMPLIFIED = /[们这网络软数视频设报应发现为关实时检测风险骗诈访问页账验]/u;

describe('docs/demo-guide.md', () => {
  test('lists every demo page with its expected level', () => {
    const rows = GUIDE.split('\n').filter((line) => line.startsWith('| '));
    for (const site of hostMap.sites) {
      const row = rows.find((line) => line.startsWith(`| ${site.code} |`));
      assert.ok(row, `no table row for ${site.code}`);
      assert.ok(row.includes(`http://${site.host}:${hostMap.defaultPort}/`), `row ${site.code} lacks ${site.host}`);
      assert.ok(row.includes(LEVEL_TEXT[site.expectedLevel]), `row ${site.code} lacks ${LEVEL_TEXT[site.expectedLevel]}`);
    }
  });

  test('only local hosts, Traditional Chinese, no e-mail addresses', () => {
    const hosts = [...GUIDE.matchAll(/https?:\/\/([^/:\s`|<>（）]+)/g)].map((match) => match[1].toLowerCase());
    for (const host of hosts) {
      assert.ok(host.endsWith('.localhost') || host === 'localhost' || host === '127.0.0.1', `guide links to ${host}`);
    }
    assert.doesNotMatch(GUIDE, SIMPLIFIED);
    assert.doesNotMatch(GUIDE, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
  });

  test('the demo script opens only demo hosts that exist in hosts.json', () => {
    const known = new Set(hostMap.sites.map((site) => site.host));
    const demoHosts = [...SCRIPT.matchAll(/https?:\/\/([a-z0-9.-]+\.localhost)\b/g)].map((match) => match[1]);
    assert.ok(demoHosts.length >= 3);
    for (const host of demoHosts) assert.ok(known.has(host), `demo-script.md uses unknown demo host ${host}`);
  });
});

describe('E2E report helpers', () => {
  test('nearest-rank percentiles', () => {
    const values = [5, 1, 4, 2, 3, 6, 7, 8, 9, 10, 11, 12];
    assert.equal(percentile(values, 50), 6);
    assert.equal(percentile(values, 95), 12);
    assert.equal(percentile([42], 95), 42);
    assert.ok(Number.isNaN(percentile([], 50)));
    assert.deepEqual(summarize([3, 1, 2]), { n: 3, p50: 2, p95: 3, min: 1, max: 3 });
  });

  test('tables pad CJK text by terminal width', () => {
    assert.equal(displayWidth('高風險'), 6);
    assert.equal(displayWidth('A1'), 2);
    const lines = table(['代號', 'x'], [['A', '高風險'], ['BB', 'y|z']]).split('\n');
    assert.equal(new Set(lines.map(displayWidth)).size, 1, 'all lines have the same width');
    assert.ok(lines[3].includes('y／z'), 'pipes inside cells are replaced');
  });

  test('pngSize reads the IHDR chunk', () => {
    const header = Buffer.from('89504e470d0a1a0a0000000d49484452000005000000032008060000', 'hex');
    assert.deepEqual(pngSize(header), { width: 1280, height: 800 });
    assert.equal(pngSize(Buffer.from('not a png at all, really not')), null);
  });

  test('run-e2e command line', () => {
    const defaults = parseArgs([]);
    assert.equal(defaults.headless, true);
    assert.equal(defaults.runs, 12);
    assert.ok(defaults.screenshots.endsWith(path.join('docs', 'images')));
    assert.equal(parseArgs(['--headful']).headless, false);
    assert.equal(parseArgs(['--no-screenshots']).screenshots, null);
    assert.equal(parseArgs(['--runs', '20']).runs, 20);
    for (const argv of [['--runs', '9'], ['--runs'], ['--runs', 'x'], ['--frames'], ['--bogus']]) {
      assert.throws(() => parseArgs(argv), Error, argv.join(' '));
    }
  });
});
