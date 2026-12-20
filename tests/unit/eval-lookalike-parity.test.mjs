/**
 * Parity of the Python look-alike port (evaluation/tune_lookalike.py) with the
 * engine's brandIndex.findLookalikes (the reference), on the committed fixture
 * tests/fixtures/eval/lookalike-parity.json (registrable domains, strings only).
 *
 * For every fixture domain both sides must agree on whether it is flagged and on
 * every match (type, brand, official domain, token, matched text, distance, order).
 * The Python side runs with `python3 -I` (standard library only); when no python3 is
 * installed that comparison is skipped and only the JS side is checked against the
 * fixture's recorded expectation (if brands.json is unchanged).
 *
 * Run: node --test tests/unit/eval-lookalike-parity.test.mjs
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';

import { createEngine, loadEngineData } from '../../evaluation/lib/engine-setup.mjs';
import { canonicalMatch } from '../../evaluation/lib/parity-fixture.mjs';

const ROOT = new URL('../../', import.meta.url);
const fixture = JSON.parse(readFileSync(new URL('tests/fixtures/eval/lookalike-parity.json', ROOT), 'utf8'));
const brandsText = readFileSync(new URL('extension/data/brands.json', ROOT), 'utf8');
const brandsUnchanged = createHash('sha256').update(brandsText).digest('hex') === fixture.brandsSha256;
const engine = createEngine({ ...loadEngineData(), domainModel: null });
const domains = Object.keys(fixture.expected);

function jsMatches(domain) {
  const host = engine.parseHost(`https://${domain}/`);
  assert.ok(!host.skip, `${domain} must be analysable`);
  assert.equal(host.registrableDomain, domain, `${domain} must be a registrable domain`);
  return engine.brandIndex.findLookalikes(host).map(canonicalMatch);
}

function runPython() {
  const result = spawnSync(process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3'), ['-I', '-X', 'utf8', 'evaluation/tune_lookalike.py', 'dump'], {
    cwd: ROOT,
    input: `${domains.join('\n')}\n`,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: 120_000,
  });
  if (result.error?.code === 'ENOENT') return null;
  assert.equal(result.status, 0, `tune_lookalike.py failed: ${result.stderr}`);
  return JSON.parse(result.stdout);
}

describe('look-alike parity fixture', () => {
  test('has at least 300 domains, flagged and unflagged, of every registrable-level type', () => {
    assert.ok(domains.length >= 300, `only ${domains.length} domains`);
    const flagged = domains.filter((d) => fixture.expected[d].length > 0);
    assert.ok(flagged.length >= 100 && domains.length - flagged.length >= 100);
    const types = new Set(flagged.flatMap((d) => fixture.expected[d].map((m) => m.type)));
    for (const type of ['lookalike_typo', 'lookalike_combo', 'lookalike_combo_typo', 'lookalike_tld_swap']) assert.ok(types.has(type), type);
    assert.ok(!types.has('lookalike_homoglyph'), 'homoglyph cases are out of scope of the port');
  });

  test('the engine still returns the recorded matches (when brands.json is unchanged)', (t) => {
    if (!brandsUnchanged) {
      t.skip('brands.json changed since the fixture was generated (node evaluation/lib/parity-fixture.mjs)');
      return;
    }
    for (const domain of domains) assert.deepEqual(jsMatches(domain), fixture.expected[domain], domain);
  });
});

describe('Python port vs engine.brandIndex.findLookalikes', () => {
  const python = runPython();

  test('every fixture domain: same flag, same matches in the same order', (t) => {
    if (python === null) {
      t.skip('python3 is not installed');
      return;
    }
    let flagged = 0;
    let skippedHomoglyph = 0;
    const mismatches = [];
    for (const domain of domains) {
      const js = jsMatches(domain);
      if (js.some((m) => m.type === 'lookalike_homoglyph')) {
        skippedHomoglyph += 1; // brands.json changed and created a skeleton match: not comparable
        continue;
      }
      const py = (python[domain] ?? []).map(canonicalMatch);
      if (js.length > 0) flagged += 1;
      if (JSON.stringify(js) !== JSON.stringify(py)) mismatches.push({ domain, js, py });
    }
    assert.deepEqual(mismatches.slice(0, 5), [], `${mismatches.length} mismatching domains`);
    assert.ok(flagged >= 100, `only ${flagged} flagged domains compared`);
    assert.ok(skippedHomoglyph <= 5, `${skippedHomoglyph} homoglyph domains skipped`);
  });

  test('the Python constants mirror the engine configuration', (t) => {
    if (python === null) {
      t.skip('python3 is not installed');
      return;
    }
    const source = readFileSync(new URL('evaluation/tune_lookalike.py', ROOT), 'utf8');
    const { lookalike } = engine.config;
    for (const key of ['typoDistance1MinLength', 'typoDistance2MinLength', 'tldSwapMinLength', 'tokenMinLength', 'wholePartTokenLength', 'comboTypoMinLength']) {
      assert.match(source, new RegExp(`"${key}": ${lookalike[key]},`), key);
    }
    for (const type of ['lookalike_typo', 'lookalike_combo', 'lookalike_combo_typo', 'lookalike_tld_swap', 'lookalike_subdomain', 'lookalike_homoglyph']) {
      assert.match(source, new RegExp(`"${type}": ${engine.config.rules[type].points},`), type);
    }
  });
});
