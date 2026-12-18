/**
 * Synthetic look-alike test set (evaluation/build-synthetic.mjs): determinism, row
 * schema, host properties (never an official domain, never a restricted suffix),
 * PageSignals accepted by the extension's own validator, and consistency of the
 * committed files in evaluation/data/synthetic/ with the generator.
 *
 * Run: node --test tests/unit/eval-synthetic.test.mjs
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';

import { sanitizeSignals } from '../../extension/src/background/signals.js';
import { buildSyntheticSet, generatorHashes, LOOKALIKE_VARIANTS, renderFiles, SCAM_VARIANTS } from '../../evaluation/build-synthetic.mjs';
import { createEngine, loadEngineData } from '../../evaluation/lib/engine-setup.mjs';
import { readJsonl } from '../../evaluation/lib/page-eval.mjs';
import { SCAM_TEMPLATES } from '../../evaluation/lib/synthetic-pages.mjs';

const ROOT = new URL('../../', import.meta.url);
const SMALL = { brandsPerTemplate: 1, pagesPerVariant: 1, benignCounts: { official: 1, generic_shop: 3, news_awareness: 2, finance_blog: 2 } };
const data = loadEngineData();
const engine = createEngine({ ...data, domainModel: null });
const small = buildSyntheticSet({ ...SMALL, data });
const RESTRICTED = /(?:^|\.)(?:gov|edu|mil)(?:\.tw)?$/;

function checkRow(row, label) {
  assert.equal(row.label, label);
  assert.match(row.id, /^[a-z0-9_-]+$/i);
  const url = new URL(row.url);
  assert.equal(url.protocol, 'https:');
  assert.equal(row.signals.v, 1);
  assert.equal(row.signals.url, row.url);
  assert.ok(sanitizeSignals(row.signals) !== null, `${row.id}: signals rejected by the extension validator`);
  return engine.parseHost(row.url);
}

describe('small synthetic build', () => {
  test('is deterministic (byte-identical files for the same seed)', () => {
    const again = buildSyntheticSet({ ...SMALL, data });
    assert.deepEqual(renderFiles(again), renderFiles(small));
    const other = buildSyntheticSet({ ...SMALL, data, seed: 'another-seed' });
    assert.notDeepEqual(renderFiles(other)['scam.jsonl'], renderFiles(small)['scam.jsonl']);
  });

  test('scam rows: every template and variant, look-alike hosts are never official', () => {
    const templates = new Set(small.scam.map((r) => r.template));
    assert.deepEqual([...templates].sort(), Object.keys(SCAM_TEMPLATES).sort());
    for (const row of small.scam) {
      const host = checkRow(row, 'scam');
      assert.ok(SCAM_VARIANTS.includes(row.variant), row.variant);
      assert.ok(!host.skip, `${row.url} must be analysable`);
      assert.equal(engine.brandIndex.officialBrandOf(host.registrableDomain), null, `${row.url} is an official domain`);
      assert.doesNotMatch(host.registrableDomain, RESTRICTED, `${row.url} uses a restricted suffix`);
      if (LOOKALIKE_VARIANTS.includes(row.variant)) assert.ok(row.brand, `${row.id} imitates a brand`);
    }
    const ids = small.scam.map((r) => r.id);
    assert.equal(new Set(ids).size, ids.length);
  });

  test('benign rows: official pages are on official domains, the others are brand-free', () => {
    const groups = new Set(small.benign.map((r) => r.group));
    assert.deepEqual([...groups].sort(), ['finance_blog', 'generic_shop', 'news_awareness', 'official']);
    for (const row of small.benign) {
      const host = checkRow(row, 'benign');
      if (row.group === 'official') assert.notEqual(engine.brandIndex.officialBrandOf(host.registrableDomain), null, `${row.url} should be official`);
    }
  });

  test('manifest records the generator hashes and counts', () => {
    assert.deepEqual(small.manifest.generator, generatorHashes());
    assert.equal(small.manifest.counts.scam, small.scam.length);
    assert.equal(small.manifest.counts.benign, small.benign.length);
    assert.match(small.manifest.holdOut, /lexicon\.json/);
  });
});

describe('committed synthetic set (evaluation/data/synthetic)', () => {
  const read = (name) => readFileSync(new URL(`evaluation/data/synthetic/${name}`, ROOT), 'utf8');
  const manifest = JSON.parse(read('manifest.json'));
  const scam = readJsonl(new URL('evaluation/data/synthetic/scam.jsonl', ROOT));
  const benign = readJsonl(new URL('evaluation/data/synthetic/benign.jsonl', ROOT));

  test('was produced by the current generator (else run node evaluation/build-synthetic.mjs)', () => {
    assert.deepEqual(manifest.generator, generatorHashes());
  });

  test('counts match the files and meet the size the report relies on', () => {
    assert.equal(scam.length, manifest.counts.scam);
    assert.equal(benign.length, manifest.counts.benign);
    assert.ok(scam.filter((r) => LOOKALIKE_VARIANTS.includes(r.variant)).length >= 900);
    assert.ok(benign.length >= 500);
    assert.equal(new Set([...scam, ...benign].map((r) => r.id)).size, scam.length + benign.length);
  });

  test('no scam row sits on an official domain or a restricted suffix', () => {
    for (const row of scam) {
      const host = engine.parseHost(row.url);
      assert.equal(engine.brandIndex.officialBrandOf(host.registrableDomain), null, row.url);
      assert.doesNotMatch(host.registrableDomain ?? '', RESTRICTED, row.url);
    }
  });
});
