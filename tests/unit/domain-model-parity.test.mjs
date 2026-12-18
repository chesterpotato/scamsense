/**
 * Python/JS parity of the domain-pattern model (design spec §2.9).
 *
 * tests/fixtures/domain-model-parity.json holds ~300 registrable domains with the features,
 * p and topFeatures that the Python reference (evaluation/lib) computes with the shipped
 * extension/data/domain-model.json. The extension must reproduce the features exactly and p
 * to within 1e-9, otherwise the evaluated model is not the model users get. Regenerate the
 * fixture after retraining:
 *   evaluation/.venv/bin/python -I evaluation/train_domain_model.py --parity-only
 *
 * The JS checks skip with a message when the extension modules are not present.
 *
 * Run: node --test tests/unit/domain-model-parity.test.mjs
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = new URL('../../', import.meta.url);
const MAX_MODEL_BYTES = 700_000;
const MIN_CASES = 250;
const MAX_REPORTED = 5;
const FEATURE = /^(g:[^\n]{3,5}|tld:[a-z0-9.-]+|len:(0-4|5-8|9-12|13-16|17-24|25\+)|dig:(0|1-2|3-4|5\+)|hyp:[0-3])$/u;

const readFile = (relative) => readFileSync(new URL(relative, ROOT));
const modelBytes = readFile('extension/data/domain-model.json');
const modelJson = JSON.parse(modelBytes.toString('utf8'));
const fixture = JSON.parse(readFile('tests/fixtures/domain-model-parity.json').toString('utf8'));

async function importIfPresent(relative) {
  const url = new URL(relative, ROOT);
  return existsSync(fileURLToPath(url)) ? import(url.href) : null;
}

const domainModel = await importIfPresent('extension/src/core/domain-model.js');
const domainJs = await importIfPresent('extension/src/core/domain.js');
const pslJs = await importIfPresent('extension/src/core/psl.js');
const SKIP_MODEL = domainModel ? false : 'extension/src/core/domain-model.js is missing: JS model parity not checked';
const SKIP_HOST = domainJs && pslJs ? false : 'extension/src/core/domain.js or psl.js is missing: PSL parity not checked';

const label = ({ sld, publicSuffix }) => `${sld}.${publicSuffix}`;
const display = (feature) => feature.replace(/^g:/, '').replace(/^\^/, '').replace(/\$$/, '');
const isFiniteNumber = (value) => typeof value === 'number' && Number.isFinite(value);

/** Fails with the first few mismatching cases instead of stopping at the first one. */
function assertNoMismatch(mismatches, what) {
  assert.equal(mismatches.length, 0,
    `${mismatches.length} of ${fixture.cases.length} cases differ in ${what}, e.g.\n` +
    mismatches.slice(0, MAX_REPORTED).map((m) => JSON.stringify(m)).join('\n'));
}

describe('domain model file and parity fixture', () => {
  test('model file has the spec §2.9 shape and fits the size budget', () => {
    assert.ok(modelBytes.length <= MAX_MODEL_BYTES, `${modelBytes.length} bytes > ${MAX_MODEL_BYTES}`);
    assert.equal(modelJson.kind, 'logreg-binary-features');
    assert.match(modelJson.version, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(isFiniteNumber(modelJson.intercept));
    const weights = Object.entries(modelJson.weights);
    assert.ok(weights.length > 1000, 'weights');
    for (const [feature, weight] of weights) {
      assert.match(feature, FEATURE, `feature ${feature}`);
      assert.ok(isFiniteNumber(weight) && weight !== 0, `weight of ${feature}`);
    }
    const { high, medium, low } = modelJson.thresholds;
    assert.ok(low > 0 && low <= medium && medium <= high && high < 1, 'thresholds');
    for (const key of ['positives', 'negatives', 'cutoff', 'notes']) assert.ok(key in modelJson.training, `training.${key}`);
    assert.ok(modelJson.metrics.test.rocAuc > 0.5);
  });

  test('fixture was generated from the shipped model', () => {
    const sha256 = createHash('sha256').update(modelBytes).digest('hex');
    assert.equal(fixture.modelSha256, sha256,
      'model changed: run `evaluation/.venv/bin/python -I evaluation/train_domain_model.py --parity-only`');
    assert.equal(fixture.modelVersion, modelJson.version);
    assert.ok(fixture.tolerance > 0 && fixture.tolerance <= 1e-9);
  });

  test('fixture covers punycode, digits, hyphens, short and long labels and multi-label suffixes', () => {
    const cases = fixture.cases;
    assert.ok(cases.length >= MIN_CASES, `${cases.length} cases`);
    assert.equal(new Set(cases.map(label)).size, cases.length, 'duplicate cases');
    const some = (what, predicate) => assert.ok(cases.some(predicate), what);
    some('punycode label', (c) => c.sld.startsWith('xn--'));
    some('punycode suffix', (c) => c.publicSuffix.startsWith('xn--'));
    some('5+ digits', (c) => c.features.includes('dig:5+'));
    some('3+ hyphens', (c) => c.features.includes('hyp:3'));
    some('one-character label', (c) => c.sld.length === 1);
    some('25+ characters', (c) => c.features.includes('len:25+'));
    some('multi-label suffix', (c) => c.publicSuffix.includes('.'));
    some('Taiwanese suffix', (c) => c.publicSuffix === 'com.tw');
    some('high level', (c) => c.p >= modelJson.thresholds.high);
    some('below low', (c) => c.p < modelJson.thresholds.low);
    for (const level of ['0-4', '5-8', '9-12', '13-16', '17-24', '25+']) some(`len:${level}`, (c) => c.features.includes(`len:${level}`));
  });
});

describe('JS inference matches the Python reference', () => {
  test('extractFeatures() returns the same sorted feature list', { skip: SKIP_MODEL }, () => {
    const mismatches = fixture.cases
      .filter((c) => JSON.stringify(domainModel.extractFeatures(c.sld, c.publicSuffix)) !== JSON.stringify(c.features))
      .map((c) => ({ domain: label(c), js: domainModel.extractFeatures(c.sld, c.publicSuffix), python: c.features }));
    assertNoMismatch(mismatches, 'features');
  });

  test(`score().p agrees to within ${fixture.tolerance}`, { skip: SKIP_MODEL }, () => {
    const model = domainModel.createDomainModel(modelJson);
    const mismatches = [];
    for (const c of fixture.cases) {
      const result = model.score({ sld: c.sld, publicSuffix: c.publicSuffix, registrableDomain: label(c), isIp: false });
      if (!result || !(Math.abs(result.p - c.p) < fixture.tolerance)) mismatches.push({ domain: label(c), js: result?.p, python: c.p });
    }
    assertNoMismatch(mismatches, 'p');
  });

  test('score().topFeatures name the same n-grams with the same weights', { skip: SKIP_MODEL }, () => {
    const model = domainModel.createDomainModel(modelJson);
    const normalise = (list) => list.map(({ feature, weight }) => [display(feature), weight]);
    const mismatches = [];
    for (const c of fixture.cases) {
      const js = normalise(model.score({ sld: c.sld, publicSuffix: c.publicSuffix, isIp: false }).topFeatures);
      if (JSON.stringify(js) !== JSON.stringify(normalise(c.topFeatures))) mismatches.push({ domain: label(c), js, python: normalise(c.topFeatures) });
    }
    assertNoMismatch(mismatches, 'topFeatures');
  });

  test('parseHostInfo() splits every domain into the same sld and public suffix', { skip: SKIP_HOST }, () => {
    const psl = pslJs.parsePsl(readFile('extension/data/public_suffix_list.dat').toString('utf8'));
    const mismatches = [];
    for (const c of fixture.cases) {
      const info = domainJs.parseHostInfo(`https://${label(c)}/`, { psl });
      if (info?.sld !== c.sld || info?.publicSuffix !== c.publicSuffix) {
        mismatches.push({ domain: label(c), js: info?.skip ? info : [info?.sld, info?.publicSuffix], python: [c.sld, c.publicSuffix] });
      }
    }
    assertNoMismatch(mismatches, 'the public-suffix split');
  });
});
