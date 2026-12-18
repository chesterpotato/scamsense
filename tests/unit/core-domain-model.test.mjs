import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { bucket, createDomainModel, displayFeature, extractFeatures } from '../../extension/src/core/domain-model.js';
import { parseHostInfo } from '../../extension/src/core/domain.js';
import { parsePsl } from '../../extension/src/core/psl.js';
import { fixture, pslText } from '../fixtures/core/helpers.mjs';

const psl = parsePsl(pslText);
const host = (url) => parseHostInfo(url, { psl });
const modelJson = fixture('domain-model.json');

describe('domain model: feature extraction (spec §2.9)', () => {
  test('bucket labels', () => {
    const len = [4, 8, 12, 16, 24];
    assert.deepEqual([0, 4, 5, 8, 9, 12, 13, 16, 17, 24, 25, 60].map((x) => bucket(x, len)), ['0-4', '0-4', '5-8', '5-8', '9-12', '9-12', '13-16', '13-16', '17-24', '17-24', '25+', '25+']);
    const digits = [0, 2, 4];
    assert.deepEqual([0, 1, 2, 3, 4, 5, 9].map((x) => bucket(x, digits)), ['0', '1-2', '1-2', '3-4', '3-4', '5+', '5+']);
  });

  // Golden outputs produced by the Python trainer (evaluation/lib/features.py).
  const golden = [
    ['ab', 'com', ['dig:0', 'g:^ab', 'g:^ab$', 'g:ab$', 'hyp:0', 'len:0-4', 'tld:com']],
    ['tgr91344', 'com', ['dig:5+', 'g:134', 'g:1344', 'g:1344$', 'g:344', 'g:344$', 'g:44$', 'g:913', 'g:9134', 'g:91344', 'g:^tg', 'g:^tgr', 'g:^tgr9', 'g:gr9', 'g:gr91', 'g:gr913', 'g:r91', 'g:r913', 'g:r9134', 'g:tgr', 'g:tgr9', 'g:tgr91', 'hyp:0', 'len:5-8', 'tld:com']],
    ['navers-shop', 'com.tw', ['dig:0', 'g:-sh', 'g:-sho', 'g:-shop', 'g:^na', 'g:^nav', 'g:^nave', 'g:ave', 'g:aver', 'g:avers', 'g:ers', 'g:ers-', 'g:ers-s', 'g:hop', 'g:hop$', 'g:nav', 'g:nave', 'g:naver', 'g:op$', 'g:rs-', 'g:rs-s', 'g:rs-sh', 'g:s-s', 'g:s-sh', 'g:s-sho', 'g:sho', 'g:shop', 'g:shop$', 'g:ver', 'g:vers', 'g:vers-', 'hyp:1', 'len:9-12', 'tld:com.tw']],
  ];
  for (const [sld, suffix, expected] of golden) {
    test(`${sld}.${suffix} matches the Python trainer`, () => {
      assert.deepEqual(extractFeatures(sld, suffix), expected);
    });
  }

  test('hyphens are capped at 3 and punycode labels stay ASCII', () => {
    assert.ok(extractFeatures('a-b-c-d-e', 'com').includes('hyp:3'));
    const features = extractFeatures('xn--pple-43d', 'com');
    assert.ok(features.includes('g:^xn-'));
    assert.ok(features.includes('dig:1-2'));
  });

  test('displayFeature strips the prefix and boundary markers', () => {
    assert.equal(displayFeature('g:^on'), 'on');
    assert.equal(displayFeature('g:88$'), '88');
    assert.equal(displayFeature('g:shop'), 'shop');
  });
});

describe('domain model: scoring', () => {
  const model = createDomainModel(modelJson);

  test('p = sigmoid(intercept + sum of present weights)', () => {
    // wealth-elite888.vip: g:888 2.2, g:88$ 1.4, tld:vip 2.1, len:13-16 0.3, dig:3-4 1.1, hyp:1 0.2
    const result = model.score(host('https://wealth-elite888.vip/'));
    const z = -4 + 2.2 + 1.4 + 2.1 + 0.3 + 1.1 + 0.2;
    assert.ok(Math.abs(result.p - 1 / (1 + Math.exp(-z))) < 1e-12);
    assert.deepEqual(result.topFeatures, [{ feature: 'g:888', weight: 2.2 }, { feature: 'g:88$', weight: 1.4 }]);
  });

  test('topFeatures keeps the three strongest positive n-grams', () => {
    const result = model.score(host('https://tgr91344.com/'));
    assert.deepEqual(result.topFeatures.map((f) => f.feature), ['g:134', 'g:^tg', 'g:913']);
  });

  test('extreme sums stay finite', () => {
    const big = createDomainModel({ ...modelJson, intercept: 800 });
    assert.equal(big.score(host('https://example.com/')).p, 1);
    const small = createDomainModel({ ...modelJson, intercept: -800 });
    assert.equal(small.score(host('https://example.com/')).p, 0);
  });

  test('null for IP hosts', () => {
    assert.equal(model.score(host('http://8.8.8.8/')), null);
    assert.equal(model.score(null), null);
  });

  test('exposes version and thresholds', () => {
    assert.equal(model.version, '2026-12-18-fixture');
    assert.deepEqual(model.thresholds, { high: 0.95, medium: 0.85, low: 0.7 });
    assert.ok(Object.isFrozen(model));
  });
});

describe('domain model: validation', () => {
  test('malformed model files throw TypeError', () => {
    const bad = [
      null,
      [],
      { ...modelJson, kind: 'other' },
      { ...modelJson, intercept: 'x' },
      { ...modelJson, intercept: Infinity },
      { ...modelJson, weights: null },
      { ...modelJson, weights: { 'g:abc': 'heavy' } },
      { ...modelJson, weights: { 'g:abc': NaN } },
      { ...modelJson, thresholds: null },
      { ...modelJson, thresholds: { high: 0.5, medium: 0.8, low: 0.7 } },
      { ...modelJson, thresholds: { high: 1, medium: 0.8, low: 0.7 } },
      { ...modelJson, thresholds: { high: 0.9, medium: 0.8 } },
    ];
    for (const json of bad) assert.throws(() => createDomainModel(json), TypeError, JSON.stringify(json)?.slice(0, 80));
  });
});
