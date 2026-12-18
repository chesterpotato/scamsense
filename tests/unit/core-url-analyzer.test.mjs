import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { createBrandIndex } from '../../extension/src/core/brand-index.js';
import { DEFAULT_CONFIG } from '../../extension/src/core/config.js';
import { createDomainModel } from '../../extension/src/core/domain-model.js';
import { parseHostInfo } from '../../extension/src/core/domain.js';
import { parsePsl } from '../../extension/src/core/psl.js';
import { createSkeletonizer } from '../../extension/src/core/similarity.js';
import { analyzeUrl, prepareTlds } from '../../extension/src/core/url-analyzer.js';
import { confusables, fixture, pslText, tlds as tldsJson } from '../fixtures/core/helpers.mjs';

const psl = parsePsl(pslText);
const index = createBrandIndex(fixture('brands.json'), { psl, skeleton: createSkeletonizer(confusables) });
const tlds = prepareTlds(tldsJson);
const model = createDomainModel(fixture('domain-model.json'));

/** Runs analyzeUrl with the context the engine would build. */
function run(url, { domainModel = null, demoMode = false, tldData = tlds, ...overrides } = {}) {
  const host = parseHostInfo(url, { psl, demoMode });
  assert.equal(host.skip, undefined, `${url} was skipped`);
  const siteBrand = 'siteBrand' in overrides ? overrides.siteBrand : index.officialBrandOf(host.registrableDomain);
  const officialBrand = 'officialBrand' in overrides ? overrides.officialBrand : siteBrand;
  return analyzeUrl(host, { config: DEFAULT_CONFIG, brandIndex: index, tlds: tldData, domainModel, officialBrand, siteBrand });
}
const ids = (findings) => findings.map((f) => f.id).sort();
const find = (findings, id) => findings.find((f) => f.id === id);

describe('url analyzer: look-alike findings', () => {
  test('turn matches into findings with spec points and zh-TW text', () => {
    const findings = run('https://cathaybkk.com/');
    const typo = find(findings, 'lookalike_typo');
    assert.equal(typo.layer, 'url');
    assert.equal(typo.points, 45);
    assert.equal(typo.severity, 'high');
    assert.equal(typo.title, '網域與知名品牌官網極為相似');
    assert.equal(typo.detail, '「cathaybkk.com」與國泰世華銀行官方網域「cathaybk.com.tw」只差 1 個字元，可能是仿冒網站。');
    assert.deepEqual(typo.evidence, { brandId: 'cathaybk', brandName: '國泰世華銀行', official: 'cathaybk.com.tw', token: 'cathaybk', matched: 'cathaybkk', distance: 1 });
  });

  test('points per type follow spec §3.1', () => {
    const points = (url, id) => find(run(url), id)?.points;
    assert.equal(points('http://xn--pple-43d.com/', 'lookalike_homoglyph'), 55);
    assert.equal(points('https://cathaybk.net/', 'lookalike_tld_swap'), 30);
    assert.equal(points('https://cathaybk-login.com/', 'lookalike_combo'), 35);
    assert.equal(points('https://pchone-shop.com/', 'lookalike_combo_typo'), 30);
    assert.equal(points('https://cathaybk.example.com/', 'lookalike_subdomain'), 35);
  });

  test('the look-alike group is capped at 60 points', () => {
    const findings = run('https://esunbank.cathaybkk.com/');
    const group = findings.filter((f) => f.id.startsWith('lookalike_'));
    assert.deepEqual(group.map((f) => [f.id, f.points]), [['lookalike_typo', 45], ['lookalike_subdomain', 15]]);
    assert.equal(group[1].evidence.cappedFrom, 35);
    assert.equal(group.reduce((sum, f) => sum + f.points, 0), 60);
  });

  test('no impersonation rules on official domains', () => {
    assert.deepEqual(run('https://www.cathaybk.com.tw/cathaybk-login/'), []);
    assert.deepEqual(run('https://www.facebook.com/esunbank'), []);
  });

  test('user-content hosts: no look-alike or model rules, but brand_in_path still applies', () => {
    const google = index.getBrand('google');
    const findings = run('https://docs.google.com/forms/cathaybk-verify', { officialBrand: null, siteBrand: google, domainModel: model });
    assert.deepEqual(ids(findings), ['brand_in_path']);
    const own = run('https://sites.google.com/view/google-gmail-help', { officialBrand: null, siteBrand: google });
    assert.deepEqual(ids(own), []);
  });
});

describe('url analyzer: brand_in_path', () => {
  test('one low finding for brand tokens in the path', () => {
    const findings = run('https://foo.example.com/cathaybk/esunbank/login');
    const hit = find(findings, 'brand_in_path');
    assert.equal(hit.points, 8);
    assert.equal(hit.severity, 'low');
    assert.equal(hit.evidence.brandId, 'cathaybk');
    assert.deepEqual(hit.evidence.brandIds, ['cathaybk', 'esunbank']);
    assert.equal(findings.filter((f) => f.id === 'brand_in_path').length, 1);
  });

  test('short or generic tokens in the path do not count', () => {
    assert.equal(find(run('https://foo.example.com/esun/shop/line/'), 'brand_in_path'), undefined);
  });
});

describe('url analyzer: host-shape rules', () => {
  test('idn_mixed_script and punycode_domain', () => {
    const findings = run('http://xn--pple-43d.com/');
    assert.equal(find(findings, 'idn_mixed_script').points, 20);
    assert.deepEqual(find(findings, 'idn_mixed_script').evidence.scripts, ['latin', 'cyrillic']);
    assert.equal(find(findings, 'punycode_domain').points, 3);
    assert.equal(find(findings, 'punycode_domain').severity, 'info');
    // A legitimate Chinese IDN only gets the weak punycode signal.
    assert.deepEqual(ids(run('https://例子.台灣/')), ['punycode_domain']);
  });

  test('ip_host stops the remaining host rules', () => {
    const findings = run('http://203.0.113.9:8080/login');
    assert.deepEqual(ids(findings), ['ip_host', 'nonstandard_port']);
    assert.equal(find(findings, 'ip_host').points, 25);
    assert.deepEqual(ids(run('http://[2606:4700::1111]/')), ['ip_host']);
  });

  test('userinfo_in_url', () => {
    const hit = find(run('https://www.cathaybk.com.tw@evil.example.com/'), 'userinfo_in_url');
    assert.equal(hit.points, 15);
    assert.match(hit.detail, /「www\.cathaybk\.com\.tw」/);
  });

  test('nonstandard_port, but not 80/443 and not for demo hosts', () => {
    assert.equal(find(run('https://example.com:8443/'), 'nonstandard_port').points, 5);
    assert.equal(find(run('https://example.com:80/'), 'nonstandard_port'), undefined);
    assert.equal(find(run('http://example.com.localhost:8080/', { demoMode: true }), 'nonstandard_port'), undefined);
  });

  test('suspicious_tld uses the ratio tiers of tlds.json', () => {
    const points = (url) => find(run(url), 'suspicious_tld')?.points;
    assert.equal(points('https://example.shop/'), 12); // ratio 59
    assert.equal(points('https://example.top/'), 8); // ratio 19.6
    assert.equal(points('https://example.online/'), 5); // ratio 3.0
    assert.equal(points('https://example.com/'), undefined);
    assert.match(find(run('https://example.top/'), 'suspicious_tld').detail, /「\.top」.*20 倍/);
  });

  test('suspicious_tld falls back to the flat weight for the array form of the spec', () => {
    const flat = prepareTlds({ suspiciousTlds: ['top', 'XYZ'], freeHostingSuffixes: [] });
    assert.equal(find(run('https://example.xyz/', { tldData: flat }), 'suspicious_tld').points, 10);
    assert.equal(find(run('https://example.com/', { tldData: flat }), 'suspicious_tld'), undefined);
    const below = prepareTlds({ suspiciousTlds: { top: { ratio: 1.5 } }, suspiciousTldTiers: [{ minRatio: 3, points: 5 }] });
    assert.equal(find(run('https://example.top/', { tldData: below }), 'suspicious_tld'), undefined);
  });

  test('free_hosting needs a strict subdomain of the hosting suffix', () => {
    assert.equal(find(run('https://my-shop.github.io/'), 'free_hosting').points, 10);
    assert.equal(find(run('https://myblog.wordpress.com/'), 'free_hosting').evidence.suffix, 'wordpress.com');
    assert.equal(find(run('https://wordpress.com/'), 'free_hosting'), undefined);
  });

  test('deep_subdomain, long_hostname, many_hyphens, digit_heavy', () => {
    const findings = run('https://a.b.c.d.secure-account-verify-center88.com/');
    assert.equal(find(findings, 'deep_subdomain').points, 8);
    assert.equal(find(findings, 'many_hyphens').points, 6);
    assert.equal(find(run(`https://${'x'.repeat(40)}.example-domain.com/`), 'long_hostname').points, 5);
    assert.equal(find(run('https://tw1688shop.com/'), 'digit_heavy').points, 4);
    assert.equal(find(run('https://a.b.c.example.com/'), 'deep_subdomain'), undefined);
    assert.equal(find(run('https://one-two-three.com/'), 'many_hyphens'), undefined);
    assert.equal(find(run('https://shop123.com/'), 'digit_heavy'), undefined);
  });

  test('hyphen and digit counts ignore the punycode encoding', () => {
    // "88-tw-購物" is encoded as "xn--88-tw--nw0ox41o": 6 hyphens and 5 digits the user never sees.
    const findings = run('https://xn--88-tw--nw0ox41o.com/');
    assert.equal(find(findings, 'punycode_domain').evidence.hostname, 'xn--88-tw--nw0ox41o.com');
    assert.equal(find(findings, 'many_hyphens'), undefined);
    assert.equal(find(findings, 'digit_heavy'), undefined);
  });
});

describe('url analyzer: domain_pattern_model', () => {
  test('tiers follow the model thresholds', () => {
    const high = find(run('https://wealth-elite888.vip/', { domainModel: model }), 'domain_pattern_model');
    assert.equal(high.points, 30);
    assert.equal(high.severity, 'high');
    assert.equal(high.evidence.tier, 'high');
    assert.deepEqual(high.evidence.topFeatures.map((f) => f.feature), ['g:888', 'g:88$']);
    assert.match(high.detail, /「888」、「88」/);
    assert.equal(find(run('https://tgr91344.top/', { domainModel: model }), 'domain_pattern_model').points, 20);
    assert.equal(find(run('https://tgr91344.com/', { domainModel: model }), 'domain_pattern_model').points, 10);
    assert.equal(find(run('https://greenleaf-tea.com.tw/', { domainModel: model }), 'domain_pattern_model'), undefined);
  });

  test('not applied without a model, to IPs or to official domains', () => {
    assert.equal(find(run('https://wealth-elite888.vip/'), 'domain_pattern_model'), undefined);
    assert.equal(find(run('http://203.0.113.9/', { domainModel: model }), 'domain_pattern_model'), undefined);
    const official = { id: 'x', name: 'X' };
    assert.equal(find(run('https://wealth-elite888.vip/', { domainModel: model, officialBrand: official, siteBrand: official }), 'domain_pattern_model'), undefined);
  });
});

describe('url analyzer: input validation', () => {
  test('rejects skip results and non-objects', () => {
    assert.throws(() => analyzeUrl({ skip: true, reason: 'invalid_url' }, {}), TypeError);
    assert.throws(() => analyzeUrl(null, {}), TypeError);
  });

  test('works without brand index, tlds or model', () => {
    const host = parseHostInfo('https://cathaybk-login.top/', { psl });
    assert.deepEqual(analyzeUrl(host, {}), []);
  });
});
