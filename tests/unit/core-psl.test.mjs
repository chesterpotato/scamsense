import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { getPublicSuffix, getRegistrableDomain, lookupHost, parsePsl } from '../../extension/src/core/psl.js';
import { pslText } from '../fixtures/core/helpers.mjs';

const rules = parsePsl(pslText);

describe('psl: real public_suffix_list.dat', () => {
  test('parses every rule once', () => {
    assert.ok(rules.size > 9000, `only ${rules.size} rules`);
  });

  const cases = [
    // host, registrable domain, public suffix, private?
    ['www.cathaybk.com.tw', 'cathaybk.com.tw', 'com.tw', false],
    ['cathaybk.com.tw', 'cathaybk.com.tw', 'com.tw', false],
    ['ebank.esunbank.com', 'esunbank.com', 'com', false],
    ['www.mvdis.gov.tw', 'mvdis.gov.tw', 'gov.tw', false],
    ['foo.github.io', 'foo.github.io', 'github.io', true],
    ['a.b.foo.github.io', 'foo.github.io', 'github.io', true],
    ['my-shop.pages.dev', 'my-shop.pages.dev', 'pages.dev', true],
    ['a.b.example.co.uk', 'example.co.uk', 'co.uk', false],
    ['example.unknowntld', 'example.unknowntld', 'unknowntld', false],
    ['shop.example.shop', 'example.shop', 'shop', false],
  ];
  for (const [host, registrable, suffix, isPrivate] of cases) {
    test(`${host} -> ${registrable}`, () => {
      assert.equal(getRegistrableDomain(host, rules), registrable);
      assert.deepEqual(getPublicSuffix(host, rules), { suffix, isPrivate });
    });
  }

  test('a public suffix itself has no registrable domain', () => {
    for (const host of ['com', 'com.tw', 'github.io', 'co.uk', 'xn--kpry57d']) {
      assert.equal(getRegistrableDomain(host, rules), null, host);
    }
  });

  test('wildcard and exception rules (*.ck, !www.ck)', () => {
    assert.deepEqual(getPublicSuffix('foo.ck', rules), { suffix: 'foo.ck', isPrivate: false });
    assert.equal(getRegistrableDomain('foo.ck', rules), null);
    assert.equal(getRegistrableDomain('shop.foo.ck', rules), 'shop.foo.ck');
    assert.equal(getRegistrableDomain('www.ck', rules), 'www.ck');
    assert.equal(getRegistrableDomain('a.www.ck', rules), 'www.ck');
    assert.equal(getPublicSuffix('www.ck', rules).suffix, 'ck');
  });

  test('wildcard and exception rules (*.kobe.jp, !city.kobe.jp)', () => {
    assert.equal(getRegistrableDomain('b.kobe.jp', rules), null);
    assert.equal(getRegistrableDomain('a.b.kobe.jp', rules), 'a.b.kobe.jp');
    assert.equal(getRegistrableDomain('city.kobe.jp', rules), 'city.kobe.jp');
    assert.equal(getRegistrableDomain('www.city.kobe.jp', rules), 'city.kobe.jp');
  });

  test('Unicode rules match punycode hosts (台灣, 公司.香港)', () => {
    // 例子.台灣
    assert.equal(getRegistrableDomain('xn--fsqu00a.xn--kpry57d', rules), 'xn--fsqu00a.xn--kpry57d');
    assert.deepEqual(getPublicSuffix('xn--fsqu00a.xn--kpry57d', rules), { suffix: 'xn--kpry57d', isPrivate: false });
    // www.公司.香港: "公司.香港" is a rule of its own.
    assert.equal(getRegistrableDomain('www.xn--55qx5d.xn--j6w193g', rules), 'www.xn--55qx5d.xn--j6w193g');
    assert.equal(getPublicSuffix('a.www.xn--55qx5d.xn--j6w193g', rules).suffix, 'xn--55qx5d.xn--j6w193g');
    // Unicode input is converted first.
    assert.equal(getRegistrableDomain('www.例子.台灣', rules), 'xn--fsqu00a.xn--kpry57d');
  });

  test('公司.台灣: only 台灣 is a rule in the current list, so 公司.台灣 is registrable', () => {
    assert.equal(getRegistrableDomain('shop.xn--55qx5d.xn--kpry57d', rules), 'xn--55qx5d.xn--kpry57d');
    assert.equal(getRegistrableDomain('shop.公司.台灣', rules), 'xn--55qx5d.xn--kpry57d');
  });

  test('host normalisation: upper case and a trailing dot', () => {
    assert.equal(getRegistrableDomain('WWW.CathayBK.com.tw.', rules), 'cathaybk.com.tw');
  });

  test('malformed hosts return null', () => {
    for (const host of ['', '.', 'a..b.com', '.example.com', null, 42]) {
      assert.equal(lookupHost(host, rules), null, String(host));
      assert.equal(getPublicSuffix(host, rules), null);
      assert.equal(getRegistrableDomain(host, rules), null);
    }
  });

  test('lookups need rules from parsePsl()', () => {
    assert.throws(() => getRegistrableDomain('example.com', null), TypeError);
    assert.throws(() => parsePsl(null), TypeError);
  });

  test('lookups are fast (100,000 hosts well under a second)', () => {
    const hosts = ['www.cathaybk.com.tw', 'a.b.c.d.example.co.uk', 'foo.github.io', 'x.y.z.unknown', 'shop.xn--55qx5d.xn--kpry57d'];
    const started = performance.now();
    for (let i = 0; i < 100_000; i++) lookupHost(hosts[i % hosts.length], rules);
    assert.ok(performance.now() - started < 1000);
  });
});

describe('psl: algorithm on a synthetic list', () => {
  const synthetic = parsePsl(
    [
      '// ===BEGIN ICANN DOMAINS===',
      'tw',
      'com.tw',
      '台灣',
      '公司.台灣   trailing text after whitespace is ignored',
      '*.wild.test',
      '!keep.wild.test',
      'UPPER.TEST',
      '!bad.*.rule',
      '*.*.double',
      '// ===END ICANN DOMAINS===',
      '// ===BEGIN PRIVATE DOMAINS===',
      'blogspot.com.tw',
      '*.sandbox.example',
      '// ===END PRIVATE DOMAINS===',
    ].join('\r\n'),
  );

  test('Unicode second-level rule 公司.台灣 is matched in punycode form', () => {
    assert.deepEqual(lookupHost('shop.xn--55qx5d.xn--kpry57d', synthetic), {
      publicSuffix: 'xn--55qx5d.xn--kpry57d',
      isPrivate: false,
      registrableDomain: 'shop.xn--55qx5d.xn--kpry57d',
    });
    assert.equal(getRegistrableDomain('xn--55qx5d.xn--kpry57d', synthetic), null);
  });

  test('PRIVATE section rules are flagged', () => {
    assert.deepEqual(getPublicSuffix('me.blogspot.com.tw', synthetic), { suffix: 'blogspot.com.tw', isPrivate: true });
    assert.deepEqual(getPublicSuffix('a.b.sandbox.example', synthetic), { suffix: 'b.sandbox.example', isPrivate: true });
    assert.deepEqual(getPublicSuffix('shop.com.tw', synthetic), { suffix: 'com.tw', isPrivate: false });
  });

  test('wildcard needs one more label; exception wins over wildcard', () => {
    assert.equal(getRegistrableDomain('x.wild.test', synthetic), null);
    assert.equal(getRegistrableDomain('a.x.wild.test', synthetic), 'a.x.wild.test');
    assert.equal(getRegistrableDomain('keep.wild.test', synthetic), 'keep.wild.test');
    assert.equal(getRegistrableDomain('deep.keep.wild.test', synthetic), 'keep.wild.test');
  });

  test('unknown TLDs use the implicit "*" rule', () => {
    assert.deepEqual(lookupHost('www.example.zz', synthetic), { publicSuffix: 'zz', isPrivate: false, registrableDomain: 'example.zz' });
  });

  test('rules are case-insensitive and unsupported wildcard positions are skipped', () => {
    assert.equal(getRegistrableDomain('a.upper.test', synthetic), 'a.upper.test');
    assert.equal(getPublicSuffix('a.b.double', synthetic).suffix, 'double');
    assert.equal(synthetic.size, 9);
  });
});
