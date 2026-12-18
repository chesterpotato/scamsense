import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { createBrandIndex, LOOKALIKE_TYPES } from '../../extension/src/core/brand-index.js';
import { parseHostInfo } from '../../extension/src/core/domain.js';
import { parsePsl } from '../../extension/src/core/psl.js';
import { createSkeletonizer, damerauLevenshtein } from '../../extension/src/core/similarity.js';
import { compactText, normalizeText } from '../../extension/src/core/text.js';
import { confusables, fixture, pslText } from '../fixtures/core/helpers.mjs';

const psl = parsePsl(pslText);
const skeleton = createSkeletonizer(confusables);
const brandsJson = fixture('brands.json');
const index = createBrandIndex(brandsJson, { psl, skeleton });

function hostOf(url) {
  const info = parseHostInfo(url, { psl });
  assert.equal(info.skip, undefined, `${url} was skipped`);
  return info;
}
const lookalikes = (url, idx = index) => idx.findLookalikes(hostOf(url));
const summary = (url, idx = index) => lookalikes(url, idx).map((m) => `${m.type}:${m.brandId}`);
const custom = (brands, extra = {}) => createBrandIndex({ genericTokens: ['shop', 'online'], ...extra, brands }, { psl, skeleton });

describe('brand index: construction', () => {
  test('loads the fixture brands with their official domains', () => {
    assert.equal(index.size, brandsJson.brands.length);
    const cathay = index.getBrand('cathaybk');
    assert.equal(cathay.name, '國泰世華銀行');
    assert.deepEqual(cathay.domains, ['cathaybk.com.tw', 'cathayholdings.com']);
    assert.deepEqual(cathay.tokens, ['cathaybk']);
    assert.equal(cathay.tldSwap, true);
    assert.ok(Object.isFrozen(cathay) && Object.isFrozen(cathay.domains));
    assert.equal(index.getBrand('nope'), null);
  });

  test('official lookups cover domains and infraDomains, never platform domains', () => {
    assert.equal(index.officialBrandOf('cathaybk.com.tw').id, 'cathaybk');
    assert.equal(index.officialBrandOf('gstatic.com').id, 'google');
    assert.equal(index.officialBrandOf('fb.com').id, 'facebook');
    assert.equal(index.officialBrandOf('sharepoint.com'), null);
    assert.equal(index.officialBrandOf('cathaybk-login.com'), null);
    assert.equal(index.officialBrandOf(null), null);
    const google = index.getBrand('google');
    assert.deepEqual(google.infraDomains, ['gstatic.com', 'googletagmanager.com', 'youtu.be']);
    assert.deepEqual(google.noTypo, ['gmail']);
    assert.equal(google.tldSwap, false);
  });

  test('platform domains and user-content hosts', () => {
    assert.equal(index.isPlatformDomain('sharepoint.com'), true);
    assert.equal(index.isPlatformDomain('google.com'), false);
    assert.equal(index.isUserContentHost('docs.google.com'), true);
    assert.equal(index.isUserContentHost('x.sites.google.com'), true);
    assert.equal(index.isUserContentHost('google.com'), false);
    assert.equal(index.isUserContentHost('evil-docs.google.com'), false);
    assert.equal(index.isUserContentHost(null), false);
  });

  test('generic tokens', () => {
    assert.equal(index.isGenericToken('LINE'), true);
    assert.equal(index.isGenericToken('cathaybk'), false);
  });

  test('malformed data degrades instead of throwing', () => {
    const idx = custom([
      null,
      'junk',
      { id: 'Bad ID', domains: ['bad.com'] },
      { id: 'nodomains', domains: [] },
      { id: 'alpha', domains: ['WWW.Alpha-Brand.COM.', 'https://x.com/path', 42], tokens: 'alpha' },
      { id: 'alpha', domains: ['dupe-id.com'] },
      { id: 'beta', domains: ['alpha-brand.com', 'beta-brand.com'], infraDomains: ['beta-brand.com', 'beta-cdn.net'], tokens: ['Beta', 'bb', 'shop', 'beta-brand'] },
      { id: 'gamma', domains: ['github.io', 'gammaco.github.io'] },
    ]);
    assert.deepEqual(idx.brands.map((b) => b.id), ['alpha', 'beta', 'gamma']);
    assert.deepEqual(idx.getBrand('alpha').domains, ['alpha-brand.com']);
    assert.deepEqual(idx.getBrand('alpha').tokens, ['alpha-brand']); // derived: `tokens` is not an array
    assert.deepEqual(idx.getBrand('beta').domains, ['beta-brand.com']); // alpha-brand.com keeps its first owner
    assert.deepEqual(idx.getBrand('beta').infraDomains, ['beta-cdn.net']);
    assert.deepEqual(idx.getBrand('beta').tokens, ['beta', 'beta-brand']); // too short / generic dropped
    assert.deepEqual(idx.getBrand('gamma').domains, ['gammaco.github.io']); // a public suffix is no domain
    assert.equal(createBrandIndex(null, { psl, skeleton }).size, 0);
  });

  test('requires psl and skeleton', () => {
    assert.throws(() => createBrandIndex(brandsJson, { skeleton }), TypeError);
    assert.throws(() => createBrandIndex(brandsJson, { psl }), TypeError);
  });
});

describe('brand index: lookalike_homoglyph', () => {
  test('Cyrillic, digit and rn/m tricks are caught', () => {
    assert.deepEqual(summary('http://xn--pple-43d.com/'), ['lookalike_homoglyph:apple']);
    assert.deepEqual(summary('https://paypa1.com/'), ['lookalike_homoglyph:paypal']);
    assert.deepEqual(summary('https://rnomoshop.com.tw/'), ['lookalike_homoglyph:momo']);
    assert.deepEqual(summary('https://g00gle.com.tw/'), ['lookalike_homoglyph:google']);
    const [match] = lookalikes('http://xn--pple-43d.com/');
    assert.deepEqual(match, { type: 'lookalike_homoglyph', brandId: 'apple', brandName: 'Apple', official: 'apple.com', token: 'apple', matched: '\u0430pple', distance: 0 });
  });

  test('homoglyphs are not affected by noTypo', () => {
    assert.deepEqual(summary('https://gmai1.com/'), ['lookalike_homoglyph:google']);
  });

  test('official labels shorter than 4 characters are not matched', () => {
    const idx = custom([{ id: 'oko', domains: ['oko.com'], tokens: [] }]);
    assert.deepEqual(summary('https://0ko.com/', idx), []);
  });
});

describe('brand index: lookalike_typo', () => {
  test('one edit on labels of 5+ characters', () => {
    assert.deepEqual(summary('https://cathaybkk.com/'), ['lookalike_typo:cathaybk']);
    assert.deepEqual(summary('https://esunbnak.com/'), ['lookalike_typo:esunbank']);
    assert.deepEqual(summary('https://momoshoop.com.tw/'), ['lookalike_typo:momo']);
    const [match] = lookalikes('https://esunbnak.com/');
    assert.equal(match.distance, 1);
    assert.equal(match.official, 'esunbank.com');
  });

  test('two edits only on labels of 10+ characters', () => {
    assert.equal(damerauLevenshtein('taishnbnk', 'taishinbank'), 2);
    assert.deepEqual(summary('https://taishnbnk.com/'), ['lookalike_typo:taishinbank']);
    assert.equal(damerauLevenshtein('cahtaybkk', 'cathaybk'), 2);
    assert.deepEqual(summary('https://cahtaybkk.com/'), []);
  });

  test('hyphen tricks compare without hyphens and report the true distance', () => {
    const [match] = lookalikes('https://ca-thay-bk.com/');
    assert.equal(match.type, 'lookalike_typo');
    assert.equal(match.distance, 2);
  });

  test('skipped for noTypo labels and stop words', () => {
    assert.deepEqual(summary('https://gmaii.com/'), []);
    assert.deepEqual(summary('https://paypals.com/'), []); // stop word: no typo and no combo
  });

  test('distance 1 on a short label is ignored', () => {
    assert.deepEqual(summary('https://fetx.net.tw/'), []);
  });

  test('generic official labels are no typo targets', () => {
    // books.com.tw, office.com and live.com have generic labels: boots.com, offices.com
    // and lives.com are ordinary sites, not typos of a brand.
    assert.deepEqual(summary('https://boots.com/'), []);
    assert.deepEqual(summary('https://offices.com/'), []);
    assert.deepEqual(summary('https://lives.com/'), []);
    // A non-generic label of the same brand is still a target.
    assert.deepEqual(summary('https://microsfot.com/'), ['lookalike_typo:microsoft']);
  });

  test('the hyphen-free comparison still needs a hyphen-free label of 5+ characters', () => {
    // "7-11" without its hyphen is "711": too short to call "711.nl" a typo.
    assert.deepEqual(summary('https://711.nl/'), []);
    // Long labels keep the hyphen trick.
    assert.deepEqual(summary('https://cathay-bk.com/').includes('lookalike_typo:cathaybk'), true);
  });
});

describe('brand index: lookalike_tld_swap', () => {
  test('same label under another suffix', () => {
    assert.deepEqual(summary('https://cathaybk.net/'), ['lookalike_tld_swap:cathaybk']);
    assert.deepEqual(summary('https://momoshop.com/'), ['lookalike_tld_swap:momo']);
  });

  test('not for brands with tldSwap false, generic labels or short labels', () => {
    assert.deepEqual(summary('https://shopee.ph/'), []);
    assert.deepEqual(summary('https://apple.net/'), []);
    assert.deepEqual(summary('https://books.com/'), []);
    assert.deepEqual(summary('https://fetc.com/'), []);
  });

  test('infra labels are no look-alike targets', () => {
    assert.deepEqual(summary('https://gstatic.net/'), []);
    assert.deepEqual(summary('https://googletagmanager.net/'), []);
  });
});

describe('brand index: lookalike_combo', () => {
  test('a brand token inside the label', () => {
    assert.deepEqual(summary('https://cathaybk-login.com/'), ['lookalike_combo:cathaybk']);
    assert.deepEqual(summary('https://secureesunbank.com/'), ['lookalike_combo:esunbank']);
    const [match] = lookalikes('https://cathaybk-login.com/');
    assert.deepEqual(match, { type: 'lookalike_combo', brandId: 'cathaybk', brandName: '國泰世華銀行', official: 'cathaybk.com.tw', token: 'cathaybk', matched: 'cathaybk-login', distance: 0 });
  });

  test('4-letter tokens only as a whole hyphen/digit-delimited part', () => {
    assert.deepEqual(summary('https://esun-service.cc/'), ['lookalike_combo:esunbank']);
    assert.deepEqual(summary('https://tw88esun.com/'), ['lookalike_combo:esunbank']);
    assert.deepEqual(summary('https://esunny.com/'), []);
  });

  test('generic tokens, stop words and platform domains do not match', () => {
    assert.deepEqual(summary('https://online-books.com/'), []);
    assert.deepEqual(summary('https://shoponline.com/'), []);
    assert.deepEqual(summary('https://googleplex.com/'), []);
    assert.deepEqual(summary('https://googleusercontent.com/'), []);
  });

  test('never on a domain that is official for any brand', () => {
    for (const url of ['https://www.cathaybk.com.tw/', 'https://cathaylife.com.tw/', 'https://microsoftonline.com/', 'https://www.facebook.com/cathaybk']) {
      assert.deepEqual(summary(url), [], url);
    }
    const idx = custom([
      { id: 'alpha', domains: ['examplebank.com'], tokens: ['examplebank'] },
      { id: 'beta', domains: ['examplebank-card.com'], tokens: ['examplecard'] },
    ]);
    assert.deepEqual(summary('https://examplebank-card.com/', idx), []);
    assert.deepEqual(summary('https://examplebank-login.com/', idx), ['lookalike_combo:alpha']);
  });
});

describe('brand index: lookalike_combo_typo', () => {
  test('a part one edit away from a token of 6+ characters', () => {
    assert.deepEqual(summary('https://pchone-shop.com/'), ['lookalike_combo_typo:pchome']);
    const [match] = lookalikes('https://cathaybc-login.com/');
    assert.deepEqual(match, { type: 'lookalike_combo_typo', brandId: 'cathaybk', brandName: '國泰世華銀行', official: 'cathaybk.com.tw', token: 'cathaybk', matched: 'cathaybc', distance: 1 });
  });

  test('short tokens and stop-word parts do not match', () => {
    assert.deepEqual(summary('https://fetx-pay.com/'), []);
    assert.deepEqual(summary('https://ecpax-pay.com/'), []);
    const idx = custom([{ id: 'pchome', domains: ['pchome.com.tw'], tokens: ['pchome'] }], { lookalikeStopWords: ['pchone'] });
    assert.deepEqual(summary('https://pchone-shop.com/', idx), []);
  });
});

describe('brand index: lookalike_subdomain', () => {
  test('tokens, official labels and official domains in subdomain labels', () => {
    assert.deepEqual(summary('https://cathaybk.secure-login.xyz/'), ['lookalike_subdomain:cathaybk']);
    assert.deepEqual(summary('https://ebank-cathaybk.example.com/'), ['lookalike_subdomain:cathaybk']);
    assert.deepEqual(summary('https://esun.example.com/'), ['lookalike_subdomain:esunbank']);
    assert.deepEqual(summary('https://7-11.evil.top/'), ['lookalike_subdomain:seven']); // official label, brand without tokens
    const [line] = lookalikes('https://line.me.verify-account.top/');
    assert.deepEqual([line.type, line.brandId, line.matched], ['lookalike_subdomain', 'line', 'line.me']);
    const [deep] = lookalikes('https://www.cathaybk.com.tw.evil.top/');
    assert.deepEqual([deep.type, deep.brandId], ['lookalike_subdomain', 'cathaybk']);
  });

  test('homoglyph subdomain labels', () => {
    const [match] = lookalikes('https://xn--pple-43d.example.com/');
    assert.deepEqual([match.type, match.brandId, match.matched], ['lookalike_subdomain', 'apple', '\u0430pple']);
  });

  test('still checked on platform domains', () => {
    assert.deepEqual(summary('https://cathaybk.sharepoint.com/sites/x'), ['lookalike_subdomain:cathaybk']);
  });

  test('generic labels, partial 4-letter tokens and stop words do not match', () => {
    assert.deepEqual(summary('https://line.example.com/'), []);
    assert.deepEqual(summary('https://www.example.com/'), []);
    assert.deepEqual(summary('https://esunny.example.com/'), []);
    const idx = custom([{ id: 'cathaybk', domains: ['cathaybk.com.tw'], tokens: ['cathaybk'] }], { lookalikeStopWords: ['cathaybk-news'] });
    assert.deepEqual(summary('https://cathaybk-news.example.com/', idx), []);
  });
});

describe('brand index: ranking', () => {
  test('one match per brand: the strongest, ties broken by type order', () => {
    assert.deepEqual(summary('https://cathaybk.cathaybk-login.com/'), ['lookalike_combo:cathaybk']);
    assert.deepEqual(summary('https://cathaybk.cathaybkk.com/'), ['lookalike_typo:cathaybk']);
    assert.deepEqual(LOOKALIKE_TYPES[0], 'lookalike_homoglyph');
  });

  test('several brands are all reported, strongest first', () => {
    assert.deepEqual(summary('https://esunbank.cathaybkk.com/'), ['lookalike_typo:cathaybk', 'lookalike_subdomain:esunbank']);
  });

  test('IP hosts have no look-alikes', () => {
    assert.deepEqual(summary('http://8.8.8.8/'), []);
    assert.deepEqual(index.findLookalikes(null), []);
  });
});

describe('brand index: path and keyword lookups', () => {
  test('findPathBrands uses tokens of 5+ characters', () => {
    assert.deepEqual(index.findPathBrands('/Cathaybk-Login/index.html'), [{ brandId: 'cathaybk', brandName: '國泰世華銀行', token: 'cathaybk', official: 'cathaybk.com.tw' }]);
    assert.deepEqual(index.findPathBrands('/esun/login'), []);
    assert.deepEqual(index.findPathBrands('/'), []);
    assert.deepEqual(index.findPathBrands(null), []);
  });

  test('matchKeywords returns each brand once', () => {
    const text = '國泰世華 Cathay United Bank 與 玉山銀行 合作；E.SUN Bank';
    assert.deepEqual(index.matchKeywords(normalizeText(text), compactText(text)), ['cathaybk', 'esunbank']);
    assert.deepEqual(index.matchKeywords(normalizeText('cathay united bankers'), compactText('cathay united bankers')), []);
  });
});

describe('brand index: performance', () => {
  test('< 1 ms per host with 200 brands / 400 official domains', () => {
    let seed = 99;
    const random = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
    const letters = 'abcdefghijklmnopqrstuvwxyz';
    const word = (min, max) => Array.from({ length: min + Math.floor(random() * (max - min + 1)) }, () => letters[Math.floor(random() * 26)]).join('');
    const brands = Array.from({ length: 200 }, (_, i) => {
      const label = `${word(5, 10)}${i}`;
      return { id: `b${i}`, name: `品牌${i}`, domains: [`${label}.com`, `${label}.com.tw`], tokens: [label], keywords: [`品牌${i}`] };
    });
    const idx = createBrandIndex({ genericTokens: [], brands }, { psl, skeleton });
    assert.equal(idx.size, 200);
    const hosts = Array.from({ length: 2000 }, () => hostOf(`https://${word(2, 6)}.${word(4, 16)}-${word(3, 8)}.com/`));
    const started = performance.now();
    for (const host of hosts) idx.findLookalikes(host);
    const perHost = (performance.now() - started) / hosts.length;
    assert.ok(perHost < 1, `${perHost.toFixed(3)} ms per host`);
  });
});
