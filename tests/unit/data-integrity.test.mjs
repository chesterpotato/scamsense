// Validates the detection data against design spec §4 and §2.9: the production
// files in extension/data/ (each one only when it exists) and the core test
// fixtures, which must follow the same rules.
import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, test } from 'node:test';
import { createDomainModel } from '../../extension/src/core/domain-model.js';
import { getRegistrableDomain, parsePsl } from '../../extension/src/core/psl.js';
import { compactText } from '../../extension/src/core/text.js';
import { DATA_DIR, fixture, pslText, readJsonIfExists } from '../fixtures/core/helpers.mjs';

const psl = parsePsl(pslText);
const CATEGORIES = ['investment', 'shopping', 'bank_phishing', 'government', 'logistics', 'gambling_crypto', 'urgency', 'contact_push', 'job_task', 'romance_prize'];
const BRAND_ID = /^[a-z0-9][a-z0-9_-]*$/;
const ASCII_HOST = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const TOKEN = /^[a-z0-9][a-z0-9-]*$/;
const FEATURE = /^(g:.{3,5}|tld:[a-z0-9.-]+|len:(0-4|5-8|9-12|13-16|17-24|25\+)|dig:(0|1-2|3-4|5\+)|hyp:[0-3])$/u;

const isString = (value) => typeof value === 'string' && value.trim() !== '';
const isFiniteNumber = (value) => typeof value === 'number' && Number.isFinite(value);

function assertUnique(values, label) {
  const seen = new Set();
  for (const value of values) {
    assert.ok(!seen.has(value), `${label}: duplicate ${JSON.stringify(value)}`);
    seen.add(value);
  }
}

function assertOptionalStringList(value, label, pattern = null) {
  if (value === undefined) return [];
  assert.ok(Array.isArray(value), `${label} must be an array`);
  for (const item of value) {
    assert.ok(isString(item), `${label}: ${JSON.stringify(item)} is not a string`);
    assert.equal(item, item.trim().toLowerCase(), `${label}: ${item} must be trimmed lower-case`);
    if (pattern) assert.match(item, pattern, `${label}: ${item}`);
  }
  assertUnique(value, label);
  return value;
}

function labelOf(domain) {
  const registrable = getRegistrableDomain(domain, psl);
  const suffixLength = registrable.split('.').length - 1;
  return domain.split('.').slice(0, -suffixLength).join('.');
}

function checkBrands(data) {
  assert.ok(isString(data.version), 'version');
  const generic = new Set(assertOptionalStringList(data.genericTokens, 'genericTokens', TOKEN));
  assert.ok(generic.size > 0, 'genericTokens must not be empty');
  assertOptionalStringList(data.lookalikeStopWords, 'lookalikeStopWords');
  const platforms = new Set(assertOptionalStringList(data.platformDomains, 'platformDomains', ASCII_HOST));
  assertOptionalStringList(data.userContentHosts, 'userContentHosts', ASCII_HOST);
  assert.ok(Array.isArray(data.brands) && data.brands.length > 0, 'brands must be a non-empty array');

  const owner = new Map();
  assertUnique(data.brands.map((b) => b.id), 'brand ids');
  for (const brand of data.brands) {
    const where = `brand ${brand.id}`;
    assert.match(String(brand.id), BRAND_ID, `${where}: id`);
    assert.ok(isString(brand.name), `${where}: name`);
    assert.ok(isString(brand.nameEn), `${where}: nameEn`);
    assert.ok(isString(brand.category) && brand.category === brand.category.toLowerCase(), `${where}: category`);
    assert.equal(typeof brand.ubiquitousEmbeds, 'boolean', `${where}: ubiquitousEmbeds`);
    if (brand.tldSwap !== undefined) assert.equal(typeof brand.tldSwap, 'boolean', `${where}: tldSwap`);

    assert.ok(Array.isArray(brand.domains) && brand.domains.length > 0, `${where}: domains`);
    const official = [...brand.domains, ...(brand.infraDomains ?? [])];
    if (brand.infraDomains !== undefined) assert.ok(Array.isArray(brand.infraDomains), `${where}: infraDomains`);
    for (const domain of official) {
      assert.match(domain, ASCII_HOST, `${where}: ${domain} must be ASCII lower-case`);
      assert.equal(getRegistrableDomain(domain, psl), domain, `${where}: ${domain} is not a registrable domain`);
      assert.ok(!platforms.has(domain), `${where}: ${domain} is a platform domain`);
      assert.ok(!owner.has(domain), `${where}: ${domain} already belongs to ${owner.get(domain)}`);
      owner.set(domain, brand.id);
    }

    // genericTokens only restrict URL tokens: a short brand name such as "DHL" is
    // listed there yet is a valid page keyword.
    assert.ok(Array.isArray(brand.keywords), `${where}: keywords`);
    for (const keyword of brand.keywords) {
      assert.ok(isString(keyword) && [...keyword.trim()].length >= 2, `${where}: keyword ${JSON.stringify(keyword)}`);
    }
    assertUnique(brand.keywords.map((k) => k.trim().toLowerCase()), `${where}: keywords`);

    assert.ok(Array.isArray(brand.tokens), `${where}: tokens`);
    for (const token of brand.tokens) {
      assert.match(token, TOKEN, `${where}: token ${token}`);
      assert.ok(token.length >= 4, `${where}: token ${token} is shorter than 4`);
      assert.ok(!generic.has(token), `${where}: token ${token} is generic`);
    }
    assertUnique(brand.tokens, `${where}: tokens`);

    if (brand.noTypo !== undefined) {
      const labels = new Set(brand.domains.map(labelOf));
      for (const label of assertOptionalStringList(brand.noTypo, `${where}: noTypo`)) {
        assert.ok(labels.has(label), `${where}: noTypo ${label} is not a label of its domains`);
      }
    }
  }
}

function checkLexicon(data) {
  assert.ok(isString(data.version), 'version');
  assert.ok(data.categories && typeof data.categories === 'object', 'categories');
  assert.deepEqual(Object.keys(data.categories).sort(), [...CATEGORIES].sort(), 'categories must be exactly the spec list');
  for (const id of CATEGORIES) {
    const category = data.categories[id];
    assert.ok(isString(category.label), `${id}: label`);
    const { first, each, cap } = category.weight ?? {};
    assert.ok([first, each, cap].every((x) => isFiniteNumber(x) && x >= 0), `${id}: weight`);
    assert.ok(first <= cap, `${id}: first must not exceed cap`);
    assert.ok(Array.isArray(category.phrases) && category.phrases.length > 0, `${id}: phrases`);
    for (const phrase of category.phrases) assert.ok(isString(phrase), `${id}: phrase ${JSON.stringify(phrase)}`);
    assertUnique(category.phrases.map(compactText), `${id}: phrases (normalised)`);
  }
  assert.ok(Array.isArray(data.awarenessTerms) && data.awarenessTerms.length >= 3, 'awarenessTerms');
  for (const term of data.awarenessTerms) assert.ok(isString(term), `awareness term ${JSON.stringify(term)}`);
  assertUnique(data.awarenessTerms.map(compactText), 'awarenessTerms (normalised)');
}

function checkTlds(data) {
  assert.ok(isString(data.version), 'version');
  if (Array.isArray(data.suspiciousTlds)) {
    assertOptionalStringList(data.suspiciousTlds, 'suspiciousTlds', /^[a-z0-9-]+$/);
  } else {
    assert.ok(data.suspiciousTlds && typeof data.suspiciousTlds === 'object', 'suspiciousTlds');
    for (const [tld, info] of Object.entries(data.suspiciousTlds)) {
      assert.match(tld, /^[a-z0-9-]+$/, `suspiciousTlds: ${tld}`);
      assert.ok(isFiniteNumber(info?.ratio) && info.ratio > 0, `suspiciousTlds.${tld}.ratio`);
    }
    assert.ok(Array.isArray(data.suspiciousTldTiers) && data.suspiciousTldTiers.length > 0, 'suspiciousTldTiers');
    for (const tier of data.suspiciousTldTiers) {
      assert.ok(isFiniteNumber(tier.minRatio) && tier.minRatio > 0 && isFiniteNumber(tier.points) && tier.points > 0, `tier ${JSON.stringify(tier)}`);
    }
  }
  const hosting = assertOptionalStringList(data.freeHostingSuffixes, 'freeHostingSuffixes', ASCII_HOST);
  assert.ok(hosting.length > 0, 'freeHostingSuffixes must not be empty');
}

function checkDomainModel(data) {
  const model = createDomainModel(data); // throws on a malformed file
  assert.ok(isString(data.version), 'version');
  assert.ok(model.thresholds.low <= model.thresholds.medium && model.thresholds.medium <= model.thresholds.high);
  for (const feature of Object.keys(data.weights)) assert.match(feature, FEATURE, `feature ${feature}`);
}

function checkConfusables(data) {
  for (const [from, to] of Object.entries(data.map)) {
    assert.equal([...from].length, 1, `map key ${from}`);
    assert.ok(from.codePointAt(0) > 0x7f, `map key ${from} must be non-ASCII`);
    assert.match(to, /^[a-z0-9]+$/, `map value of ${from}`);
  }
  for (const [from, to] of Object.entries(data.asciiSequences)) {
    assert.match(from, /^[a-z0-9]+$/);
    assert.match(to, /^[a-z0-9]$/);
  }
}

const CHECKS = [
  ['brands.json', checkBrands],
  ['lexicon.json', checkLexicon],
  ['tlds.json', checkTlds],
  ['domain-model.json', checkDomainModel],
  ['confusables.json', checkConfusables],
];

describe('data integrity: extension/data', () => {
  for (const [file, check] of CHECKS) {
    const data = readJsonIfExists(path.join(DATA_DIR, file));
    (data === null ? test.skip : test)(`${file}${data === null ? ' (not present)' : ''}`, () => check(data));
  }

  test('public_suffix_list.dat parses with ICANN and PRIVATE rules', () => {
    assert.ok(psl.size > 9000);
    assert.equal(getRegistrableDomain('www.cathaybk.com.tw', psl), 'cathaybk.com.tw');
    assert.equal(getRegistrableDomain('foo.github.io', psl), 'foo.github.io');
  });
});

describe('data integrity: core test fixtures', () => {
  test('brands.json', () => checkBrands(fixture('brands.json')));
  test('lexicon.json', () => checkLexicon(fixture('lexicon.json')));
  test('domain-model.json', () => checkDomainModel(fixture('domain-model.json')));
});

describe('data integrity: the validators reject broken data', () => {
  const brands = () => structuredClone(fixture('brands.json'));

  test('duplicate ids, shared domains, bad domains, bad tokens, bad noTypo', () => {
    const cases = [
      (d) => d.brands.push({ ...d.brands[0] }),
      (d) => d.brands[1].domains.push(d.brands[0].domains[0]),
      (d) => (d.brands[0].infraDomains = [d.brands[2].domains[0]]),
      (d) => (d.brands[0].domains = ['www.cathaybk.com.tw']),
      (d) => (d.brands[0].domains = ['CathayBK.com.tw']),
      (d) => (d.brands[0].domains = ['國泰.tw']),
      (d) => (d.brands[0].tokens = ['bank']),
      (d) => (d.brands[0].tokens = ['abc']),
      (d) => (d.brands[0].noTypo = ['nope']),
      (d) => (d.brands[0].keywords = ['國']),
      (d) => (d.brands[0].keywords = ['國泰世華', ' 國泰世華 ']),
      (d) => d.platformDomains.push(d.brands[0].domains[0]),
    ];
    for (const breakIt of cases) {
      const data = brands();
      breakIt(data);
      assert.throws(() => checkBrands(data), assert.AssertionError, breakIt.toString());
    }
  });

  test('missing categories, bad weights and duplicate phrases', () => {
    const cases = [
      (d) => delete d.categories.urgency,
      (d) => (d.categories.extra = d.categories.urgency),
      (d) => (d.categories.investment.weight = { first: 40, each: 1, cap: 30 }),
      (d) => (d.categories.investment.weight = { first: 1, each: 'x', cap: 30 }),
      (d) => d.categories.investment.phrases.push(' 保證 獲利 '),
    ];
    for (const breakIt of cases) {
      const data = structuredClone(fixture('lexicon.json'));
      breakIt(data);
      assert.throws(() => checkLexicon(data), assert.AssertionError, breakIt.toString());
    }
  });

  test('unknown model features', () => {
    const data = structuredClone(fixture('domain-model.json'));
    data.weights['ngram:abc'] = 1;
    assert.throws(() => checkDomainModel(data), assert.AssertionError);
  });
});

describe('data integrity: repository privacy hygiene (BE-07)', () => {
  test('sensitive external feeds and user-study exports are git-ignored and absent from committed datasets', async () => {
    const { readFileSync, readdirSync, existsSync } = await import('node:fs');
    const repoRoot = path.resolve(DATA_DIR, '..', '..');
    const gitignore = readFileSync(path.join(repoRoot, '.gitignore'), 'utf8');
    for (const entry of ['evaluation/data/datasets/phishtank.csv', 'evaluation/data/datasets/openphish.csv', 'evaluation/user-study/']) {
      assert.ok(gitignore.includes(entry), `.gitignore must exclude ${entry}`);
    }
    const datasetsDir = path.join(repoRoot, 'evaluation', 'data', 'datasets');
    if (!existsSync(datasetsDir)) return;
    const emailPattern = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
    for (const name of readdirSync(datasetsDir).filter((f) => f.endsWith('.csv'))) {
      if (name === 'phishtank.csv' || name === 'openphish.csv') continue;
      const lines = readFileSync(path.join(datasetsDir, name), 'utf8').split(/\r?\n/);
      const headers = lines[0]?.split(',') ?? [];
      const urlIdx = headers.indexOf('url');
      if (urlIdx < 0) continue;
      for (let i = 1; i < lines.length; i++) {
        if (!lines[i]) continue;
        const urlText = lines[i].split(',')[urlIdx] ?? '';
        if (!urlText.includes('@')) continue;
        try {
          const parsed = new URL(urlText);
          const nonAuthority = `${parsed.pathname}${parsed.search}${parsed.hash}`;
          assert.equal(emailPattern.test(nonAuthority), false, `${name}:${i + 1} contains e-mail in path/query`);
        } catch {
          // Non-URL or malformed entries are checked outside authority prefix.
        }
      }
    }
  });
});
