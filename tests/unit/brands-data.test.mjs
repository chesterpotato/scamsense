// Data-integrity tests for extension/data/brands.json (design spec §4.1).
// A wrong entry here is a security problem, not just a quality one: every
// official domain is trusted (score 0), so a typo or an unregistered domain
// would whitelist whoever registers it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parsePsl, getRegistrableDomain, getPublicSuffix } from '../../extension/src/core/psl.js';

const root = new URL('../../', import.meta.url);
const brandsJson = JSON.parse(readFileSync(fileURLToPath(new URL('extension/data/brands.json', root)), 'utf8'));
const psl = parsePsl(readFileSync(fileURLToPath(new URL('extension/data/public_suffix_list.dat', root)), 'utf8'));

const brands = brandsJson.brands;
const generic = new Set(brandsJson.genericTokens);
const allDomains = (b) => [...b.domains, ...(b.infraDomains ?? [])];
const labelOf = (domain) => {
  const { suffix } = getPublicSuffix(domain, psl);
  return domain.slice(0, domain.length - suffix.length - 1);
};

test('brands.json has the expected top-level shape', () => {
  assert.equal(typeof brandsJson.version, 'string');
  assert.ok(Array.isArray(brands) && brands.length >= 100, 'at least 100 brands');
  for (const key of ['genericTokens', 'lookalikeStopWords', 'platformDomains', 'userContentHosts']) {
    assert.ok(Array.isArray(brandsJson[key]), `${key} is an array`);
    for (const value of brandsJson[key]) assert.match(value, /^[a-z0-9][a-z0-9.-]*$/, `${key}: ${value}`);
  }
});

test('brand ids are unique and well-formed', () => {
  const ids = brands.map((b) => b.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const id of ids) assert.match(id, /^[a-z0-9]+$/);
});

test('every brand has a zh-TW display name, a category and at least one domain', () => {
  for (const b of brands) {
    assert.ok(typeof b.name === 'string' && b.name.length > 0, b.id);
    assert.ok(typeof b.category === 'string' && b.category.length > 0, b.id);
    assert.ok(b.domains.length > 0, `${b.id} needs a look-alike target domain`);
    assert.equal(typeof b.ubiquitousEmbeds, 'boolean', b.id);
    assert.equal(typeof b.tldSwap, 'boolean', b.id);
  }
});

test('no official domain appears twice (across domains and infraDomains)', () => {
  const seen = new Map();
  for (const b of brands) {
    for (const d of allDomains(b)) {
      assert.ok(!seen.has(d), `${d} is listed by ${seen.get(d)} and ${b.id}`);
      seen.set(d, b.id);
    }
  }
});

test('every official domain is its own registrable domain under the bundled PSL', () => {
  for (const b of brands) {
    for (const d of allDomains(b)) {
      assert.match(d, /^[a-z0-9.-]+$/, `${b.id}: ${d} must be lower-case ASCII`);
      assert.equal(getRegistrableDomain(d, psl), d, `${b.id}: ${d} is not an eTLD+1`);
    }
  }
});

test('platform domains and user-content hosts are never official domains', () => {
  const official = new Set(brands.flatMap(allDomains));
  for (const d of brandsJson.platformDomains) assert.ok(!official.has(d), `platform domain ${d} must not be official`);
  for (const h of brandsJson.userContentHosts) {
    // A user-content host lives *on* an official domain (that is the point), but is not one itself.
    assert.ok(!official.has(h), `user-content host ${h} must not itself be an official registrable domain`);
  }
});

test('tokens follow the token rules and belong to exactly one brand', () => {
  const owner = new Map();
  for (const b of brands) {
    for (const t of b.tokens) {
      assert.match(t, /^[a-z0-9-]{4,}$/, `${b.id}: token ${t}`);
      assert.ok(!generic.has(t), `${b.id}: token ${t} is generic`);
      assert.ok(!owner.has(t), `token ${t} owned by ${owner.get(t)} and ${b.id}`);
      owner.set(t, b.id);
    }
  }
});

test('noTypo entries are labels of the brand\'s own look-alike domains', () => {
  for (const b of brands) {
    if (!b.noTypo) continue;
    const labels = new Set(b.domains.map(labelOf));
    for (const l of b.noTypo) assert.ok(labels.has(l), `${b.id}: noTypo ${l} is not one of its labels`);
  }
});

test('stop words never shadow a brand token or an official label', () => {
  const stop = new Set(brandsJson.lookalikeStopWords);
  for (const b of brands) {
    for (const t of b.tokens) assert.ok(!stop.has(t), `stop word ${t} equals a token of ${b.id}`);
    for (const d of b.domains) assert.ok(!stop.has(labelOf(d)), `stop word equals the official label of ${d}`);
  }
});

test('keywords are non-trivial (no bare generic words that appear on ordinary pages)', () => {
  const banned = new Set(['line', 'etc', 'post', 'bank', 'pay', 'shop', 'apple', 'office', 'threads', 'steam', '全家', '街口', '郵局']);
  for (const b of brands) {
    for (const k of b.keywords) {
      assert.ok(k.length >= 2, `${b.id}: keyword "${k}" too short`);
      assert.ok(!banned.has(k.toLowerCase()), `${b.id}: keyword "${k}" is too generic`);
    }
  }
});
