import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, test } from 'node:test';
import { createEngine, ENGINE_VERSION } from '../../extension/src/core/engine.js';
import { DATA_DIR, engineData, fixture, NOW, readJsonIfExists, signals } from '../fixtures/core/helpers.mjs';

const engine = createEngine(engineData({ domainModel: fixture('domain-model.json') }));
const urlOnly = createEngine(engineData());
const DAY = 86_400_000;

const analyze = (url, options = {}, target = engine) =>
  target.analyze({ url, signals: options.signals ?? null, reputation: options.reputation ?? null, context: { now: NOW, ...options.context } });
const ids = (verdict) => verdict.findings.map((f) => f.id);

function reputation(domain, overrides = {}) {
  return {
    domain,
    rdap: { status: 'ok', created: new Date(NOW - 3 * DAY).toISOString(), age_days: 3, registrar: 'R', statuses: [], source: 'https://rdap.example.org/' },
    safe_browsing: { status: 'disabled', threats: [] },
    blocklist: { status: 'ok', listed: false, sources: [], updated_at: '2026-12-18T00:00:00Z' },
    cached: false,
    checked_at: '2026-12-18T00:00:00Z',
    ...overrides,
  };
}

describe('engine: verdict shape (spec §2.5)', () => {
  const verdict = analyze('https://cathaybk-login.top/ebank/login', { signals: signals('fake-bank-login') });

  test('has every field of the contract', () => {
    for (const key of ['engineVersion', 'url', 'hostname', 'unicodeHostname', 'registrableDomain', 'unicodeRegistrableDomain', 'score', 'level', 'officialBrand', 'findings', 'positives', 'facts', 'needsReputation', 'usedSignals', 'usedReputation', 'analyzedAt', 'elapsedMs']) {
      assert.ok(Object.hasOwn(verdict, key), key);
    }
    assert.equal(verdict.engineVersion, ENGINE_VERSION);
    assert.equal(ENGINE_VERSION, '1.1.0');
    assert.equal(verdict.analyzedAt, '2026-12-18T00:00:00.000Z');
    assert.equal(typeof verdict.elapsedMs, 'number');
    assert.ok(Number.isInteger(verdict.score) && verdict.score >= 0 && verdict.score <= 100);
  });

  test('findings are risks sorted by points, positives are <= 0', () => {
    const points = verdict.findings.map((f) => f.points);
    assert.ok(points.every((p) => p > 0));
    assert.deepEqual(points, [...points].sort((a, b) => b - a));
    for (const f of verdict.findings) {
      assert.deepEqual(Object.keys(f).sort(), ['detail', 'evidence', 'id', 'layer', 'points', 'severity', 'title']);
      assert.ok(['url', 'page', 'reputation'].includes(f.layer));
    }
  });

  test('is JSON-serialisable (stored in chrome.storage, sent in messages)', () => {
    assert.deepEqual(JSON.parse(JSON.stringify(verdict)), verdict);
  });
});

describe('engine: golden pages', () => {
  const cases = [
    ['https://cathaybk-login.top/ebank/login', 'fake-bank-login', 'high', ['brand_impersonation_form', 'lookalike_combo']],
    ['https://esun-service.cc/cancel-installment', 'installment-cancel', 'high', ['brand_impersonation_form', 'lookalike_combo']],
    ['https://wealth-elite888.vip/', 'fake-investment-line', 'high', ['domain_pattern_model', 'scam_phrases_investment', 'contact_push']],
    ['https://fetc-pay.top/notice', 'fake-etc-fine', 'high', ['brand_impersonation_form', 'lookalike_combo']],
    ['https://post-tw-delivery.cyou/track', 'parcel-fee', 'high', ['brand_impersonation_form', 'brand_resource_hotlink']],
    ['https://www.greenleaf-tea.com.tw/checkout', 'benign-shop-checkout', 'low', ['sensitive_card', 'sensitive_card_full']],
    ['https://news.daily-taipei.com.tw/society/20261218-fraud', 'news-scam-article', 'low', ['scam_phrases_investment']],
  ];
  for (const [url, page, level, expected] of cases) {
    test(`${page}: ${level}`, () => {
      const verdict = analyze(url, { signals: signals(page) });
      assert.equal(verdict.level, level, `${verdict.score} ${ids(verdict).join(',')}`);
      for (const id of expected) assert.ok(ids(verdict).includes(id), `missing ${id}`);
      assert.equal(verdict.usedSignals, true);
    });
  }

  test('scam pages reach the maximum score', () => {
    assert.equal(analyze('https://cathaybk-login.top/ebank/login', { signals: signals('fake-bank-login') }).score, 100);
  });

  test('the news article keeps its awareness positive', () => {
    const verdict = analyze('https://news.daily-taipei.com.tw/society/20261218-fraud', { signals: signals('news-scam-article') });
    assert.deepEqual(verdict.positives.map((f) => f.id), ['awareness_context']);
  });

  test('official bank page: safe, official brand, no risks listed', () => {
    const verdict = analyze('https://www.cathaybk.com.tw/cathaybk/personal/', { signals: signals('official-bank') });
    assert.equal(verdict.score, 0);
    assert.equal(verdict.level, 'safe');
    assert.deepEqual(verdict.officialBrand, { id: 'cathaybk', name: '國泰世華銀行' });
    assert.deepEqual(verdict.findings, []);
    assert.deepEqual(verdict.positives.map((f) => f.id), ['official_domain']);
    assert.equal(verdict.positives[0].detail, '「cathaybk.com.tw」是國泰世華銀行的官方網域。');
    assert.equal(verdict.facts.sensitive.password, 1);
    assert.equal(verdict.needsReputation, false);
  });
});

describe('engine: URL-only golden cases', () => {
  const cases = [
    ['http://xn--pple-43d.com/', 78, 'high', 'lookalike_homoglyph'],
    ['https://paypa1.com/signin', 55, 'medium', 'lookalike_homoglyph'],
    ['https://cathaybkk.com/', 45, 'medium', 'lookalike_typo'],
    ['https://cathaybk.com.tw.secure-login.xyz/', 40, 'medium', 'lookalike_subdomain'],
    ['https://cathaybk.net/', 30, 'low', 'lookalike_tld_swap'],
    ['http://203.0.113.9:8080/login', 30, 'low', 'ip_host'],
    ['https://online-books.com/', 0, 'safe', null],
    ['https://www.google.com/search?q=cathaybk', 0, 'safe', null],
  ];
  for (const [url, score, level, id] of cases) {
    test(`${url} -> ${score} ${level}`, () => {
      const verdict = analyze(url, {}, urlOnly);
      assert.deepEqual([verdict.score, verdict.level], [score, level], ids(verdict).join(','));
      if (id) assert.equal(verdict.findings[0].id, id);
      assert.equal(verdict.usedSignals, false);
      assert.equal(verdict.facts, null);
    });
  }

  test('the Unicode form of the host is reported', () => {
    const verdict = analyze('http://xn--pple-43d.com/', {}, urlOnly);
    assert.equal(verdict.hostname, 'xn--pple-43d.com');
    assert.equal(verdict.unicodeHostname, '\u0430pple.com');
  });
});

describe('engine: scoring overrides (spec §2.7)', () => {
  test('a critical finding beats the official-brand override', () => {
    const verdict = analyze('https://www.cathaybk.com.tw/', { reputation: reputation('cathaybk.com.tw', { blocklist: { status: 'ok', listed: true, sources: ['165_dns_suspended'] } }) });
    assert.equal(verdict.level, 'high');
    assert.ok(verdict.score >= 95);
    assert.equal(verdict.positives.some((f) => f.id === 'official_domain'), false);
  });

  test('a local blocklist hit on an official domain is ignored', () => {
    const verdict = analyze('https://www.cathaybk.com.tw/', { context: { localBlocklist: { listed: true, sources: ['165_dns_suspended'] } } });
    assert.equal(verdict.level, 'safe');
  });

  test('user allow-list forces safe unless something is critical', () => {
    const trusted = analyze('https://cathaybk-login.top/ebank/login', { signals: signals('fake-bank-login'), context: { userAllowlisted: true } });
    assert.deepEqual([trusted.score, trusted.level, trusted.needsReputation], [0, 'safe', false]);
    assert.deepEqual(trusted.positives.map((f) => f.id), ['user_allowlisted']);
    assert.equal(trusted.userAllowlisted, true);
    const listed = analyze('https://cathaybk-login.top/', { context: { userAllowlisted: true, localBlocklist: { listed: true } } });
    assert.equal(listed.level, 'high');
  });

  test('the critical floor lifts an otherwise clean domain to high', () => {
    const verdict = analyze('https://quiet-domain.com/', { reputation: reputation('quiet-domain.com', { rdap: { status: 'ok', age_days: 5000 }, safe_browsing: { status: 'ok', threats: ['SOCIAL_ENGINEERING'] } }) });
    assert.equal(verdict.score, 95); // 100 - 15 (old domain), raised to the floor
    assert.equal(verdict.level, 'high');
    assert.equal(verdict.usedReputation, true);
  });
});

describe('engine: reputation input', () => {
  test('a young domain adds points; the verdict records the use', () => {
    const verdict = analyze('https://cathaybk.net/', { reputation: reputation('cathaybk.net') });
    assert.ok(ids(verdict).includes('young_domain'));
    assert.equal(verdict.score, 60);
    assert.equal(verdict.usedReputation, true);
  });

  test('an answer about another domain is ignored', () => {
    const verdict = analyze('https://cathaybk.net/', { reputation: reputation('other.net', { blocklist: { status: 'ok', listed: true } }) });
    assert.equal(verdict.usedReputation, false);
    assert.equal(verdict.level, 'low');
  });

  test('malformed reputation is ignored', () => {
    for (const value of ['x', 42, [], { domain: '<b>' }, { domain: 'cathaybk.net', blocklist: 'listed' }]) {
      const verdict = analyze('https://cathaybk.net/', { reputation: value });
      assert.equal(verdict.level, 'low');
    }
  });
});

describe('engine: context', () => {
  test('sensitivity presets change the level, not the score', () => {
    const level = (sensitivity) => analyze('https://www.greenleaf-tea.com.tw/checkout', { signals: signals('benign-shop-checkout'), context: { sensitivity } });
    assert.deepEqual(['strict', 'balanced', 'relaxed'].map((s) => level(s).level), ['low', 'low', 'safe']);
    assert.equal(level('relaxed').score, 20);
    assert.equal(level('unknown').sensitivity, 'balanced');
    const investment = (sensitivity) => analyze('https://wealth-elite888.vip/', { signals: signals('fake-investment-line'), context: { sensitivity } }, urlOnly).level;
    assert.deepEqual(['strict', 'balanced', 'relaxed'].map(investment), ['high', 'medium', 'medium']);
  });

  test('demo mode analyses *.localhost hosts without querying the backend', () => {
    const verdict = analyze('http://cathaybk-login.com.localhost:8080/login', { signals: signals('fake-bank-login'), context: { demoMode: true } });
    assert.equal(verdict.hostname, 'cathaybk-login.com');
    assert.equal(verdict.url, 'http://cathaybk-login.com/login');
    assert.equal(verdict.isDemo, true);
    assert.equal(verdict.level, 'high');
    assert.equal(verdict.needsReputation, false);
    assert.equal(ids(verdict).includes('nonstandard_port'), false);
    assert.equal(ids(verdict).includes('insecure_sensitive_form'), false);
  });

  test('local blocklist hits are critical', () => {
    const verdict = analyze('https://quiet-domain.com/', { context: { localBlocklist: { listed: true, sources: ['165_fake_investment'] } } });
    assert.equal(verdict.findings[0].id, 'blocklist_165');
    assert.equal(verdict.findings[0].severity, 'critical');
    assert.deepEqual([verdict.score, verdict.level], [100, 'high']);
  });

  test('a bad clock falls back to the current time', () => {
    const verdict = engine.analyze({ url: 'https://example.com/', context: { now: 1e20 } });
    assert.ok(Math.abs(Date.parse(verdict.analyzedAt) - Date.now()) < 60_000);
  });

  test('garbage context is tolerated', () => {
    for (const context of [null, 'x', 42, [], { demoMode: 'yes', userAllowlisted: 1, localBlocklist: 'listed', sensitivity: '__proto__' }]) {
      const verdict = engine.analyze({ url: 'https://cathaybk.net/', context });
      assert.equal(verdict.level, 'low');
    }
  });
});

describe('engine: user-content hosts and platform domains (spec §4.1)', () => {
  test('a phishing form on docs.google.com is judged by its page', () => {
    const verdict = analyze('https://docs.google.com/forms/d/e/abc/viewform', { signals: signals('fake-bank-login') });
    assert.equal(verdict.officialBrand, null);
    assert.equal(verdict.level, 'high');
    assert.ok(ids(verdict).includes('brand_impersonation_form'));
    assert.equal(verdict.findings.some((f) => f.id.startsWith('lookalike_')), false);
  });

  test('an ordinary Google form is safe, and google.com\'s age does not vouch for it', () => {
    const page = { title: 'Gmail 活動報名表', text: '請填寫姓名與 Email', inputs: [], forms: [] };
    const old = reputation('google.com', { rdap: { status: 'ok', age_days: 10000 } });
    const verdict = analyze('https://docs.google.com/forms/d/e/abc/viewform', { signals: page, reputation: old });
    assert.deepEqual([verdict.score, verdict.level], [0, 'safe']);
    assert.deepEqual(verdict.positives, []);
  });

  test('platform domains are never official, their subdomains are checked', () => {
    const verdict = analyze('https://cathaybk.sharepoint.com/sites/login', {}, urlOnly);
    assert.equal(verdict.officialBrand, null);
    assert.deepEqual(ids(verdict), ['lookalike_subdomain']);
  });

  test('infra domains are official', () => {
    assert.deepEqual(analyze('https://ssl.gstatic.com/', {}, urlOnly).officialBrand, { id: 'google', name: 'Google' });
  });
});

describe('engine: shouldQueryReputation (spec §2.8)', () => {
  test('only for suspicious, non-official, non-demo hosts with a registrable domain (SS-CORE-04)', () => {
    assert.equal(analyze('https://cathaybk.net/', {}, urlOnly).needsReputation, true); // score 30
    assert.equal(analyze('https://example.com/', {}, urlOnly).needsReputation, false); // score 0
    assert.equal(analyze('https://www.cathaybk.com.tw/', {}, urlOnly).needsReputation, false);
    assert.equal(analyze('http://203.0.113.9/', {}, urlOnly).needsReputation, false); // no registrable domain
    const login = { inputs: [{ form: -1, type: 'password', visible: true }] };
    const quiet = analyze('https://example.com/login', { signals: login }, urlOnly);
    assert.equal(quiet.score, 3);
    assert.equal(quiet.needsReputation, false); // bare HTTPS password login stays local
    const suspiciousLogin = analyze('http://example.com/login', { signals: login }, urlOnly);
    assert.ok(suspiciousLogin.score >= 10);
    assert.equal(suspiciousLogin.needsReputation, true); // password + insecure_sensitive_form (or other anomaly)
    const cardPage = analyze('https://example.com/pay', {
      signals: { inputs: [{ form: -1, type: 'text', autocomplete: 'cc-number', visible: true }] },
    }, urlOnly);
    assert.ok(cardPage.score < 15);
    assert.equal(cardPage.needsReputation, true); // high-risk financial field still queries
  });

  test('works on any object and rejects garbage', () => {
    const q = engine.shouldQueryReputation;
    assert.equal(q({ registrableDomain: 'x.com', score: 15 }), true);
    assert.equal(q({ registrableDomain: 'x.com', score: 14 }), false);
    assert.equal(q({ registrableDomain: 'x.com', score: 0, facts: { sensitive: { otp: 1 } } }), true);
    assert.equal(q({ registrableDomain: 'x.com', score: 3, facts: { sensitive: { password: 1 } } }), false);
    assert.equal(q({ registrableDomain: 'x.com', score: 10, facts: { sensitive: { password: 1 } } }), true);
    assert.equal(q({ registrableDomain: 'x.com', score: 0, facts: { sensitive: { cvv: 1 } } }), false);
    assert.equal(q({ registrableDomain: 'x.com', score: 90, officialBrand: { id: 'a' } }), false);
    assert.equal(q({ registrableDomain: 'x.com', score: 90, userAllowlisted: true }), false);
    assert.equal(q({ registrableDomain: 'x.com', score: 90, isDemo: true }), false);
    assert.equal(q({ registrableDomain: null, score: 90 }), false);
    assert.equal(q(null), false);
    assert.equal(q('verdict'), false);
  });
});

describe('engine: skipped URLs', () => {
  test('parseHost reports the skip reason', () => {
    assert.deepEqual(engine.parseHost('chrome://settings'), { skip: true, reason: 'not_http' });
    assert.deepEqual(engine.parseHost('http://localhost:3000/'), { skip: true, reason: 'local_or_private' });
    assert.equal(engine.parseHost('http://shop.localhost/', { demoMode: true }).reason, 'local_or_private');
    assert.equal(engine.parseHost('https://cathaybk.com.tw/').registrableDomain, 'cathaybk.com.tw');
  });

  test('analyze throws a coded error for skipped URLs', () => {
    for (const [url, reason] of [['ftp://example.com/', 'not_http'], ['not a url', 'invalid_url'], ['http://192.168.1.1/', 'local_or_private'], ['https://com.tw/', 'no_registrable_domain']]) {
      assert.throws(() => engine.analyze({ url }), (error) => error.code === 'SCAMSENSE_SKIP' && error.reason === reason, url);
    }
    assert.throws(() => engine.analyze(), (error) => error.code === 'SCAMSENSE_SKIP');
  });
});

describe('engine: construction', () => {
  test('validates its data', () => {
    assert.throws(() => createEngine(null), TypeError);
    assert.throws(() => createEngine({ ...engineData(), pslText: '' }), TypeError);
  });

  test('works with missing optional data', () => {
    const bare = createEngine({ pslText: engineData().pslText });
    const verdict = bare.analyze({ url: 'https://cathaybk-login.top/', context: { now: NOW } });
    assert.equal(verdict.level, 'safe');
    assert.equal(bare.brandIndex.size, 0);
  });

  test('a malformed domain model disables only that rule', () => {
    const broken = createEngine(engineData({ domainModel: { kind: 'wrong' } }));
    assert.match(broken.domainModelError, /kind/);
    assert.equal(broken.analyze({ url: 'https://wealth-elite888.vip/', context: { now: NOW } }).level, 'safe');
    assert.equal(engine.domainModelError, null);
  });

  test('config overrides are merged and validated', () => {
    const tuned = createEngine(engineData(), { rules: { lookalike_tld_swap: { points: 50 } } });
    assert.equal(tuned.config.rules.lookalike_tld_swap.points, 50);
    assert.equal(tuned.analyze({ url: 'https://cathaybk.net/', context: { now: NOW } }).level, 'medium');
    assert.throws(() => createEngine(engineData(), { rules: { bogus: {} } }), TypeError);
    assert.ok(Object.isFrozen(engine) && Object.isFrozen(engine.config));
  });

  test('reports data versions', () => {
    assert.deepEqual(engine.dataVersions, { brands: '2026-12-18-fixture', lexicon: '2026-12-18-fixture', tlds: engineData().tlds.version ?? null, domainModel: '2026-12-18-fixture' });
  });
});

describe('engine: production data in extension/data (when present)', () => {
  const brands = readJsonIfExists(path.join(DATA_DIR, 'brands.json'));
  const lexicon = readJsonIfExists(path.join(DATA_DIR, 'lexicon.json'));
  const run = brands && lexicon ? test : test.skip;

  run('detects the golden scam pages and recognises the official bank', () => {
    const real = createEngine(engineData({ brands, lexicon, domainModel: readJsonIfExists(path.join(DATA_DIR, 'domain-model.json')) }));
    assert.equal(real.domainModelError, null);
    const level = (url, page) => real.analyze({ url, signals: signals(page), context: { now: NOW } }).level;
    assert.equal(level('https://cathaybk-login.top/ebank/login', 'fake-bank-login'), 'high');
    assert.equal(level('https://esun-service.cc/cancel-installment', 'installment-cancel'), 'high');
    assert.equal(level('https://fetc-pay.top/notice', 'fake-etc-fine'), 'high');
    assert.equal(level('https://post-tw-delivery.cyou/track', 'parcel-fee'), 'high');
    assert.notEqual(level('https://www.greenleaf-tea.com.tw/checkout', 'benign-shop-checkout'), 'high');
    const official = real.analyze({ url: 'https://www.cathaybk.com.tw/cathaybk/personal/', signals: signals('official-bank'), context: { now: NOW } });
    assert.equal(official.level, 'safe');
    assert.notEqual(official.officialBrand, null);
  });

  run('heuristics alone keep the benign checkout at most low', () => {
    const heuristics = createEngine(engineData({ brands, lexicon }));
    const verdict = heuristics.analyze({ url: 'https://www.greenleaf-tea.com.tw/checkout', signals: signals('benign-shop-checkout'), context: { now: NOW } });
    assert.ok(['safe', 'low'].includes(verdict.level), `${verdict.score}`);
  });
});
