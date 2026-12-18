import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { parseHostInfo } from '../../extension/src/core/domain.js';
import { parsePsl } from '../../extension/src/core/psl.js';
import { analyzeReputation, reputationMatchesHost, sanitizeReputation } from '../../extension/src/core/reputation.js';
import { NOW, pslText } from '../fixtures/core/helpers.mjs';

const psl = parsePsl(pslText);
const DAY = 86_400_000;
const host = (url) => parseHostInfo(url, { psl });

function response(overrides = {}) {
  return {
    domain: 'example-shop.top',
    rdap: { status: 'ok', created: '2026-12-10T08:00:00Z', age_days: 7, registrar: 'Example Registrar', statuses: ['client transfer prohibited'], source: 'https://rdap.example.org/top/' },
    safe_browsing: { status: 'ok', threats: [] },
    blocklist: { status: 'ok', listed: false, sources: [], updated_at: '2026-12-18T00:00:00Z' },
    cached: false,
    checked_at: '2026-12-18T00:00:00Z',
    ...overrides,
  };
}
const analyze = (rep, ctx = {}) => analyzeReputation(rep, { now: NOW, hostInfo: host('https://example-shop.top/'), ...ctx });
const ids = (findings) => findings.map((f) => f.id);

describe('reputation: sanitizeReputation', () => {
  test('keeps a valid response', () => {
    const clean = sanitizeReputation(response());
    assert.deepEqual(clean, {
      domain: 'example-shop.top',
      rdap: { status: 'ok', created: '2026-12-10T08:00:00.000Z', age_days: 7, registrar: 'Example Registrar', statuses: ['client transfer prohibited'], source: 'https://rdap.example.org/top/' },
      safe_browsing: { status: 'ok', threats: [] },
      blocklist: { status: 'ok', listed: false, sources: [], updated_at: '2026-12-18T00:00:00.000Z' },
      cached: false,
      checked_at: '2026-12-18T00:00:00.000Z',
    });
    assert.deepEqual(sanitizeReputation(clean), clean); // idempotent
  });

  test('rejects responses without a usable domain', () => {
    for (const value of [null, 42, 'x', [], {}, { domain: '' }, { domain: 'localhost' }, { domain: '1.2.3.4' }, { domain: 'a..b' }, { domain: '<script>.com' }, { domain: `${'a'.repeat(64)}.com` }, { domain: ['x.com'] }]) {
      assert.equal(sanitizeReputation(value), null, JSON.stringify(value));
    }
    assert.equal(sanitizeReputation({ domain: ' Example.COM. ' }).domain, 'example.com');
  });

  test('unknown enum values degrade to "unknown"', () => {
    const clean = sanitizeReputation(response({ rdap: { status: 'great' }, safe_browsing: { status: 1, threats: ['MALWARE'] }, blocklist: { status: 'maybe', listed: true } }));
    assert.equal(clean.rdap.status, 'error');
    assert.deepEqual(clean.safe_browsing, { status: 'error', threats: [] });
    assert.equal(clean.blocklist.status, 'unavailable');
    assert.equal(clean.blocklist.listed, false); // only trusted when the list was checked
  });

  test('dates, numbers and strings are validated', () => {
    const clean = sanitizeReputation(
      response({
        rdap: {
          status: 'ok',
          created: 'yesterday',
          age_days: -3,
          registrar: `Evil\u202e Registrar\u0000${'x'.repeat(500)}`,
          statuses: ['Client Hold', 7, 'client hold', ''],
          source: 'http://rdap.example.org/',
        },
        checked_at: '1970-01-01T00:00:00Z',
      }),
    );
    assert.equal(clean.rdap.created, null);
    assert.equal(clean.rdap.age_days, null);
    assert.equal(clean.rdap.registrar.length, 200);
    assert.doesNotMatch(clean.rdap.registrar, /[\u202e\u0000]/);
    assert.deepEqual(clean.rdap.statuses, ['client hold']);
    assert.equal(clean.rdap.source, null); // https only
    assert.equal(clean.checked_at, null); // before the first domain registrations
    assert.equal(sanitizeReputation(response({ rdap: { status: 'ok', source: 'https://user:pw@rdap.example.org/' } })).rdap.source, null);
    assert.equal(sanitizeReputation(response({ rdap: { status: 'ok', age_days: 12.9 } })).rdap.age_days, 12);
    assert.equal(sanitizeReputation(response({ rdap: { status: 'ok', age_days: 1e9 } })).rdap.age_days, null);
  });

  test('threat types and list sources are allow-listed by shape', () => {
    const clean = sanitizeReputation(
      response({
        safe_browsing: { status: 'ok', threats: ['SOCIAL_ENGINEERING', 'social_engineering', '<img src=x>', 'MALWARE', 'MALWARE'] },
        blocklist: { status: 'ok', listed: true, sources: ['165_dns_suspended', 'Bad Source', '__proto__x', 'moda_fraud_urls'] },
      }),
    );
    assert.deepEqual(clean.safe_browsing.threats, ['SOCIAL_ENGINEERING', 'MALWARE']);
    assert.deepEqual(clean.blocklist.sources, ['165_dns_suspended', 'moda_fraud_urls']);
  });

  test('oversized lists are truncated', () => {
    const clean = sanitizeReputation(response({ rdap: { status: 'ok', statuses: Array.from({ length: 500 }, (_, i) => `status ${i}`) } }));
    assert.equal(clean.rdap.statuses.length, 30);
  });
});

describe('reputation: reputationMatchesHost', () => {
  test('registrable domain, hostname or a parent domain', () => {
    const info = host('https://shop.example-shop.top/');
    assert.equal(reputationMatchesHost({ domain: 'example-shop.top' }, info), true);
    assert.equal(reputationMatchesHost({ domain: 'shop.example-shop.top' }, info), true);
    assert.equal(reputationMatchesHost({ domain: 'other.top' }, info), false);
    assert.equal(reputationMatchesHost({ domain: 'xample-shop.top' }, info), false);
    assert.equal(reputationMatchesHost(null, info), false);
  });
});

describe('reputation: rules', () => {
  test('blocklist_165 from the backend is critical', () => {
    const findings = analyze(response({ blocklist: { status: 'ok', listed: true, sources: ['165_dns_suspended'] } }));
    assert.deepEqual(ids(findings), ['blocklist_165', 'young_domain']);
    const [hit] = findings;
    assert.equal(hit.points, 100);
    assert.equal(hit.severity, 'critical');
    assert.equal(hit.evidence.source, 'backend');
    assert.match(hit.detail, /165/);
  });

  test('local blocklist hits count when the backend did not check', () => {
    assert.deepEqual(ids(analyze(null, { localBlocklist: { listed: true, sources: ['165_fake_investment'] } })), ['blocklist_165']);
    assert.equal(analyze(null, { localBlocklist: { listed: true } })[0].evidence.source, 'local');
    const unavailable = response({ blocklist: { status: 'unavailable' }, rdap: { status: 'error' } });
    assert.deepEqual(ids(analyze(unavailable, { localBlocklist: { listed: true } })), ['blocklist_165']);
  });

  test('the backend answer prevails over a local hash-prefix hit', () => {
    assert.deepEqual(ids(analyze(response({ rdap: { status: 'error' } }), { localBlocklist: { listed: true } })), []);
  });

  test('a local hit on an official brand domain is ignored', () => {
    assert.deepEqual(ids(analyze(null, { localBlocklist: { listed: true }, officialBrand: { id: 'cathaybk' } })), []);
  });

  test('safe_browsing threats are critical', () => {
    const [hit] = analyze(response({ safe_browsing: { status: 'ok', threats: ['SOCIAL_ENGINEERING'] }, rdap: { status: 'error' } }));
    assert.equal(hit.id, 'safe_browsing');
    assert.equal(hit.points, 100);
    assert.match(hit.detail, /Google 安全瀏覽/);
  });

  test('young_domain tiers', () => {
    const young = (days) => analyze(response({ rdap: { status: 'ok', created: new Date(NOW - days * DAY).toISOString() } }))[0];
    assert.deepEqual([young(3).points, young(3).severity], [30, 'high']);
    assert.deepEqual([young(45).points, young(45).severity], [20, 'medium']);
    assert.deepEqual([young(120).points, young(120).severity], [12, 'low']);
    assert.deepEqual([young(300).points, young(300).severity], [6, 'low']);
    assert.equal(young(400), undefined);
    assert.equal(young(3).evidence.ageDays, 3);
    assert.match(young(3).detail, /3 天/);
  });

  test('old_domain positives', () => {
    const old = (days) => analyze(response({ rdap: { status: 'ok', created: new Date(NOW - days * DAY).toISOString() } }))[0];
    assert.deepEqual([old(2000).id, old(2000).points, old(2000).severity], ['old_domain', -15, 'info']);
    assert.deepEqual([old(800).id, old(800).points], ['old_domain', -8]);
    assert.match(old(2000).detail, /5 年/);
  });

  test('age falls back to age_days; a creation date in the future is ignored', () => {
    assert.equal(analyze(response({ rdap: { status: 'ok', age_days: 10 } }))[0].points, 30);
    assert.deepEqual(analyze(response({ rdap: { status: 'ok', created: new Date(NOW + 10 * DAY).toISOString(), age_days: 3 } })), []);
    assert.equal(analyze(response({ rdap: { status: 'ok', created: new Date(NOW + DAY / 2).toISOString() } }))[0].evidence.ageDays, 0);
  });

  test('domain_on_hold', () => {
    const findings = analyze(response({ rdap: { status: 'ok', age_days: 1000, statuses: ['clientHold', 'server transfer prohibited'] } }));
    assert.deepEqual(ids(findings), ['old_domain', 'domain_on_hold']);
    assert.equal(findings[1].points, 20);
    assert.deepEqual(findings[1].evidence.statuses, ['clienthold']);
  });

  test('RDAP is ignored when not ok and for shared hosts', () => {
    assert.deepEqual(analyze(response({ rdap: { status: 'not_found', age_days: 3 } })), []);
    assert.deepEqual(analyze(response({ domain: 'my-shop.github.io' }), { hostInfo: host('https://my-shop.github.io/') }), []);
    assert.deepEqual(analyze(response(), { sharedHost: true }), []);
    assert.deepEqual(ids(analyze(response({ safe_browsing: { status: 'ok', threats: ['MALWARE'] } }), { sharedHost: true })), ['safe_browsing']);
  });

  test('no input, no findings', () => {
    assert.deepEqual(analyzeReputation(null), []);
    assert.deepEqual(analyzeReputation({ junk: true }, {}), []);
  });
});
