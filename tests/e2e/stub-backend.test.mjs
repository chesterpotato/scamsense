/**
 * Tests of the E2E stub backend (tests/e2e/stub-backend.mjs): the spec §6.1 wire format,
 * compatibility with the extension's own parsers, the input rules it shares with the
 * real backend, and the request log the E2E relies on.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';

import { containsPrefix, decodePrefixes, domainPrefix } from '../../extension/src/background/blocklist.js';
import { analyzeReputation, sanitizeReputation } from '../../extension/src/core/reputation.js';
import { BLOCKLIST_FORMAT, MAX_BODY_BYTES, prefix32, startStubBackend, validateDomain } from './stub-backend.mjs';

const EXTENSION_ORIGIN = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';

describe('stub backend', () => {
  let stub;
  const post = (body, { contentType = 'application/json', origin = EXTENSION_ORIGIN } = {}) => fetch(`${stub.url}/api/v1/reputation`, {
    method: 'POST',
    headers: { 'Content-Type': contentType, Origin: origin },
    body,
  });

  before(async () => {
    stub = await startStubBackend({ port: 0 });
  });
  after(() => stub.close());

  test('listens on 127.0.0.1', () => {
    assert.equal(stub.server.address().address, '127.0.0.1');
  });

  test('GET /healthz reports the list size', async () => {
    const res = await fetch(`${stub.url}/healthz`);
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.status, 'ok');
    assert.equal(json.blocklist.count, stub.blocklist.count);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  });

  test('GET /api/v1/blocklist is decoded by the extension and contains the demo domain', async () => {
    const res = await fetch(`${stub.url}/api/v1/blocklist`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /^application\/json/);
    const json = await res.json();
    assert.equal(json.format, BLOCKLIST_FORMAT);
    const prefixes = decodePrefixes(json.prefixes);
    assert.equal(prefixes.length, json.count);
    assert.equal(json.sources.reduce((sum, source) => sum + source.count, 0), json.count);
    assert.equal(await containsPrefix(prefixes, await domainPrefix('lucky-outlet.cc', crypto.subtle)), true);
    assert.equal(await containsPrefix(prefixes, await domainPrefix('cathaybk-login.com', crypto.subtle)), false);
    assert.equal(prefix32('lucky-outlet.cc'), await domainPrefix('lucky-outlet.cc', crypto.subtle));
    // ETag round trip.
    const again = await fetch(`${stub.url}/api/v1/blocklist`, { headers: { 'If-None-Match': res.headers.get('etag') } });
    assert.equal(again.status, 304);
  });

  test('POST /api/v1/reputation answers in the spec format, reduced to the registrable domain', async () => {
    const res = await post(JSON.stringify({ domain: 'WWW.Cathaybk-Login.com.' }));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('access-control-allow-origin'), EXTENSION_ORIGIN);
    const json = await res.json();
    assert.equal(json.domain, 'cathaybk-login.com');
    const clean = sanitizeReputation(json);
    assert.deepEqual(clean.rdap.statuses, ['client transfer prohibited']);
    assert.equal(clean.rdap.age_days, 3);
    const findings = analyzeReputation(clean, { now: Date.now() }).map((finding) => finding.id);
    assert.deepEqual(findings, ['young_domain']);
    const second = await (await post(JSON.stringify({ domain: 'cathaybk-login.com' }))).json();
    assert.equal(second.cached, true);
  });

  test('the listed demo domain is reported by the backend check too', async () => {
    const json = await (await post(JSON.stringify({ domain: 'lucky-outlet.cc' }))).json();
    assert.equal(json.blocklist.listed, true);
    assert.deepEqual(json.blocklist.sources, ['moda_fraud_urls']);
    const findings = analyzeReputation(json, { now: Date.now() }).map((finding) => finding.id);
    assert.ok(findings.includes('blocklist_165'));
    assert.ok(findings.includes('domain_on_hold'));
  });

  test('unknown domains get rdap not_found and no listing', async () => {
    const json = await (await post(JSON.stringify({ domain: 'never-seen.com.tw' }))).json();
    assert.equal(json.domain, 'never-seen.com.tw');
    assert.equal(json.rdap.status, 'not_found');
    assert.equal(json.blocklist.listed, false);
  });

  test('invalid input is rejected with fixed messages that never echo it', async () => {
    const cases = [
      [JSON.stringify({ domain: 'https://evil.example/<script>' }), 422],
      [JSON.stringify({ domain: 'localhost' }), 422],
      [JSON.stringify({ domain: '127.0.0.1' }), 422],
      [JSON.stringify({ domain: 'a..b.com' }), 422],
      [JSON.stringify({ domain: 'xn--ctbcbnk-6fg.com\u200b' }), 422],
      [JSON.stringify({ domain: 'name.test' }), 422],
      [JSON.stringify({ domain: 42 }), 422],
      [JSON.stringify({ domain: 'a.com', url: 'https://a.com/x' }), 422],
      [JSON.stringify(['a.com']), 422],
      ['{not json<script>', 422],
      [JSON.stringify({ domain: `${'a'.repeat(MAX_BODY_BYTES)}.com` }), 413],
    ];
    for (const [body, status] of cases) {
      const res = await post(body);
      assert.equal(res.status, status, body.slice(0, 60));
      const text = await res.text();
      assert.doesNotMatch(text, /script|evil|xn--|aaaa/, body.slice(0, 60));
    }
    assert.equal((await post('{"domain":"a.com"}', { contentType: 'text/plain' })).status, 415);
  });

  test('CORS is granted to extension origins only', async () => {
    const page = await post(JSON.stringify({ domain: 'a.com' }), { origin: 'http://evil.localhost' });
    assert.equal(page.headers.get('access-control-allow-origin'), null);
  });

  test('unknown paths and wrong methods', async () => {
    assert.equal((await fetch(`${stub.url}/api/v1/nothing`)).status, 404);
    assert.equal((await fetch(`${stub.url}/api/v1/reputation`)).status, 405);
    assert.equal((await fetch(`${stub.url}/api/v1/blocklist`, { method: 'DELETE' })).status, 405);
  });

  test('every request is recorded with the validated domain, never the query string', async () => {
    const before = stub.requests.length;
    await fetch(`${stub.url}/healthz?secret=1`);
    await post(JSON.stringify({ domain: 'shop.xiaomao-tea.com' }));
    const recent = stub.requests.slice(before);
    assert.deepEqual(recent.map((request) => [request.method, request.path, request.status]), [['GET', '/healthz', 200], ['POST', '/api/v1/reputation', 200]]);
    assert.equal(recent[1].domain, 'xiaomao-tea.com');
  });
});

describe('stub domain validation (same rules as backend/app/validation.py)', () => {
  test('accepts public domains and reduces them to the registrable domain', () => {
    assert.equal(validateDomain('Shop.Example.com.tw'), 'example.com.tw');
    assert.equal(validateDomain('ctbcbаnk.com'), 'xn--ctbcbnk-6fg.com');
    assert.equal(validateDomain('台灣.tw'), 'xn--kpry57d.tw');
  });

  test('rejects URLs, IPs, special-use names and odd characters', () => {
    for (const input of ['', 'com', 'http://a.com', 'a.com/x', 'a.com:443', 'user@a.com', '1.2.3.4', 'a.localhost', 'x.local', 'a b.com', 'a_b.com', '-a.com', 'a.com\u202e', null, 7, 'a'.repeat(600)]) {
      assert.equal(validateDomain(input), null, String(input).slice(0, 30));
    }
  });
});
