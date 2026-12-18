#!/usr/bin/env node
/**
 * Deterministic stand-in for the ScamSense backend (design spec §6.1), used by the E2E
 * test and for offline classroom demos:
 *
 *   GET  /healthz             {status, version, blocklist: {count, updated_at}, safe_browsing}
 *   POST /api/v1/reputation   {"domain": "..."} -> rdap / safe_browsing / blocklist answer
 *   GET  /api/v1/blocklist    hashed 165 list (sha256-prefix32-sorted-base64, ETag / 304)
 *
 * The real backend (backend/) looks up RDAP and Safe Browsing on the Internet, so its
 * answers change over time; this stub answers from tests/e2e/fixtures/stub-backend.json
 * and never makes an outbound request. It keeps the real API's input rules (bare
 * domains only, 2 KB body limit, strict JSON, fixed error messages that never echo the
 * request) and records every request so the E2E can check what the extension sent.
 *
 *   node tests/e2e/stub-backend.mjs [--port 8000]
 *
 * Node.js built-ins only (plus the extension's own PSL module).
 */
import { createHash } from 'node:crypto';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { domainToASCII, pathToFileURL } from 'node:url';

import { getRegistrableDomain, parsePsl } from '../../extension/src/core/psl.js';

export const LISTEN_HOST = '127.0.0.1';
export const BLOCKLIST_FORMAT = 'sha256-prefix32-sorted-base64';
export const MAX_BODY_BYTES = 2048;
const DAY_MS = 86_400_000;
const DEFAULT_FIXTURES = new URL('./fixtures/stub-backend.json', import.meta.url);
const PSL = parsePsl(readFileSync(new URL('../../extension/data/public_suffix_list.dat', import.meta.url), 'utf8'));
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// Same special-use names as backend/app/validation.py.
const SPECIAL_USE_TLDS = new Set(['localhost', 'local', 'internal', 'test', 'example', 'invalid', 'arpa', 'onion', 'alt', 'home', 'corp', 'mail', 'lan', 'localdomain']);
const EXTENSION_ORIGIN = /^chrome-extension:\/\/[a-p]{32}$/;

const ERRORS = Object.freeze({
  invalid_domain: [422, '網域格式不正確。'],
  invalid_request: [422, '要求格式不正確。'],
  unsupported_media_type: [415, '只接受 application/json。'],
  payload_too_large: [413, '要求內容過大。'],
  not_found: [404, '找不到此端點。'],
  method_not_allowed: [405, '不支援此要求方法。'],
});

const JSON_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});

/**
 * First 4 bytes of SHA-256(utf8(domain)) as an unsigned big-endian integer (spec §6.1).
 * @param {string} domain
 * @returns {number}
 */
export function prefix32(domain) {
  return createHash('sha256').update(domain, 'utf8').digest().readUInt32BE(0);
}

/**
 * Validates an API domain like backend/app/validation.py (bare hostname, IDNA to
 * ASCII, LDH labels, no IP literals or special-use names) and reduces it to the
 * registrable domain with the bundled Public Suffix List.
 * @param {unknown} input
 * @returns {string | null} registrable domain, or null when the input is rejected
 */
export function validateDomain(input) {
  if (typeof input !== 'string' || input.length === 0 || input.length > 512) return null;
  let host = input.trim().toLowerCase();
  if (host === '' || /[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff/\\:@?#[\]%]/u.test(host)) return null;
  if (host.endsWith('.')) host = host.slice(0, -1);
  const ascii = domainToASCII(host);
  if (ascii === '' || ascii.length > 253) return null;
  const labels = ascii.split('.');
  if (labels.length < 2 || !labels.every((label) => LABEL.test(label))) return null;
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld) || SPECIAL_USE_TLDS.has(tld)) return null;
  return getRegistrableDomain(ascii, PSL);
}

/**
 * The hashed blocklist of spec §6.1 built from the fixture lists.
 * @param {object} fixtures parsed stub-backend.json
 */
export function buildBlocklist(fixtures) {
  const all = new Set();
  const sources = fixtures.blocklist.map((source) => {
    const domains = new Set(source.domains.map((domain) => validateDomainForList(domain)));
    for (const domain of domains) all.add(prefix32(domain));
    return { key: source.key, name: source.name, count: domains.size };
  });
  const sorted = [...all].sort((a, b) => a - b);
  const bytes = Buffer.alloc(sorted.length * 4);
  sorted.forEach((value, index) => bytes.writeUInt32BE(value, index * 4));
  return {
    version: createHash('sha256').update(bytes).digest('hex').slice(0, 16),
    updated_at: fixtures.updatedAt,
    format: BLOCKLIST_FORMAT,
    count: sorted.length,
    window_months: fixtures.windowMonths,
    sources,
    prefixes: bytes.toString('base64'),
  };
}

/** Fixture list entries are trusted test data; .example decoys are allowed here only. */
function validateDomainForList(domain) {
  const ascii = domainToASCII(String(domain).toLowerCase());
  if (!ascii || !ascii.split('.').every((label) => LABEL.test(label))) throw new Error(`stub fixtures: bad list entry ${domain}`);
  return getRegistrableDomain(ascii, PSL) ?? ascii;
}

/**
 * Reputation answer (spec §6.1) for a validated registrable domain.
 * @param {object} fixtures
 * @param {string} domain registrable domain
 * @param {number} nowMs
 * @param {boolean} cached
 */
export function reputationAnswer(fixtures, domain, nowMs, cached) {
  const entry = Object.hasOwn(fixtures.reputation, domain) ? fixtures.reputation[domain] : null;
  const listedIn = fixtures.blocklist.filter((source) => source.domains.includes(domain)).map((source) => source.key);
  let rdap = { status: 'not_found', created: null, age_days: null, registrar: null, statuses: [], source: null };
  if (entry?.rdap) {
    const { status, ageDays, registrar, statuses, source } = entry.rdap;
    rdap = {
      status,
      created: Number.isInteger(ageDays) ? new Date(nowMs - ageDays * DAY_MS).toISOString().replace(/\.\d{3}Z$/, 'Z') : null,
      age_days: Number.isInteger(ageDays) ? ageDays : null,
      registrar: registrar ?? null,
      statuses: statuses ?? [],
      source: source ?? null,
    };
  }
  return {
    domain,
    rdap,
    safe_browsing: { status: 'disabled', threats: [] },
    blocklist: { status: 'ok', listed: listedIn.length > 0, sources: listedIn, updated_at: fixtures.updatedAt },
    cached,
    checked_at: new Date(nowMs).toISOString().replace(/\.\d{3}Z$/, 'Z'),
  };
}

/**
 * Creates the stub server (not started).
 * @param {object} [options]
 * @param {object} [options.fixtures] parsed fixtures; defaults to fixtures/stub-backend.json
 * @param {() => number} [options.now]
 * @returns {{server: http.Server, requests: object[], blocklist: object, fixtures: object}}
 */
export function createStubBackend({ fixtures = JSON.parse(readFileSync(DEFAULT_FIXTURES, 'utf8')), now = Date.now } = {}) {
  const blocklist = buildBlocklist(fixtures);
  const blocklistBody = JSON.stringify(blocklist);
  const etag = `W/"${blocklist.version}"`;
  /** Every request, in order: {method, path, origin, domain?, status}. */
  const requests = [];
  const answered = new Set();

  function corsHeaders(req) {
    const origin = req.headers.origin;
    return typeof origin === 'string' && EXTENSION_ORIGIN.test(origin) ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {};
  }

  function send(req, res, status, body, extra = {}) {
    const payload = body === null ? '' : JSON.stringify(body);
    res.writeHead(status, { ...JSON_HEADERS, ...corsHeaders(req), ...extra, 'Content-Length': Buffer.byteLength(payload) });
    res.end(req.method === 'HEAD' ? undefined : payload);
  }

  function fail(req, res, code, extra) {
    const [status, detail] = ERRORS[code];
    send(req, res, status, { error: code, detail }, extra);
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          reject(Object.assign(new Error('too large'), { code: 'payload_too_large' }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  async function reputation(req, res, record) {
    if (!/^application\/json\s*(;|$)/i.test(req.headers['content-type'] ?? '')) return fail(req, res, 'unsupported_media_type');
    if (Number(req.headers['content-length'] ?? 0) > MAX_BODY_BYTES) return fail(req, res, 'payload_too_large', { Connection: 'close' });
    let text;
    try {
      text = await readBody(req);
    } catch (error) {
      return error.code === 'payload_too_large' ? fail(req, res, 'payload_too_large', { Connection: 'close' }) : undefined;
    }
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      return fail(req, res, 'invalid_request');
    }
    record.body = text;
    if (body === null || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).join() !== 'domain') {
      return fail(req, res, 'invalid_request');
    }
    const domain = validateDomain(body.domain);
    if (domain === null) return fail(req, res, 'invalid_domain');
    record.domain = domain;
    const cached = answered.has(domain);
    answered.add(domain);
    return send(req, res, 200, reputationAnswer(fixtures, domain, now(), cached));
  }

  async function handle(req, res, record) {
    const path = record.path;
    if (req.method === 'OPTIONS' && path.startsWith('/api/v1/')) {
      return send(req, res, 204, null, { 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Content-Type, If-None-Match', 'Access-Control-Max-Age': '600' });
    }
    if (path === '/healthz') {
      if (req.method !== 'GET' && req.method !== 'HEAD') return fail(req, res, 'method_not_allowed', { Allow: 'GET, HEAD' });
      return send(req, res, 200, { status: 'ok', version: fixtures.version, blocklist: { count: blocklist.count, updated_at: blocklist.updated_at }, safe_browsing: 'disabled' });
    }
    if (path === '/api/v1/blocklist') {
      if (req.method !== 'GET' && req.method !== 'HEAD') return fail(req, res, 'method_not_allowed', { Allow: 'GET, HEAD' });
      if (req.headers['if-none-match'] === etag) return send(req, res, 304, null, { ETag: etag });
      res.writeHead(200, { ...JSON_HEADERS, ...corsHeaders(req), ETag: etag, 'Content-Length': Buffer.byteLength(blocklistBody) });
      return res.end(req.method === 'HEAD' ? undefined : blocklistBody);
    }
    if (path === '/api/v1/reputation') {
      if (req.method !== 'POST') return fail(req, res, 'method_not_allowed', { Allow: 'POST' });
      return reputation(req, res, record);
    }
    return fail(req, res, 'not_found');
  }

  const server = http.createServer((req, res) => {
    const path = typeof req.url === 'string' ? req.url.split('?', 1)[0] : '';
    const record = { method: req.method, path, origin: req.headers.origin ?? null, at: now() };
    requests.push(record);
    res.on('finish', () => {
      record.status = res.statusCode;
    });
    handle(req, res, record).catch(() => {
      if (!res.headersSent) send(req, res, 500, { error: 'internal_error', detail: '伺服器發生錯誤。' });
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  return { server, requests, blocklist, fixtures };
}

/**
 * Starts the stub on 127.0.0.1.
 * @param {object} [options] port (0 = free port) plus createStubBackend options
 */
export async function startStubBackend({ port = 0, ...options } = {}) {
  const stub = createStubBackend(options);
  await new Promise((resolve, reject) => {
    stub.server.once('error', reject);
    stub.server.listen(port, LISTEN_HOST, resolve);
  });
  const actualPort = stub.server.address().port;
  return {
    ...stub,
    port: actualPort,
    url: `http://${LISTEN_HOST}:${actualPort}`,
    close: () => new Promise((resolve) => {
      stub.server.close(() => resolve());
      stub.server.closeAllConnections();
    }),
  };
}

async function main() {
  const args = process.argv.slice(2);
  const index = args.indexOf('--port');
  const port = index >= 0 ? Number(args[index + 1]) : 8000;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    process.stderr.write('用法：node tests/e2e/stub-backend.mjs [--port <埠號>]\n');
    process.exit(2);
  }
  const stub = await startStubBackend({ port });
  process.stdout.write(`ScamSense 測試用信譽服務（固定測試資料，不連網）：${stub.url}\n165 清單（測試資料）共 ${stub.blocklist.count} 筆。按 Ctrl+C 結束。\n`);
  const stop = () => stub.close().then(() => process.exit(0));
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
