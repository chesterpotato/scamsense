/**
 * Builds a ScamSense service worker (createBackground) wired to the fake chrome API, the
 * fake engine, a fake fetch and a controllable clock. Extension files (data/*.json,
 * public_suffix_list.dat) are served from the real extension/ directory; backend
 * endpoints are answered by per-test route handlers.
 */
import { readFile } from 'node:fs/promises';

import { createBackground, wireListeners } from '../../../extension/src/background/background.js';
import { sanitizeReputation } from '../../../extension/src/core/reputation.js';
import { MSG } from '../../../extension/src/shared/protocol.js';
import { EXTENSION_BASE, contentSender, createFakeChrome } from './fake-chrome.mjs';
import { createFakeEngine } from './fake-engine.mjs';

const EXTENSION_DIR = new URL('../../../extension/', import.meta.url);
export const START = Date.parse('2026-12-18T08:00:00.000Z');
export const DEFAULT_BACKEND = 'http://127.0.0.1:8000';

/**
 * A JSON HTTP response.
 * @param {unknown} body object (serialised) or raw string
 * @param {{status?: number, headers?: Record<string, string>}} [init]
 */
export function jsonResponse(body, { status = 200, headers = {} } = {}) {
  return new Response(typeof body === 'string' ? body : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

/** A backend reputation answer (design spec §6.1). */
export function reputationJson(domain, { ageDays = 4000, listed = false, blocklistStatus = 'ok' } = {}) {
  return {
    domain,
    rdap: { status: 'ok', created: '2015-06-01T00:00:00Z', age_days: ageDays, registrar: 'Test Registrar', statuses: ['active'], source: 'https://rdap.example/' },
    safe_browsing: { status: 'disabled', threats: [] },
    blocklist: { status: blocklistStatus, listed, sources: listed ? ['165_dns_suspended'] : [], updated_at: '2026-12-17T00:00:00Z' },
    cached: false,
    checked_at: '2026-12-18T07:59:00Z',
  };
}

/** Minimal PageSignals v1 as produced by the collector. */
export function signalsFor({ password = false, text = '一般網頁內容', url = 'https://ignored.example/' } = {}) {
  return {
    v: 1,
    url,
    title: '測試頁面',
    meta: { ogSiteName: '', ogTitle: '', applicationName: '', description: '', refresh: null },
    headings: ['登入'],
    logos: [],
    text,
    forms: [{ action: '', method: 'post', inputCount: password ? 2 : 1 }],
    inputs: [
      { form: 0, tag: 'input', type: 'text', name: 'user', id: 'user', placeholder: '', autocomplete: '', ariaLabel: '', label: '帳號', maxLength: null, inputMode: '', visible: true },
      ...(password ? [{ form: 0, tag: 'input', type: 'password', name: 'pwd', id: 'pwd', placeholder: '', autocomplete: '', ariaLabel: '', label: '密碼', maxLength: 16, inputMode: '', visible: true }] : []),
    ],
    links: { total: 0, nullCount: 0, hosts: {}, contact: { line: 0, telegram: 0, whatsapp: 0 }, apk: 0 },
    resources: { favicons: [], imageHosts: {}, scriptHosts: {}, styleHosts: {} },
    iframes: { count: 0, hosts: {} },
    stats: { textLength: text.length, collectMs: 1, truncated: false },
  };
}

/**
 * @param {object} [options]
 * @param {object} [options.storage] storage of an earlier harness (worker restart)
 * @param {Record<string, Function>} [options.routes] backend handlers keyed by path or origin+path
 * @param {string[]} [options.missingFiles] extension files that answer 404
 * @param {object} [options.settings] stored before start-up
 * @param {number} [options.reputationTimeoutMs]
 * @param {(data: object) => object} [options.engineFactory] e.g. the real core createEngine
 */
export async function createHarness({ storage, routes = {}, missingFiles = [], settings, reputationTimeoutMs, engineFactory } = {}) {
  const fake = createFakeChrome({ storage });
  const engine = createFakeEngine();
  const clock = { now: START };
  const fetchCalls = [];
  const logs = [];

  async function fakeFetch(url, init = {}) {
    const href = String(url);
    fetchCalls.push({ url: href, init });
    if (href.startsWith(EXTENSION_BASE)) {
      const path = href.slice(EXTENSION_BASE.length);
      if (missingFiles.includes(path)) return new Response('not found', { status: 404 });
      try {
        return new Response(await readFile(new URL(path, EXTENSION_DIR)), { status: 200 });
      } catch {
        return new Response('not found', { status: 404 });
      }
    }
    const { origin, pathname } = new URL(href);
    const handler = routes[`${origin}${pathname}`] ?? routes[pathname];
    if (!handler) throw new TypeError('fetch failed');
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : undefined;
    return handler({ url: href, init, body });
  }

  if (settings) await fake.storage.local.set({ settings });

  const background = createBackground({
    chrome: fake.chrome,
    engineFactory: engineFactory ?? engine.factory,
    sanitizeReputation,
    fetch: fakeFetch,
    now: () => clock.now,
    engineVersion: 'test-engine',
    reputationTimeoutMs,
    log: { warn: (...args) => logs.push(args) },
  });
  wireListeners(fake.chrome, background);

  const harness = {
    ...fake,
    background,
    engine,
    clock,
    routes,
    missingFiles,
    fetchCalls,
    logs,
    /** Calls to anything but the extension's own files. */
    backendCalls: () => fetchCalls.filter((call) => !call.url.startsWith(EXTENSION_BASE)),
    send: (message, sender) => background.handleMessage(message, sender),
    /** A top-frame navigation: onBeforeNavigate, then (unless redirected) commit. */
    async visit(tabId, url, { timeStamp = clock.now } = {}) {
      const updatesBefore = fake.tabUpdates.length;
      await background.onBeforeNavigate({ tabId, frameId: 0, url, timeStamp });
      if (fake.tabUpdates.slice(updatesBefore).some((update) => update.tabId === tabId)) return false;
      const documentId = fake.showPage(tabId, url);
      await background.onCommitted({ tabId, frameId: 0, url, timeStamp });
      return documentId;
    },
    /** The content script of `tabId` reports its page signals. */
    sendSignals(tabId, url, signals = signalsFor(), senderOverrides = {}) {
      return background.handleMessage({ type: MSG.PAGE_SIGNALS, signals }, contentSender(tabId, url, senderOverrides));
    },
    /** Token of the last warning page opened in `tabId`. */
    lastWarningToken(tabId) {
      const update = [...fake.tabUpdates].reverse().find((entry) => entry.tabId === tabId && entry.url?.includes('#'));
      return update ? update.url.slice(update.url.indexOf('#') + 1) : null;
    },
    async statsSnapshot() {
      await background.flushStats();
      return (await fake.storage.local.get('stats')).stats;
    },
  };
  return harness;
}
