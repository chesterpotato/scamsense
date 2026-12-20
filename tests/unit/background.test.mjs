/**
 * Service-worker tests (design spec §5.2-§5.5, §6.1) with a fake `chrome`, a fake engine
 * and a fake fetch: message routing and sender validation, the warning-page flow, the
 * onBeforeNavigate fast path, backend reputation (privacy, caching, failures), the hashed
 * 165 blocklist, local statistics (privacy) and the worker's restart behaviour.
 *
 * Run: node --test tests/unit/background.test.mjs
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';

import { BLOCKLIST_ALARM } from '../../extension/src/background/background.js';
import {
  BLOCKLIST_FORMAT,
  containsPrefix,
  createBlocklist,
  decodePrefixes,
  domainPrefix,
} from '../../extension/src/background/blocklist.js';
import { createPersistentCache } from '../../extension/src/background/lru-cache.js';
import { createReputationClient } from '../../extension/src/background/reputation-client.js';
import { classifySender } from '../../extension/src/background/senders.js';
import { sanitizeSignals } from '../../extension/src/background/signals.js';
import { HISTOGRAM_BUCKETS, createStats } from '../../extension/src/background/stats.js';
import { MAX_ALLOWLIST_ENTRIES, createTrustStore } from '../../extension/src/background/trust.js';
import { parseUserUrl } from '../../extension/src/background/user-input.js';
import { contentVerdict, findingIds, reviveVerdict, slimVerdict } from '../../extension/src/background/verdicts.js';
import { WARNING_TTL_MS, createWarningStore } from '../../extension/src/background/warning-store.js';
import { ENGINE_VERSION, createEngine } from '../../extension/src/core/engine.js';
import { sanitizeReputation } from '../../extension/src/core/reputation.js';
import { LEAVE_URL, MSG } from '../../extension/src/shared/protocol.js';
import {
  DEFAULT_SETTINGS,
  backendPermissionPattern,
  loadSettings,
  normalizeSettings,
  saveSettings,
  validateBackendUrl,
  validateSettingsPatch,
} from '../../extension/src/shared/settings.js';
import {
  EXTENSION_BASE,
  EXTENSION_ID,
  OPTIONS_PAGE,
  POPUP_PAGE,
  WARNING_PAGE,
  contentSender,
  createEvent,
  createStorageArea,
  pageSender,
} from '../fixtures/background/fake-chrome.mjs';
import { PHISHING_TEXT } from '../fixtures/background/fake-engine.mjs';
import { DEFAULT_BACKEND, START, createHarness, jsonResponse, reputationJson, signalsFor } from '../fixtures/background/harness.mjs';

const VECTORS = JSON.parse(readFileSync(new URL('../fixtures/background/blocklist-vectors.json', import.meta.url), 'utf8'));
const subtle = globalThis.crypto.subtle;
const POPUP = pageSender(POPUP_PAGE);
const OPTIONS = pageSender(OPTIONS_PAGE);
const warningSender = (tabId, token = '') => pageSender(`${WARNING_PAGE}#${token}`, tabId);
const SCAM_URL = 'https://cathaybk-login.com/login?acct=A123456789&otp=556677';
const MEDIUM_URL = 'https://shop.suspicious-shop.top/cart?item=42';
const SAFE_URL = 'https://www.example.org/news/today?id=7';
const HOUR = 60 * 60 * 1000;

const noStorageEvents = () => {};
const memoryArea = () => createStorageArea('local', noStorageEvents);

/** Blocklist payload (spec §6.1) listing `domains`, built with the code under test. */
async function blocklistPayload(domains) {
  const prefixes = [...new Set(await Promise.all(domains.map((domain) => domainPrefix(domain, subtle))))].sort((a, b) => a - b);
  const bytes = Buffer.alloc(prefixes.length * 4);
  prefixes.forEach((value, index) => bytes.writeUInt32BE(value, index * 4));
  return {
    version: 'test',
    updated_at: '2026-12-18T00:00:00Z',
    format: BLOCKLIST_FORMAT,
    count: prefixes.length,
    window_months: 12,
    sources: [{ key: '165_dns_suspended', name: '165 遭停止解析涉詐網站', count: prefixes.length }],
    prefixes: bytes.toString('base64'),
  };
}

/** Collects every string inside a JSON value (for "is this text anywhere" checks). */
const serialized = (value) => JSON.stringify(value);

describe('message routing and sender validation (spec §5.2)', () => {
  test('rejects messages from other extensions for every message type', async () => {
    const h = await createHarness();
    // SS_RESCAN is sent by the worker to content scripts, never handled by it.
    for (const type of Object.values(MSG).filter((value) => value !== MSG.RESCAN)) {
      const foreign = { ...contentSender(1, SAFE_URL), id: 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz' };
      assert.deepEqual(await h.send({ type }, foreign), { error: 'forbidden' }, type);
    }
    assert.equal(h.engine.calls.length, 0);
  });

  test('rejects malformed messages and unknown or inherited type names', async () => {
    const h = await createHarness();
    for (const message of [null, undefined, 42, 'SS_GET_STATS', [], { type: 5 }, { kind: 'x' }]) {
      assert.deepEqual(await h.send(message, OPTIONS), { error: 'invalid_message' });
    }
    for (const type of ['SS_NOPE', 'toString', '__proto__', 'constructor', 'hasOwnProperty']) {
      assert.deepEqual(await h.send({ type }, OPTIONS), { error: 'unknown_type' }, type);
    }
  });

  test('page signals are accepted only from the top-frame content script of a tab', async () => {
    const h = await createHarness();
    const signals = signalsFor();
    const message = { type: MSG.PAGE_SIGNALS, signals };
    assert.deepEqual(await h.send(message, contentSender(1, SAFE_URL, { frameId: 3 })), { error: 'forbidden' });
    assert.deepEqual(await h.send(message, { id: EXTENSION_ID, url: SAFE_URL, frameId: 0 }), { error: 'forbidden' });
    assert.deepEqual(await h.send(message, contentSender(1, 'file:///etc/passwd')), { error: 'forbidden' });
    assert.deepEqual(await h.send(message, POPUP), { error: 'forbidden' });
    assert.deepEqual(await h.send(message, warningSender(1)), { error: 'forbidden' });
    const accepted = await h.send(message, contentSender(1, SAFE_URL));
    assert.equal(accepted.verdict.level, 'safe');
  });

  test('warning-page messages need the warning page in a tab; options messages need the options page', async () => {
    const h = await createHarness();
    const token = 'a'.repeat(32);
    for (const type of [MSG.GET_WARNING, MSG.PROCEED, MSG.LEAVE]) {
      assert.deepEqual(await h.send({ type, token }, contentSender(1, SAFE_URL)), { error: 'forbidden' }, type);
      assert.deepEqual(await h.send({ type, token }, POPUP), { error: 'forbidden' }, type);
      assert.deepEqual(await h.send({ type, token }, pageSender(WARNING_PAGE)), { error: 'forbidden' }, `${type} without tab`);
    }
    for (const type of [MSG.GET_STATS, MSG.EXPORT_STATS, MSG.CLEAR_STATS, MSG.GET_ALLOWLIST, MSG.ALLOWLIST_ADD, MSG.ALLOWLIST_REMOVE, MSG.CLEAR_CACHES, MSG.SYNC_BLOCKLIST]) {
      assert.deepEqual(await h.send({ type }, contentSender(1, SAFE_URL)), { error: 'forbidden' }, type);
      assert.deepEqual(await h.send({ type }, POPUP), { error: 'forbidden' }, type);
      assert.deepEqual(await h.send({ type }, warningSender(1)), { error: 'forbidden' }, type);
    }
    assert.deepEqual(await h.send({ type: MSG.CHECK_URL, input: 'example.org' }, contentSender(1, SAFE_URL)), { error: 'forbidden' });
    assert.deepEqual(await h.send({ type: MSG.GET_TAB_VERDICT, tabId: 1 }, contentSender(1, SAFE_URL)), { error: 'forbidden' });
  });

  test('analyses the browser-reported sender URL, never a URL from the message', async () => {
    const h = await createHarness();
    h.showPage(4, SCAM_URL);
    const response = await h.send(
      { type: MSG.PAGE_SIGNALS, url: 'https://www.cathaybk.com.tw/', signals: signalsFor({ url: 'https://www.cathaybk.com.tw/' }) },
      contentSender(4, SCAM_URL),
    );
    assert.equal(response.verdict.unicodeRegistrableDomain, 'cathaybk-login.com');
    assert.equal(h.engine.calls[0].url, SCAM_URL);
  });

  test('classifySender distinguishes the extension pages and content scripts', () => {
    const base = EXTENSION_BASE;
    const cases = [
      [undefined, 'foreign'],
      [{ id: 'other', url: POPUP_PAGE }, 'foreign'],
      [{ id: EXTENSION_ID, url: POPUP_PAGE }, 'popup'],
      [{ id: EXTENSION_ID, url: `${POPUP_PAGE}?x=1#y` }, 'popup'],
      [{ id: EXTENSION_ID, url: OPTIONS_PAGE }, 'options'],
      [{ id: EXTENSION_ID, url: `${WARNING_PAGE}#abc`, tab: { id: 3 } }, 'warning'],
      [{ id: EXTENSION_ID, url: WARNING_PAGE }, 'extension'],
      [{ id: EXTENSION_ID, url: `${base}src/background/service-worker.js` }, 'extension'],
      [{ id: EXTENSION_ID, url: 'https://a.example/', tab: { id: 3 }, frameId: 0 }, 'content'],
      [{ id: EXTENSION_ID, url: 'https://a.example/', tab: { id: 3 }, frameId: 1 }, 'content_frame'],
      [{ id: EXTENSION_ID, url: 'https://a.example/', frameId: 0 }, 'unknown'],
      [{ id: EXTENSION_ID, url: 'chrome://settings/', tab: { id: 3 }, frameId: 0 }, 'unknown'],
      [{ id: EXTENSION_ID, url: 'https://a.example/', tab: { id: -1 }, frameId: 0 }, 'unknown'],
    ];
    for (const [sender, expected] of cases) assert.equal(classifySender(sender, EXTENSION_ID, base), expected, JSON.stringify(sender));
  });

  test('wireListeners registers every listener and answers through sendResponse', async () => {
    const h = await createHarness();
    const { chrome } = h;
    for (const event of [chrome.runtime.onMessage, chrome.webNavigation.onBeforeNavigate, chrome.webNavigation.onCommitted,
      chrome.webNavigation.onHistoryStateUpdated, chrome.tabs.onRemoved, chrome.alarms.onAlarm, chrome.runtime.onInstalled,
      chrome.runtime.onStartup, chrome.storage.onChanged]) {
      assert.equal(event.listeners.length, 1);
    }
    const response = await new Promise((resolve) => {
      const keepOpen = chrome.runtime.onMessage.listeners[0]({ type: MSG.GET_STATUS }, OPTIONS, resolve);
      assert.equal(keepOpen, true);
    });
    assert.equal(response.engineVersion, 'test-engine');
  });
});

describe('page analysis, warning page and banner (spec §5.3)', () => {
  test('a high-risk page is replaced by the warning page with a single-use token', async () => {
    const h = await createHarness();
    await h.visit(7, SCAM_URL);
    const response = await h.sendSignals(7, SCAM_URL, signalsFor({ password: true }));
    assert.equal(response.verdict.level, 'high');
    assert.equal(response.verdict.levelLabel, '高風險');
    assert.deepEqual(response.ui, { banner: false, warning: true });
    assert.ok(!('url' in response.verdict), 'content verdict carries no URL');

    const update = h.tabUpdates.at(-1);
    assert.equal(update.tabId, 7);
    assert.match(update.url, new RegExp(`^${WARNING_PAGE.replaceAll('.', '\\.')}#[0-9a-f]{32}$`));
    const token = h.lastWarningToken(7);
    const warning = await h.send({ type: MSG.GET_WARNING, token }, warningSender(7, token));
    assert.equal(warning.url, SCAM_URL);
    assert.equal(warning.verdict.registrableDomain, 'cathaybk-login.com');
    assert.equal(warning.cached, false);
    assert.equal(warning.source, 'analysis');
    assert.ok(Number.isFinite(warning.elapsedMs));
    assert.equal(h.badges.get(7).text, '高');
    assert.equal(h.badges.get(7).color, '#d93025');
  });

  test('the warning token is bound to its tab, single-use and expires after one hour', async () => {
    const h = await createHarness();
    await h.visit(7, SCAM_URL);
    await h.sendSignals(7, SCAM_URL);
    const token = h.lastWarningToken(7);
    const expired = { error: 'expired', message: '此警告頁已失效或已使用過。請關閉此分頁，需要時再重新開啟網站。' };

    assert.deepEqual(await h.send({ type: MSG.GET_WARNING, token }, warningSender(8, token)), expired, 'other tab');
    for (const bad of ['', 'ABC', '../../etc/passwd', 'f'.repeat(31), 'g'.repeat(32), 'A'.repeat(32), 42, null, { token }]) {
      assert.deepEqual(await h.send({ type: MSG.GET_WARNING, token: bad }, warningSender(7)), expired, String(bad));
    }
    h.clock.now += WARNING_TTL_MS + 1;
    assert.deepEqual(await h.send({ type: MSG.GET_WARNING, token }, warningSender(7, token)), expired, 'expired');
    assert.deepEqual(await h.send({ type: MSG.PROCEED, token }, warningSender(7, token)), expired);
  });

  test('"仍要前往" trusts the domain for this browser session only', async () => {
    const h = await createHarness();
    await h.visit(7, SCAM_URL);
    await h.sendSignals(7, SCAM_URL);
    const token = h.lastWarningToken(7);
    assert.deepEqual(await h.send({ type: MSG.PROCEED, token }, warningSender(7, token)), { url: SCAM_URL });
    assert.equal((await h.send({ type: MSG.PROCEED, token }, warningSender(7, token))).error, 'expired', 'single use');

    assert.ok(h.storage.session.dump().includes('cathaybk-login.com'));
    assert.ok(!(await h.storage.local.get('allowlist')).allowlist?.length, 'no permanent trust');

    const updates = h.tabUpdates.length;
    assert.notEqual(await h.visit(7, SCAM_URL), false, 'no fast-path redirect for a trusted domain');
    const again = await h.sendSignals(7, SCAM_URL);
    assert.equal(again.verdict.level, 'high');
    assert.deepEqual(again.ui, { banner: false, warning: false });
    assert.equal(h.tabUpdates.length, updates);
    assert.equal((await h.statsSnapshot()).counters.proceeds, 1);
  });

  test('"離開此網站" opens a new tab page, even with an expired token', async () => {
    const h = await createHarness();
    assert.deepEqual(await h.send({ type: MSG.LEAVE, token: 'f'.repeat(32) }, warningSender(5)), { ok: true });
    assert.deepEqual(h.tabUpdates.at(-1), { tabId: 5, url: LEAVE_URL });
    assert.equal((await h.statsSnapshot()).counters.leaves, 1);
  });

  test('medium risk shows the banner, low risk only the badge, official sites a check mark', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    const medium = await h.sendSignals(1, MEDIUM_URL);
    assert.equal(medium.verdict.level, 'medium');
    assert.deepEqual(medium.ui, { banner: true, warning: false });
    assert.deepEqual(h.badges.get(1), { text: '中', color: '#f29900', textColor: '#202124', title: 'ScamSense：中風險（風險分數 45）' });

    const low = await h.sendSignals(2, 'https://mild.example/');
    assert.deepEqual(low.ui, { banner: false, warning: false });
    assert.equal(h.badges.get(2).text, '低');
    assert.equal(h.badges.get(2).color, '#f9ab00');

    const official = await h.sendSignals(3, 'https://www.cathaybk.com.tw/cathaybk/');
    assert.equal(official.verdict.level, 'safe');
    assert.deepEqual(h.badges.get(3), { text: '✓', color: '#188038', textColor: '#ffffff', title: 'ScamSense：國泰世華銀行 官方網站' });

    await h.sendSignals(4, SAFE_URL);
    assert.equal(h.badges.get(4).text, '');
    assert.equal(h.tabUpdates.length, 0);
    assert.equal((await h.statsSnapshot()).counters.bannersShown, 1);
  });

  test('does not redirect when the tab has already moved on (race checks)', async () => {
    // A fresh worker per case: the first high verdict would otherwise be served from
    // the verdict cache by the fast path.
    const moved = await createHarness();
    moved.showPage(7, 'https://www.example.org/elsewhere');
    assert.deepEqual((await moved.sendSignals(7, SCAM_URL)).ui, { banner: true, warning: false });
    assert.equal(moved.tabUpdates.length, 0);

    const replaced = await createHarness();
    const documentId = await replaced.visit(8, SCAM_URL);
    const stale = await replaced.sendSignals(8, SCAM_URL, signalsFor(), { documentId: `${documentId}-old` });
    assert.equal(stale.ui.warning, false, 'a different document now lives in the frame');
    assert.equal(replaced.tabUpdates.length, 0);

    const superseded = await createHarness();
    await superseded.background.onBeforeNavigate({ tabId: 9, frameId: 0, url: SCAM_URL, timeStamp: START });
    superseded.showPage(9, SCAM_URL);
    await superseded.background.onBeforeNavigate({ tabId: 9, frameId: 0, url: 'https://www.example.org/next', timeStamp: START });
    assert.equal((await superseded.sendSignals(9, SCAM_URL)).ui.warning, false, 'a newer navigation started');
    assert.equal(superseded.tabUpdates.length, 0);
  });

  test('skips non-analysable pages and honours the protection switch', async () => {
    const h = await createHarness();
    assert.deepEqual(await h.sendSignals(1, 'http://localhost:3000/login'), { skip: 'local_or_private' });
    assert.deepEqual(await h.sendSignals(1, 'http://192.168.0.1/'), { skip: 'local_or_private' });

    await h.storage.local.set({ settings: { ...DEFAULT_SETTINGS, protectionEnabled: false } });
    await h.settle();
    assert.deepEqual(await h.sendSignals(1, SCAM_URL), { skip: 'protection_disabled' });
    assert.equal(await h.visit(2, SCAM_URL) !== false, true);
    assert.equal(h.engine.calls.length, 0);
    assert.deepEqual(await h.send({ type: MSG.GET_TAB_VERDICT, tabId: 1 }, POPUP), { verdict: null, skip: 'protection_disabled' });
  });

  test('demo mode analyses *.localhost hosts as the real domain', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, demoMode: true } });
    const url = 'http://cathaybk-login.com.localhost:8080/login';
    await h.visit(3, url);
    const response = await h.sendSignals(3, url);
    assert.equal(response.verdict.unicodeRegistrableDomain, 'cathaybk-login.com');
    assert.equal(response.ui.warning, true);
    assert.equal(h.backendCalls().length, 0, 'demo hosts are never sent to the backend');
  });

  test('re-sanitizes page signals from the renderer before the engine sees them', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    const hostile = JSON.parse(JSON.stringify({
      ...signalsFor(),
      text: 'x'.repeat(100_000),
      title: 't'.repeat(10_000),
      headings: Array.from({ length: 500 }, () => 'h'.repeat(1000)),
      inputs: Array.from({ length: 1000 }, () => ({ form: 99999, tag: 'script', type: 'password'.repeat(10), name: 'n'.repeat(5000), visible: 'yes' })),
      forms: Array.from({ length: 400 }, () => ({ action: 'javascript:alert(1)', method: 'DELETE', inputCount: -5 })),
      links: { total: 'many', hosts: { '<script>': 5, 'ok.example': 3, ['a'.repeat(300)]: 1 }, contact: { line: 1e12 } },
    }));
    const polluted = JSON.parse('{"v":1,"__proto__":{"polluted":true},"text":"abc"}');
    await h.sendSignals(1, SAFE_URL, hostile);
    await h.sendSignals(2, SAFE_URL, polluted);
    await h.sendSignals(3, SAFE_URL, 'not an object');
    await h.sendSignals(4, SAFE_URL, { ...signalsFor(), v: 2 });

    const [first, second, third, fourth] = h.engine.calls.map((call) => call.signals);
    assert.equal(first.text.length, 20_000);
    assert.equal(first.title.length, 300);
    assert.equal(first.headings.length, 20);
    assert.ok(first.headings.every((heading) => heading.length <= 150));
    assert.equal(first.inputs.length, 200);
    assert.ok(first.inputs.every((input) => input.name.length <= 100 && input.form === -1 && typeof input.visible === 'boolean'));
    assert.ok(first.forms.length <= 50 && first.forms.every((form) => form.action === '' && form.inputCount >= 0));
    assert.deepEqual(Object.keys(first.links.hosts), ['ok.example']);
    assert.equal(second.text, 'abc');
    assert.equal({}.polluted, undefined);
    assert.equal(third, null);
    assert.equal(fourth, null);
  });

  test('falls back to URL-only analysis when page signals make the engine fail', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    const response = await h.sendSignals(1, MEDIUM_URL, signalsFor({ text: 'THROW' }));
    assert.equal(response.verdict.level, 'medium');
    assert.equal(h.engine.calls.length, 2);
    assert.equal(h.engine.calls[1].signals, null);
    assert.equal(h.logs.length, 1);
  });

  test('popup verdict: stored page verdict, URL-only fallback and skip reasons', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    h.showPage(1, MEDIUM_URL);
    await h.sendSignals(1, MEDIUM_URL);
    const stored = await h.send({ type: MSG.GET_TAB_VERDICT, tabId: 1 }, POPUP);
    assert.equal(stored.partial, false);
    assert.equal(stored.verdict.level, 'medium');
    assert.ok(!('url' in stored.verdict) && !('facts' in stored.verdict));

    h.showPage(2, 'https://mild.example/page');
    const partial = await h.send({ type: MSG.GET_TAB_VERDICT, tabId: 2 }, POPUP);
    assert.equal(partial.partial, true);
    assert.equal(partial.verdict.level, 'low');

    h.showPage(3, 'chrome://settings/');
    assert.deepEqual(await h.send({ type: MSG.GET_TAB_VERDICT, tabId: 3 }, POPUP), { verdict: null, skip: 'not_http' });
    h.showPage(4, `${WARNING_PAGE}#${'a'.repeat(32)}`);
    assert.deepEqual(await h.send({ type: MSG.GET_TAB_VERDICT, tabId: 4 }, POPUP), { verdict: null, skip: 'warning_page' });
    assert.deepEqual(await h.send({ type: MSG.GET_TAB_VERDICT, tabId: 99 }, POPUP), { verdict: null, skip: 'unavailable' });
    assert.deepEqual(await h.send({ type: MSG.GET_TAB_VERDICT, tabId: '1' }, POPUP), { error: 'invalid_message' });

    await h.background.onTabRemoved(1);
    h.frames.delete(1);
    assert.deepEqual(await h.send({ type: MSG.GET_TAB_VERDICT, tabId: 1 }, POPUP), { verdict: null, skip: 'unavailable' });
  });

  test('SPA navigations ask the top-frame content script to rescan', async () => {
    const h = await createHarness();
    await h.background.onHistoryStateUpdated({ tabId: 4, frameId: 0, url: 'https://app.example.org/#/next' });
    await h.background.onHistoryStateUpdated({ tabId: 4, frameId: 2, url: 'https://ads.example/' });
    assert.deepEqual(h.tabMessages, [{ tabId: 4, message: { type: MSG.RESCAN }, options: { frameId: 0 } }]);

    h.failTabMessages(new Error('Could not establish connection. Receiving end does not exist.'));
    await h.background.onHistoryStateUpdated({ tabId: 5, frameId: 0, url: 'https://app.example.org/#/x' });
    assert.equal(h.logs.length, 0, 'a tab without content script is not an error');
  });

  test('the badge shows the warning page as blocked and is cleared on navigation', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    await h.sendSignals(1, MEDIUM_URL);
    assert.equal(h.badges.get(1).text, '中');
    await h.background.onCommitted({ tabId: 1, frameId: 0, url: SAFE_URL, timeStamp: START });
    assert.equal(h.badges.get(1).text, '');
    await h.background.onCommitted({ tabId: 1, frameId: 0, url: `${WARNING_PAGE}#${'a'.repeat(32)}`, timeStamp: START });
    assert.equal(h.badges.get(1).title, 'ScamSense：已攔截可疑網站');
    assert.equal(h.badges.get(1).text, '高');
  });
});

describe('fast path before the page loads (spec §5.3)', () => {
  test('a domain cached as high risk is blocked at onBeforeNavigate, timed from the event', async () => {
    const h = await createHarness();
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL);
    const analyses = h.engine.calls.length;

    const url = 'https://www.cathaybk-login.com/other/path';
    await h.background.onBeforeNavigate({ tabId: 2, frameId: 0, url, timeStamp: h.clock.now - 3 });
    assert.equal(h.engine.calls.length, analyses, 'no new analysis needed');
    const token = h.lastWarningToken(2);
    const warning = await h.send({ type: MSG.GET_WARNING, token }, warningSender(2, token));
    assert.equal(warning.url, url);
    assert.equal(warning.cached, true);
    assert.equal(warning.source, 'verdict_cache');
    assert.equal(warning.elapsedMs, 3);
    const stats = await h.statsSnapshot();
    assert.equal(stats.histograms.cachedCheckMs['0-4'], 1);
  });

  test('a known high-risk site in a sub-frame blocks the tab (EXT-04)', async () => {
    const h = await createHarness();
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL);
    await h.background.onBeforeNavigate({ tabId: 2, frameId: 1, url: SCAM_URL, timeStamp: START });
    assert.notEqual(h.lastWarningToken(2), null);
  });

  test('a same-document URL change does not cancel the fast path (EXT-02)', async () => {
    const h = await createHarness();
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL);
    const pending = h.background.onBeforeNavigate({ tabId: 7, frameId: 0, url: SCAM_URL, timeStamp: START });
    await h.background.onHistoryStateUpdated({ tabId: 7, frameId: 0, url: SCAM_URL + '?r', timeStamp: START });
    await pending;
    assert.notEqual(h.lastWarningToken(7), null);
  });

  test('ignores trusted domains and superseded navigations', async () => {
    const h = await createHarness();
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL);
    const updates = h.tabUpdates.length;

    const first = h.background.onBeforeNavigate({ tabId: 3, frameId: 0, url: SCAM_URL, timeStamp: START });
    const second = h.background.onBeforeNavigate({ tabId: 3, frameId: 0, url: SAFE_URL, timeStamp: START });
    await Promise.all([first, second]);
    assert.equal(h.tabUpdates.length, updates);

    await h.send({ type: MSG.ALLOWLIST_ADD, input: 'cathaybk-login.com' }, OPTIONS);
    await h.background.onBeforeNavigate({ tabId: 4, frameId: 0, url: SCAM_URL, timeStamp: START });
    assert.equal(h.tabUpdates.length, updates);
  });

  test('server-side redirects to a cached domain are caught at onCommitted', async () => {
    const h = await createHarness();
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL);
    await h.background.onBeforeNavigate({ tabId: 6, frameId: 0, url: 'https://short.example/abc', timeStamp: START });
    assert.equal(h.lastWarningToken(6), null);
    await h.background.onCommitted({ tabId: 6, frameId: 0, url: SCAM_URL, timeStamp: START });
    assert.notEqual(h.lastWarningToken(6), null);
  });

  test('changing the sensitivity or demo mode clears the verdict cache', async () => {
    const h = await createHarness();
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL);
    assert.equal((await h.send({ type: MSG.GET_STATUS }, OPTIONS)).verdictCacheSize, 1);
    await h.storage.local.set({ settings: { ...DEFAULT_SETTINGS, sensitivity: 'strict' } });
    await h.settle();
    assert.equal((await h.send({ type: MSG.GET_STATUS }, OPTIONS)).verdictCacheSize, 0);
  });

  test('turning protection off clears the badges of analysed tabs', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    await h.sendSignals(1, MEDIUM_URL);
    await h.storage.local.set({ settings: { ...DEFAULT_SETTINGS, protectionEnabled: false } });
    await h.settle();
    assert.equal(h.badges.get(1).text, '');
  });
});

describe('backend reputation (spec §5.3, §6.1)', () => {
  test('is only queried for suspicious pages, with nothing but the registrable domain', async () => {
    const routes = { '/api/v1/reputation': ({ body }) => jsonResponse(reputationJson(body.domain)) };
    const h = await createHarness({ routes });
    await h.visit(1, SAFE_URL);
    await h.sendSignals(1, SAFE_URL);
    await h.sendSignals(2, 'https://www.cathaybk.com.tw/');
    assert.equal(h.backendCalls().length, 0, 'safe and official pages are never sent');

    await h.sendSignals(3, MEDIUM_URL);
    const [call] = h.backendCalls();
    assert.equal(call.url, `${DEFAULT_BACKEND}/api/v1/reputation`);
    assert.equal(call.init.method, 'POST');
    assert.equal(call.init.body, '{"domain":"suspicious-shop.top"}');
    assert.equal(call.init.credentials, 'omit');
    assert.equal(call.init.redirect, 'error');
    assert.equal(call.init.cache, 'no-store');
    assert.equal(call.init.referrerPolicy, 'no-referrer');
    assert.equal(call.init.headers['Content-Type'], 'application/json');
    assert.ok(call.init.signal instanceof AbortSignal);
  });

  test('a young domain raises the verdict to high; answers are cached for 12 hours', async () => {
    const routes = { '/api/v1/reputation': ({ body }) => jsonResponse(reputationJson(body.domain, { ageDays: 5 })) };
    const h = await createHarness({ routes });
    await h.visit(1, MEDIUM_URL);
    const response = await h.sendSignals(1, MEDIUM_URL);
    assert.equal(response.verdict.level, 'high');
    assert.ok(response.verdict.findings.some((finding) => finding.id === 'new_domain'));

    await h.send({ type: MSG.CLEAR_STATS }, OPTIONS);
    await h.send({ type: MSG.CHECK_URL, input: 'suspicious-shop.top' }, POPUP);
    assert.equal(h.backendCalls().length, 1, 'served from the reputation cache');
    h.clock.now += 12 * HOUR + 1;
    await h.send({ type: MSG.CHECK_URL, input: 'suspicious-shop.top' }, POPUP);
    assert.equal(h.backendCalls().length, 2, 'expired after 12 hours');
  });

  test('backend failures degrade to local analysis with a 60 s back-off', async () => {
    let status = 503;
    const routes = {
      '/api/v1/reputation': ({ body }) => (status === 200 ? jsonResponse(reputationJson(body.domain)) : jsonResponse({ detail: 'down' }, { status })),
    };
    const h = await createHarness({ routes });
    const response = await h.sendSignals(1, MEDIUM_URL);
    assert.equal(response.verdict.level, 'medium');
    assert.equal(h.engine.calls.at(-1).reputation, null);

    await h.sendSignals(2, 'https://other.suspicious-shop.top/');
    assert.equal(h.backendCalls().length, 1, 'backing off');
    h.clock.now += 61_000;
    status = 200;
    await h.send({ type: MSG.CHECK_URL, input: 'suspicious-shop.top' }, POPUP);
    assert.equal(h.backendCalls().length, 2);
    const stats = await h.statsSnapshot();
    assert.equal(stats.counters.reputationQueries, 2);
    assert.equal(stats.counters.reputationFailures, 1);
  });

  test('a hanging backend is aborted by the timeout', async () => {
    const routes = {
      '/api/v1/reputation': ({ init }) => new Promise((resolve, reject) => {
        init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
      }),
    };
    const h = await createHarness({ routes, reputationTimeoutMs: 40 });
    const started = performance.now();
    const response = await h.sendSignals(1, MEDIUM_URL);
    assert.ok(performance.now() - started < 2000);
    assert.equal(response.verdict.level, 'medium');
  });

  test('rejects oversized, non-JSON, mistyped and off-target answers', async () => {
    const answers = [
      () => jsonResponse({ ...reputationJson('suspicious-shop.top', { ageDays: 1 }), padding: 'x'.repeat(70_000) }),
      () => jsonResponse(reputationJson('suspicious-shop.top', { ageDays: 1 }), { headers: { 'content-length': '999999' } }),
      () => jsonResponse('{"domain": "suspicious-shop.top", '),
      () => new Response(JSON.stringify(reputationJson('suspicious-shop.top', { ageDays: 1 })), { headers: { 'content-type': 'text/html' } }),
      () => jsonResponse(reputationJson('other-domain.com', { ageDays: 1 })),
      () => jsonResponse([1, 2, 3]),
    ];
    for (const answer of answers) {
      const h = await createHarness({ routes: { '/api/v1/reputation': answer } });
      const response = await h.sendSignals(1, MEDIUM_URL);
      assert.equal(response.verdict.level, 'medium', answer.toString());
      assert.equal(h.engine.calls.at(-1).reputation, null);
      assert.equal(serialized(await h.storage.local.get('reputationCache')).includes('other-domain'), false);
    }
  });

  test('hostile reputation JSON is sanitized by the core before use', async () => {
    const hostile = JSON.parse(`{"domain":"suspicious-shop.top","__proto__":{"polluted":true},
      "rdap":{"status":"<b>ok</b>","age_days":-4,"registrar":"${'r'.repeat(5000)}","source":"javascript:alert(1)"},
      "blocklist":{"status":"ok","listed":"yes","sources":["<script>"]}}`);
    const h = await createHarness({ routes: { '/api/v1/reputation': () => jsonResponse(hostile) } });
    const response = await h.sendSignals(1, MEDIUM_URL);
    assert.equal(response.verdict.level, 'medium');
    const used = h.engine.calls.at(-1).reputation;
    assert.equal(used.rdap.status, 'error');
    assert.equal(used.rdap.age_days, null);
    assert.equal(used.rdap.source, null);
    assert.ok(used.rdap.registrar.length <= 200);
    assert.equal(used.blocklist.listed, false);
    assert.deepEqual(used.blocklist.sources, []);
    assert.equal({}.polluted, undefined);
  });

  test('is not used when disabled, and a custom backend needs its host permission', async () => {
    const routes = { '/api/v1/reputation': ({ body }) => jsonResponse(reputationJson(body.domain)) };
    const disabled = await createHarness({ routes, settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    await disabled.sendSignals(1, MEDIUM_URL);
    assert.equal(disabled.backendCalls().length, 0);

    const custom = await createHarness({ routes, settings: { ...DEFAULT_SETTINGS, backendUrl: 'https://rep.example.org' } });
    await custom.sendSignals(1, MEDIUM_URL);
    assert.equal(custom.backendCalls().length, 0, 'no permission granted yet');
    assert.equal((await custom.send({ type: MSG.GET_STATUS }, OPTIONS)).backendPermitted, false);
    custom.grantedOrigins.add('https://rep.example.org/*');
    await custom.sendSignals(2, 'https://second.suspicious-shop.top/');
    assert.deepEqual(custom.backendCalls().map((call) => call.url), ['https://rep.example.org/api/v1/reputation']);
  });

  test('concurrent lookups for one domain share a single request', async () => {
    let calls = 0;
    const client = createReputationClient({
      storage: memoryArea(),
      fetch: async (url, init) => {
        calls += 1;
        await new Promise((resolve) => setTimeout(resolve, 5));
        return jsonResponse(reputationJson(JSON.parse(init.body).domain));
      },
      sanitize: sanitizeReputation,
      now: () => START,
    });
    const results = await Promise.all([1, 2, 3].map(() => client.lookup('suspicious-shop.top', DEFAULT_BACKEND)));
    assert.equal(calls, 1);
    assert.ok(results.every((result) => result.reputation?.domain === 'suspicious-shop.top'));
    assert.deepEqual(await client.lookup('not a domain', DEFAULT_BACKEND), { reputation: null, cached: false, error: 'invalid_domain' });
    assert.equal(calls, 1);
  });
});

describe('hashed 165 blocklist (spec §6.1)', () => {
  test('SHA-256 prefixes match the independently computed vectors', async () => {
    for (const vector of VECTORS.vectors) {
      assert.equal(await domainPrefix(vector.domain, subtle), vector.prefix, vector.domain);
      assert.equal(vector.prefix, Number.parseInt(vector.sha256.slice(0, 8), 16));
    }
  });

  test('decodes the base64 big-endian array and binary-searches it', () => {
    const prefixes = decodePrefixes(VECTORS.blocklist.prefixes);
    const expected = [...new Set(VECTORS.vectors.filter((v) => VECTORS.listed.includes(v.domain)).map((v) => v.prefix))].sort((a, b) => a - b);
    assert.deepEqual([...prefixes], expected);
    for (const vector of VECTORS.vectors) {
      assert.equal(containsPrefix(prefixes, vector.prefix), VECTORS.listed.includes(vector.domain), vector.domain);
    }
    assert.equal(containsPrefix(new Uint32Array(0), 1), false);
    assert.equal(containsPrefix(Uint32Array.of(0, 0xffffffff), 0xffffffff), true);
    assert.equal(containsPrefix(Uint32Array.of(0, 0xffffffff), 0), true);
  });

  test('rejects malformed prefix arrays', () => {
    const encode = (...values) => {
      const bytes = Buffer.alloc(values.length * 4);
      values.forEach((value, index) => bytes.writeUInt32BE(value, index * 4));
      return bytes.toString('base64');
    };
    assert.equal(decodePrefixes('').length, 0);
    for (const bad of [null, 42, 'not base64!', 'QUJD', 'AAAAAQ==AAAA', encode(2, 1), encode(5, 5), Buffer.alloc(5).toString('base64')]) {
      assert.throws(() => decodePrefixes(bad), Error, String(bad));
    }
  });

  test('syncs with ETag / If-None-Match, keeps the last good copy and survives restarts', async () => {
    const storage = memoryArea();
    const requests = [];
    let answer = () => jsonResponse(VECTORS.blocklist, { headers: { etag: '"v1"' } });
    const fetch = async (url, init) => {
      requests.push({ url, headers: init.headers });
      return answer();
    };
    let clock = START;
    const blocklist = createBlocklist({ storage, fetch, subtle, now: () => clock });
    assert.deepEqual(await blocklist.sync(DEFAULT_BACKEND), { status: 'updated', count: 6 });
    assert.equal(requests[0].url, `${DEFAULT_BACKEND}/api/v1/blocklist`);
    assert.equal(requests[0].headers['If-None-Match'], undefined);
    for (const domain of VECTORS.listed) assert.equal(await blocklist.has(domain), true, domain);
    for (const domain of VECTORS.notListed) assert.equal(await blocklist.has(domain), false, domain);

    answer = () => new Response(null, { status: 304 });
    clock += HOUR;
    assert.deepEqual(await blocklist.sync(DEFAULT_BACKEND), { status: 'not_modified', count: 6 });
    assert.equal(requests[1].headers['If-None-Match'], '"v1"');
    assert.equal(blocklist.status().fetchedAt, clock);

    answer = () => jsonResponse({ ...VECTORS.blocklist, count: 99 });
    await assert.rejects(blocklist.sync(DEFAULT_BACKEND));
    answer = () => jsonResponse({ ...VECTORS.blocklist, format: 'plain-domains' });
    await assert.rejects(blocklist.sync(DEFAULT_BACKEND));
    assert.equal(await blocklist.has(VECTORS.listed[0]), true, 'old list kept after a bad update');

    const restarted = createBlocklist({ storage, fetch, subtle, now: () => clock });
    await restarted.load();
    assert.equal(await restarted.has(VECTORS.listed[0]), true);
    assert.deepEqual(restarted.status(), { count: 6, version: VECTORS.blocklist.version, updatedAt: VECTORS.blocklist.updated_at, fetchedAt: clock, sources: VECTORS.blocklist.sources });

    await storage.set({ blocklist: 'corrupted!' });
    const corrupt = createBlocklist({ storage, fetch, subtle, now: () => clock });
    await corrupt.load();
    assert.equal(corrupt.status().count, 0);
    assert.deepEqual(await storage.get(['blocklist', 'blocklistMeta']), {});
  });

  test('a listed domain is blocked before the page loads; the backend can refute a collision', async () => {
    const payload = await blocklistPayload(['fake-165-refund.top', 'www-cathaybk.com', 'cathaybk.com.tw']);
    let reputation = () => jsonResponse({ detail: 'down' }, { status: 503 });
    const routes = {
      '/api/v1/blocklist': () => jsonResponse(payload),
      '/api/v1/reputation': (request) => reputation(request),
    };
    const h = await createHarness({ routes });
    await h.background.onInstalled({ reason: 'install' });
    assert.equal((await h.send({ type: MSG.GET_STATUS }, OPTIONS)).blocklist.count, 3);

    await h.visit(1, 'https://fake-165-refund.top/refund');
    const token = h.lastWarningToken(1);
    assert.notEqual(token, null, 'blocked while the backend is down');
    assert.equal((await h.send({ type: MSG.GET_WARNING, token }, warningSender(1, token))).source, 'blocklist');

    reputation = ({ body }) => jsonResponse(reputationJson(body.domain, { listed: false }));
    h.clock.now += 61_000; // past the back-off started by the failed lookup
    assert.notEqual(await h.visit(2, 'https://www-cathaybk.com/'), false, 'backend says not listed: prefix collision');
    assert.notEqual(await h.visit(3, 'https://www.cathaybk.com.tw/'), false, 'official domains are never blocked');
  });

  test('the sync alarm is created on install and runs every 6 hours', async () => {
    const routes = { '/api/v1/blocklist': () => jsonResponse(VECTORS.blocklist) };
    const h = await createHarness({ routes });
    await h.background.onInstalled({ reason: 'install' });
    assert.deepEqual(h.alarms.get(BLOCKLIST_ALARM), { name: BLOCKLIST_ALARM, delayInMinutes: 1, periodInMinutes: 360 });
    assert.equal(h.backendCalls().length, 1);

    await h.background.onAlarm({ name: 'something-else' });
    assert.equal(h.backendCalls().length, 1);
    await h.background.onAlarm({ name: BLOCKLIST_ALARM });
    assert.equal(h.backendCalls().length, 2);

    await h.storage.local.set({ settings: { ...DEFAULT_SETTINGS, blocklistSyncEnabled: false } });
    await h.settle();
    await h.background.onAlarm({ name: BLOCKLIST_ALARM });
    assert.equal(h.backendCalls().length, 2, 'sync disabled');
    assert.deepEqual(await h.send({ type: MSG.SYNC_BLOCKLIST }, OPTIONS), { status: 'updated', count: 6 }, 'manual sync from options');

    const restarted = await createHarness({ routes, storage: h.storage });
    restarted.alarms.set(BLOCKLIST_ALARM, h.alarms.get(BLOCKLIST_ALARM));
    await restarted.background.onStartup();
    assert.equal(restarted.backendCalls().length, 0, 'start-up only checks the alarm');
  });
});

describe('local statistics and privacy (spec §5.5)', () => {
  test('stored statistics never contain URLs, paths, queries or page text', async () => {
    const h = await createHarness({ routes: { '/api/v1/reputation': ({ body }) => jsonResponse(reputationJson(body.domain)) } });
    const secretText = '身分證字號 A123456789 信用卡 4111111111111111';
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL, signalsFor({ password: true, text: secretText }));
    await h.sendSignals(2, MEDIUM_URL, signalsFor({ text: secretText }));
    await h.sendSignals(3, SAFE_URL, signalsFor({ text: secretText }));
    await h.send({ type: MSG.REPORT, kind: 'false_positive' }, contentSender(2, MEDIUM_URL));
    await h.send({ type: MSG.REPORT, kind: 'missed_scam', tabId: 3 }, POPUP);

    const stats = await h.statsSnapshot();
    const json = serialized(stats);
    for (const forbidden of ['http', '/', '?', 'acct', 'A123456789', '4111', 'cart', 'news', '身分證']) {
      assert.equal(json.includes(forbidden), false, `stats contain ${forbidden}`);
    }
    assert.deepEqual(stats.counters.pages, { safe: 1, low: 0, medium: 1, high: 1 });
    assert.deepEqual(stats.events.map((event) => event.registrableDomain), ['cathaybk-login.com', 'suspicious-shop.top']);
    assert.deepEqual(Object.keys(stats.events[0]).sort(), ['cached', 'elapsedMs', 'findingIds', 'level', 'registrableDomain', 'score', 'ts']);
    assert.deepEqual(stats.feedback.map((entry) => [entry.kind, entry.registrableDomain, entry.source]), [
      ['false_positive', 'suspicious-shop.top', 'content'],
      ['missed_scam', 'example.org', 'popup'],
    ]);

    const local = h.storage.local.dump();
    for (const forbidden of ['/login', 'acct=', 'A123456789', '/cart', '/news']) {
      assert.equal(local.includes(forbidden), false, `chrome.storage.local contains ${forbidden}`);
    }

    const exported = await h.send({ type: MSG.EXPORT_STATS }, OPTIONS);
    assert.equal(exported.format, 'scamsense-local-stats');
    assert.equal(exported.engineVersion, 'test-engine');
    assert.equal(exported.extensionVersion, '1.0.0');
    assert.ok(!('backendUrl' in exported.settings));
    assert.equal(serialized(exported).includes('http'), false);
  });

  test('the event log is a bounded ring buffer and safe pages are only counted', async () => {
    const storage = memoryArea();
    const stats = createStats({ storage, now: () => START, isEnabled: () => true });
    await stats.load();
    for (let i = 0; i < 2100; i++) {
      stats.recordAnalysis({ registrableDomain: `d${i}.example`, level: 'high', score: 90, findingIds: ['x'], elapsedMs: i % 2000, cached: false });
    }
    stats.recordAnalysis({ registrableDomain: 'safe.example', level: 'safe', score: 0, findingIds: [], elapsedMs: 1, cached: false });
    const snapshot = stats.snapshot();
    assert.equal(snapshot.events.length, 2000);
    assert.equal(snapshot.events[0].registrableDomain, 'd100.example');
    assert.equal(snapshot.counters.pages.high, 2100);
    assert.equal(snapshot.counters.pages.safe, 1);
    assert.equal(Object.values(snapshot.histograms.analysisMs).reduce((a, b) => a + b, 0), 2101);
    assert.deepEqual(HISTOGRAM_BUCKETS.map((bucket) => bucket.label), Object.keys(snapshot.histograms.analysisMs));
    await stats.flush();
    assert.equal((await storage.get('stats')).stats.events.length, 2000);
  });

  test('bad entries are dropped when statistics are loaded, and recording can be disabled', async () => {
    const storage = memoryArea();
    await storage.set({
      stats: {
        schema: 1,
        since: '2026-12-01T00:00:00.000Z',
        counters: { pages: { high: 3, safe: -5 }, reports: { false_positive: 'many' }, proceeds: 2 },
        events: [
          { ts: '2026-12-02T00:00:00Z', registrableDomain: 'ok.example', level: 'high', score: 80, findingIds: ['a', '../b'], elapsedMs: 5 },
          { ts: '2026-12-02T00:00:00Z', registrableDomain: 'https://evil.example/path?q=1', level: 'high' },
          { ts: 'yesterday', registrableDomain: 'x.example', level: 'high' },
          { ts: '2026-12-02T00:00:00Z', registrableDomain: 'safe.example', level: 'safe' },
        ],
        feedback: [{ ts: '2026-12-02T00:00:00Z', kind: 'spam' }],
      },
    });
    let enabled = true;
    const stats = createStats({ storage, now: () => START, isEnabled: () => enabled });
    await stats.load();
    const snapshot = stats.snapshot();
    assert.equal(snapshot.counters.pages.high, 3);
    assert.equal(snapshot.counters.pages.safe, 0);
    assert.equal(snapshot.counters.reports.false_positive, 0);
    assert.equal(snapshot.counters.proceeds, 2);
    assert.deepEqual(snapshot.events.map((event) => [event.registrableDomain, event.findingIds]), [['ok.example', ['a']]]);
    assert.deepEqual(snapshot.feedback, []);

    enabled = false;
    assert.equal(stats.recordReport({ kind: 'false_positive', source: 'popup' }), false);
    assert.equal(stats.increment('proceeds'), false);
    assert.equal(stats.snapshot().counters.proceeds, 2);
  });

  test('reports, manual checks and clearing through messages', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    assert.deepEqual(await h.send({ type: MSG.REPORT, kind: 'spam' }, POPUP), { error: 'invalid_message' });
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL);
    const token = h.lastWarningToken(1);
    assert.deepEqual(await h.send({ type: MSG.REPORT, kind: 'false_positive', token }, warningSender(1, token)), { ok: true, recorded: true });
    const stats = await h.send({ type: MSG.GET_STATS }, OPTIONS);
    assert.deepEqual(stats.stats.feedback.at(-1).registrableDomain, 'cathaybk-login.com');
    assert.equal(stats.stats.feedback.at(-1).source, 'warning');
    assert.equal(stats.stats.counters.warningsShown, 1);

    assert.deepEqual(await h.send({ type: MSG.CLEAR_STATS }, OPTIONS), { ok: true });
    const cleared = await h.send({ type: MSG.GET_STATS }, OPTIONS);
    assert.equal(cleared.stats.events.length, 0);
    assert.equal(cleared.stats.counters.reports.false_positive, 0);
  });
});

describe('manual check, allowlist and caches (popup / options)', () => {
  test('SS_CHECK_URL validates user input and returns a compact verdict', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    const check = (input, sender = POPUP) => h.send({ type: MSG.CHECK_URL, input }, sender);
    const result = await check('cathaybk-login.com/login');
    assert.equal(result.verdict.level, 'high');
    assert.ok(!('url' in result.verdict));
    assert.equal((await check('HTTPS://WWW.EXAMPLE.ORG/A', OPTIONS)).verdict.level, 'safe');

    for (const input of ['', '   ', 'javascript:alert(1)', 'data:text/html,<script>alert(1)</script>', 'file:///etc/passwd',
      'x'.repeat(2049), 'https://exa mple.org/', 'example.org\u0000', 42, null, { href: 'https://a.example' }]) {
      const response = await check(input);
      assert.equal(response.error, 'invalid_input', JSON.stringify(input));
      assert.match(response.message, /[\u4e00-\u9fff]/, 'zh-TW explanation');
    }
    assert.deepEqual(await check('http://127.0.0.1/admin'), { error: 'local_or_private', message: '這是本機或私人網路位址，不在檢查範圍內。' });
    assert.equal((await h.statsSnapshot()).counters.manualChecks, 2);
  });

  test('the permanent allowlist suppresses warnings and can be edited', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    const added = await h.send({ type: MSG.ALLOWLIST_ADD, input: 'https://www.cathaybk-login.com/path?q=1' }, OPTIONS);
    assert.deepEqual(added, { ok: true, domain: 'cathaybk-login.com', domains: ['cathaybk-login.com'] });
    assert.deepEqual((await h.storage.local.get('allowlist')).allowlist, ['cathaybk-login.com']);

    await h.visit(1, SCAM_URL);
    const response = await h.sendSignals(1, SCAM_URL);
    assert.deepEqual(response.ui, { banner: false, warning: false });
    assert.equal(h.engine.calls.at(-1).context.userAllowlisted, true);

    assert.equal((await h.send({ type: MSG.ALLOWLIST_ADD, input: 'javascript:alert(1)' }, OPTIONS)).error, 'invalid_input');
    assert.equal((await h.send({ type: MSG.ALLOWLIST_ADD, input: 'localhost' }, OPTIONS)).error, 'local_or_private');
    assert.deepEqual(await h.send({ type: MSG.ALLOWLIST_REMOVE, domain: '<script>' }, OPTIONS), { error: 'invalid_message' });
    assert.deepEqual(await h.send({ type: MSG.ALLOWLIST_REMOVE, domain: 'cathaybk-login.com' }, OPTIONS), { ok: true, domains: [] });
    assert.deepEqual(await h.send({ type: MSG.GET_ALLOWLIST }, OPTIONS), { domains: [] });
  });

  test('the allowlist is capped and its storage is validated', async () => {
    const local = memoryArea();
    const session = createStorageArea('session', noStorageEvents);
    await local.set({ allowlist: ['ok.example', 'https://bad.example/', 42, '<b>x</b>', 'ok.example'] });
    const trust = createTrustStore({ session, local });
    await trust.load();
    assert.deepEqual(trust.allowlistEntries(), ['ok.example']);
    for (let i = trust.allowlistEntries().length; i < MAX_ALLOWLIST_ENTRIES; i++) {
      assert.equal((await trust.addToAllowlist(`d${i}.example`)).ok, true);
    }
    assert.deepEqual(await trust.addToAllowlist('one-more.example'), { ok: false, error: 'allowlist_full' });
    assert.deepEqual(await trust.addToAllowlist('Not A Domain'), { ok: false, error: 'invalid_domain' });
  });

  test('SS_CLEAR_CACHES forgets cached verdicts and session trust', async () => {
    const h = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    await h.visit(1, SCAM_URL);
    await h.sendSignals(1, SCAM_URL);
    const token = h.lastWarningToken(1);
    await h.send({ type: MSG.PROCEED, token }, warningSender(1, token));
    assert.deepEqual(await h.send({ type: MSG.CLEAR_CACHES }, OPTIONS), { ok: true });
    assert.equal((await h.send({ type: MSG.GET_STATUS }, POPUP)).verdictCacheSize, 0);
    await h.visit(2, SCAM_URL);
    assert.equal((await h.sendSignals(2, SCAM_URL)).ui.warning, true, 'session trust was cleared');
  });
});

describe('link warnings on hover (SS_CHECK_LINK)', () => {
  const checkLink = (h, url, sender = contentSender(1, SAFE_URL)) => h.send({ type: MSG.CHECK_LINK, url }, sender);

  test('only the top-frame content script may ask, with an http(s) URL of bounded length', async () => {
    const h = await createHarness();
    for (const sender of [POPUP, OPTIONS, warningSender(1), contentSender(1, SAFE_URL, { frameId: 2 })]) {
      assert.deepEqual(await checkLink(h, SCAM_URL, sender), { error: 'forbidden' });
    }
    for (const url of [undefined, 42, '', 'javascript:alert(1)', 'mailto:x', 'file:///etc/passwd', 'cathaybk-login.com', `https://a.example/${'x'.repeat(2048)}`]) {
      assert.deepEqual(await checkLink(h, url), { error: 'invalid_message' }, String(url).slice(0, 40));
    }
    assert.deepEqual(await checkLink(h, 'http://192.168.0.1/'), { skip: 'local_or_private' });
  });

  test('medium and high links get a tooltip, safe and official links do not', async () => {
    const h = await createHarness();
    const high = await checkLink(h, SCAM_URL);
    assert.equal(high.tip, true);
    assert.equal(high.verdict.level, 'high');
    assert.equal(high.verdict.levelLabel, '高風險');
    assert.equal(high.verdict.unicodeRegistrableDomain, 'cathaybk-login.com');
    assert.ok(high.verdict.findings.length > 0 && !('url' in high.verdict));
    assert.equal((await checkLink(h, MEDIUM_URL)).tip, true);
    assert.equal((await checkLink(h, SAFE_URL)).tip, false);
    assert.equal((await checkLink(h, 'https://www.cathaybk.com.tw/')).tip, false);
  });

  test('hovering never contacts the backend, even for links that would need reputation', async () => {
    const routes = { '/api/v1/reputation': ({ body }) => jsonResponse(reputationJson(body.domain, { ageDays: 3 })) };
    const h = await createHarness({ routes });
    await checkLink(h, MEDIUM_URL);
    await checkLink(h, SCAM_URL);
    assert.equal(h.backendCalls().length, 0);
  });

  test('a hovered high-risk link is cached, so clicking it is blocked before the page loads', async () => {
    const h = await createHarness();
    await checkLink(h, 'https://cathaybk-login.com/promo');
    const analyses = h.engine.calls.length;
    assert.equal(await h.visit(2, SCAM_URL), false, 'navigation was redirected');
    assert.equal(h.engine.calls.length, analyses, 'blocked from the cache');
    const token = h.lastWarningToken(2);
    const warning = await h.send({ type: MSG.GET_WARNING, token }, warningSender(2, token));
    assert.equal(warning.source, 'verdict_cache');

    await checkLink(h, MEDIUM_URL);
    assert.equal((await h.send({ type: MSG.GET_STATUS }, OPTIONS)).verdictCacheSize, 1, 'medium links are not cached');
  });

  test('allowlisted domains and a disabled protection switch show no tooltip', async () => {
    const h = await createHarness();
    await h.send({ type: MSG.ALLOWLIST_ADD, input: 'suspicious-shop.top' }, OPTIONS);
    assert.equal((await checkLink(h, MEDIUM_URL)).tip, false);

    const off = await createHarness({ settings: { ...DEFAULT_SETTINGS, protectionEnabled: false } });
    assert.deepEqual(await checkLink(off, SCAM_URL), { skip: 'protection_disabled' });
    assert.equal(off.engine.calls.length, 0);
  });
});

describe('link marks for a whole page (SS_CHECK_LINKS)', () => {
  const checkLinks = (h, urls, sender = contentSender(1, SAFE_URL)) => h.send({ type: MSG.CHECK_LINKS, urls }, sender);

  test('only the top-frame content script, with 1 to 100 http(s) URLs', async () => {
    const h = await createHarness();
    for (const sender of [POPUP, OPTIONS, contentSender(1, SAFE_URL, { frameId: 1 })]) {
      assert.deepEqual(await checkLinks(h, [SCAM_URL], sender), { error: 'forbidden' });
    }
    const many = Array.from({ length: 101 }, (_, i) => `https://h${i}.example/`);
    for (const urls of [undefined, 'https://a.example/', [], many, [SCAM_URL, 'javascript:alert(1)'], [42], [`https://a.example/${'x'.repeat(2048)}`]]) {
      assert.deepEqual(await checkLinks(h, urls), { error: 'invalid_message' });
    }
    assert.equal((await checkLinks(h, many.slice(0, 100))).results.length, 100);
  });

  test('answers each URL in order, marks medium and high, never asks the backend or caches', async () => {
    const routes = { '/api/v1/reputation': ({ body }) => jsonResponse(reputationJson(body.domain, { ageDays: 3 })) };
    const h = await createHarness({ routes });
    const response = await checkLinks(h, ['https://cathaybk-login.com/', 'https://suspicious-shop.top/', 'https://www.example.org/', 'http://192.168.0.1/', 'https://www.cathaybk.com.tw/']);
    assert.deepEqual(response.results, [
      { url: 'https://cathaybk-login.com/', level: 'high', mark: true },
      { url: 'https://suspicious-shop.top/', level: 'medium', mark: true },
      { url: 'https://www.example.org/', level: 'safe', mark: false },
      { url: 'http://192.168.0.1/', level: null, mark: false },
      { url: 'https://www.cathaybk.com.tw/', level: 'safe', mark: false },
    ]);
    assert.equal(h.backendCalls().length, 0);
    assert.equal((await h.send({ type: MSG.GET_STATUS }, OPTIONS)).verdictCacheSize, 0);
  });

  test('trusted domains are not marked; protection off answers with a skip', async () => {
    const h = await createHarness();
    await h.send({ type: MSG.ALLOWLIST_ADD, input: 'suspicious-shop.top' }, OPTIONS);
    assert.equal((await checkLinks(h, ['https://suspicious-shop.top/'])).results[0].mark, false);
    const off = await createHarness({ settings: { ...DEFAULT_SETTINGS, protectionEnabled: false } });
    assert.deepEqual(await checkLinks(off, [SCAM_URL]), { skip: 'protection_disabled' });
  });
});

describe('shared hosts: pages anyone can publish on an official domain', () => {
  const SITES_URL = 'https://sites.google.com/view/cathay-refund/login?ref=sms';
  const OTHER_SITES_URL = 'https://sites.google.com/view/another-scam/';
  const phishing = () => signalsFor({ password: true, text: PHISHING_TEXT });
  const localOnly = { ...DEFAULT_SETTINGS, backendEnabled: false };

  test('a phishing page on sites.google.com is blocked without blocking google.com', async () => {
    const h = await createHarness({ settings: localOnly });
    await h.visit(1, SITES_URL);
    const response = await h.sendSignals(1, SITES_URL, phishing());
    assert.equal(response.verdict.level, 'high');
    assert.equal(response.ui.warning, true);
    assert.equal((await h.send({ type: MSG.GET_STATUS }, POPUP)).verdictCacheSize, 0, 'no verdict cached for google.com');

    const updates = h.tabUpdates.length;
    assert.notEqual(await h.visit(2, 'https://www.google.com/search?q=165'), false, 'google.com is not blocked');
    assert.notEqual(await h.visit(3, OTHER_SITES_URL), false, 'other Google Sites pages load and are analysed');
    assert.equal(h.tabUpdates.length, updates);
    assert.equal((await h.sendSignals(2, 'https://www.google.com/search?q=165')).verdict.level, 'safe');
  });

  test('"仍要前往" on a shared host trusts only that page, for this session', async () => {
    const h = await createHarness({ settings: localOnly });
    await h.visit(1, SITES_URL);
    await h.sendSignals(1, SITES_URL, phishing());
    const token = h.lastWarningToken(1);
    assert.deepEqual(await h.send({ type: MSG.PROCEED, token }, warningSender(1, token)), { url: SITES_URL });
    const session = JSON.parse(h.storage.session.dump());
    assert.deepEqual(session.trustedPages, ['https://sites.google.com/view/cathay-refund/login'], 'origin + path, no query');
    assert.equal(session.trustedDomains, undefined, 'google.com itself is not trusted');

    await h.visit(1, SITES_URL);
    assert.deepEqual((await h.sendSignals(1, SITES_URL, phishing())).ui, { banner: false, warning: false });
    const samePage = 'https://sites.google.com/view/cathay-refund/login?ref=line#top';
    await h.visit(1, samePage);
    assert.equal((await h.sendSignals(1, samePage, phishing())).ui.warning, false);

    await h.visit(2, OTHER_SITES_URL);
    assert.equal((await h.sendSignals(2, OTHER_SITES_URL, phishing())).ui.warning, true, 'other pages on the host still warn');

    const restarted = await createHarness({ storage: h.storage, settings: localOnly });
    await restarted.visit(4, SITES_URL);
    assert.equal((await restarted.sendSignals(4, SITES_URL, phishing())).ui.warning, false, 'page trust survives a worker restart');
    await restarted.send({ type: MSG.CLEAR_CACHES }, OPTIONS);
    await restarted.visit(5, SITES_URL);
    assert.equal((await restarted.sendSignals(5, SITES_URL, phishing())).ui.warning, true, 'and is cleared with the caches');
  });

  test('shared hosts cannot be added to the permanent allowlist', async () => {
    const h = await createHarness();
    for (const input of ['https://sites.google.com/view/my-school', 'docs.google.com/forms/d/e/x/viewform', 'bucket.amazonaws.com']) {
      const refused = await h.send({ type: MSG.ALLOWLIST_ADD, input }, OPTIONS);
      assert.equal(refused.error, 'shared_host', input);
      assert.match(refused.message, /任何人都能建立網頁/);
    }
    assert.deepEqual(await h.send({ type: MSG.GET_ALLOWLIST }, OPTIONS), { domains: [] });
    assert.deepEqual(await h.send({ type: MSG.ALLOWLIST_ADD, input: 'google.com' }, OPTIONS), { ok: true, domain: 'google.com', domains: ['google.com'] });
  });

  test('page-level trust entries are canonical, validated and bounded', async () => {
    const session = createStorageArea('session', noStorageEvents);
    await session.set({ trustedPages: ['https://sites.google.com/view/a', 'javascript:alert(1)', 'https://x.example/p?q=1', 42, 'HTTPS://Sites.Google.com/view/b'] });
    const trust = createTrustStore({ session, local: memoryArea() });
    await trust.load();
    assert.equal(trust.isPageTrusted('https://sites.google.com/view/a?utm=1#frag'), true);
    assert.equal(trust.isPageTrusted('https://x.example/p'), false, 'non-canonical stored keys are dropped');
    assert.equal(trust.isPageTrusted('https://sites.google.com/view/b'), false);
    assert.equal(trust.isPageTrusted('not a url'), false);
    assert.equal(await trust.trustPageForSession('javascript:alert(1)'), false);
    assert.equal(await trust.trustPageForSession(`https://sites.google.com/${'a'.repeat(3000)}`), false);
    for (let i = 0; i < 205; i++) await trust.trustPageForSession(`https://sites.google.com/view/p${i}`);
    assert.equal((await session.get('trustedPages')).trustedPages.length, 200);
    assert.equal(trust.isPageTrusted('https://sites.google.com/view/a'), false, 'the oldest entries are dropped first');
    assert.equal(trust.isPageTrusted('https://sites.google.com/view/p204'), true);
    await trust.clearSession();
    assert.deepEqual(await session.get(['trustedPages', 'trustedDomains']), {});
  });
});

describe('service-worker lifecycle (spec §5.3)', () => {
  test('creates the engine once, even for concurrent first events', async () => {
    const h = await createHarness();
    await Promise.all([
      h.send({ type: MSG.GET_STATUS }, OPTIONS),
      h.send({ type: MSG.GET_STATS }, OPTIONS),
      h.sendSignals(1, SAFE_URL),
      h.background.onBeforeNavigate({ tabId: 2, frameId: 0, url: SAFE_URL, timeStamp: START }),
      h.background.onStartup(),
    ]);
    assert.equal(h.engine.factoryCalls.length, 1);
    const data = h.engine.factoryCalls[0];
    assert.equal(typeof data.pslText, 'string');
    assert.ok(data.pslText.length > 1000);
    for (const key of ['brands', 'lexicon', 'tlds', 'confusables']) assert.equal(typeof data[key], 'object', key);
  });

  test('limits chrome.storage.local to extension pages where Chrome supports it', async () => {
    const h = await createHarness();
    const levels = [];
    h.chrome.storage.local.setAccessLevel = async (options) => {
      levels.push(options);
    };
    await h.send({ type: MSG.GET_STATUS }, POPUP);
    assert.deepEqual(levels, [{ accessLevel: 'TRUSTED_CONTEXTS' }]);

    const unsupported = await createHarness();
    unsupported.chrome.storage.local.setAccessLevel = async () => {
      throw new Error('This StorageArea is not available for setting access level');
    };
    assert.equal((await unsupported.send({ type: MSG.GET_STATUS }, POPUP)).extensionVersion, '1.0.0', 'start-up continues');
  });

  test('a missing optional domain model does not break start-up; missing data is retried', async () => {
    const h = await createHarness({ missingFiles: ['data/domain-model.json', 'data/brands.json'] });
    assert.deepEqual(await h.send({ type: MSG.GET_STATUS }, OPTIONS), { error: 'not_ready' });
    h.missingFiles.splice(h.missingFiles.indexOf('data/brands.json'), 1);
    const status = await h.send({ type: MSG.GET_STATUS }, OPTIONS);
    assert.equal(status.engineVersion, 'test-engine');
    assert.equal(h.engine.factoryCalls.at(-1).domainModel, null);
  });

  test('state survives a worker restart: verdict cache, session trust, warnings', async () => {
    const first = await createHarness({ settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    await first.visit(1, SCAM_URL);
    await first.sendSignals(1, SCAM_URL);
    const confusable = 'https://xn--cthaybk-2fg.com/';
    await first.visit(2, confusable);
    await first.sendSignals(2, confusable);
    const token = first.lastWarningToken(2);
    await first.send({ type: MSG.PROCEED, token }, warningSender(2, token));

    const second = await createHarness({ storage: first.storage });
    await second.background.onBeforeNavigate({ tabId: 3, frameId: 0, url: SCAM_URL, timeStamp: START });
    assert.notEqual(second.lastWarningToken(3), null, 'verdict cache restored');
    const pending = first.lastWarningToken(1);
    assert.equal((await second.send({ type: MSG.GET_WARNING, token: pending }, warningSender(1, pending))).url, SCAM_URL);
    second.showPage(4, confusable);
    assert.equal((await second.sendSignals(4, confusable)).ui.warning, false, 'session trust restored');
  });

  test('stored settings are validated; unknown and malformed values fall back to defaults', async () => {
    const tampered = JSON.parse(`{"protectionEnabled":"yes","sensitivity":"<img src=x>","backendUrl":"javascript:alert(1)",
      "demoMode":1,"extra":"x","__proto__":{"protectionEnabled":false}}`);
    const h = await createHarness({ settings: tampered });
    const status = await h.send({ type: MSG.GET_STATUS }, OPTIONS);
    assert.deepEqual(status.settings, { ...DEFAULT_SETTINGS });
  });
});

describe('integration with the real core engine', () => {
  test('the worker loads the bundled data and runs the core engine end to end', async () => {
    const h = await createHarness({ engineFactory: createEngine, settings: { ...DEFAULT_SETTINGS, backendEnabled: false } });
    const official = await h.sendSignals(1, 'https://www.cathaybk.com.tw/cathaybk/');
    assert.equal(official.verdict.level, 'safe');
    assert.equal(h.badges.get(1).text, '✓');

    const homoglyph = 'https://xn--cthaybk-2fg.com/login';
    await h.visit(2, homoglyph);
    const response = await h.sendSignals(2, homoglyph, signalsFor({ password: true }));
    assert.equal(response.verdict.level, 'high');
    assert.equal(response.verdict.unicodeRegistrableDomain, 'c\u0430thaybk.com');
    assert.ok(response.verdict.findings.length > 0);
    assert.ok(response.verdict.findings.every((finding) => /[\u4e00-\u9fff]/.test(finding.title)), 'zh-TW reasons');
    const token = h.lastWarningToken(2);
    const warning = await h.send({ type: MSG.GET_WARNING, token }, warningSender(2, token));
    assert.equal(warning.verdict.engineVersion, ENGINE_VERSION);

    assert.equal((await h.sendSignals(3, SAFE_URL)).verdict.level, 'safe');

    // The real BrandIndex marks user-content hosts as shared (see the shared-host suite).
    const refused = await h.send({ type: MSG.ALLOWLIST_ADD, input: 'https://sites.google.com/view/x' }, OPTIONS);
    assert.equal(refused.error, 'shared_host');
    assert.equal((await h.send({ type: MSG.ALLOWLIST_ADD, input: 'https://www.cathaybk.com.tw/' }, OPTIONS)).ok, true);
  });
});

describe('shared settings and input helpers', () => {
  test('validateBackendUrl accepts https and local http only', () => {
    const ok = [
      ['https://scamsense-api.onrender.com', 'https://scamsense-api.onrender.com'],
      ['  https://rep.example.org/base/  ', 'https://rep.example.org/base'],
      ['http://127.0.0.1:8000/', 'http://127.0.0.1:8000'],
      ['http://localhost:8000', 'http://localhost:8000'],
    ];
    for (const [input, value] of ok) assert.deepEqual(validateBackendUrl(input), { ok: true, value }, input);
    for (const input of ['', 'http://example.com', 'http://10.0.0.1:8000', 'ftp://example.com', 'javascript:alert(1)',
      'https://user:pass@example.com', 'https://example.com/?q=1', 'https://example.com/#x', 'https://exa mple.com',
      'https://example.com/a\tb', `https://${'a'.repeat(600)}.com`, 42, null]) {
      const result = validateBackendUrl(input);
      assert.equal(result.ok, false, String(input));
      assert.match(result.error, /[\u4e00-\u9fff]/);
    }
  });

  test('backend host permissions are requested only for custom https hosts', () => {
    assert.equal(backendPermissionPattern('http://127.0.0.1:8000'), null);
    assert.equal(backendPermissionPattern('https://scamsense.onrender.com'), null);
    assert.equal(backendPermissionPattern('https://rep.example.org/api'), 'https://rep.example.org/*');
  });

  test('settings patches are validated and saved; garbage is never stored', async () => {
    const area = memoryArea();
    assert.deepEqual(normalizeSettings(null), { ...DEFAULT_SETTINGS });
    assert.equal(validateSettingsPatch({ protectionEnabled: 'no' }).ok, false);
    assert.equal(validateSettingsPatch({ unknownKey: true }).ok, false);
    assert.equal(validateSettingsPatch({ sensitivity: 'strict', demoMode: true }).ok, true);
    const saved = await saveSettings(area, { sensitivity: 'relaxed', backendUrl: 'http://localhost:9000/' });
    assert.equal(saved.sensitivity, 'relaxed');
    assert.equal(saved.backendUrl, 'http://localhost:9000');
    await assert.rejects(saveSettings(area, { backendUrl: 'http://evil.example' }), (error) => /[\u4e00-\u9fff]/.test(error.message));
    assert.equal((await loadSettings(area)).backendUrl, 'http://localhost:9000');
  });

  test('parseUserUrl turns typed text into an http(s) URL or a zh-TW error', () => {
    assert.deepEqual(parseUserUrl('example.com'), { ok: true, url: 'https://example.com/' });
    assert.deepEqual(parseUserUrl('example.com:8443/a'), { ok: true, url: 'https://example.com:8443/a' });
    assert.deepEqual(parseUserUrl('http://Example.COM/x?y=1'), { ok: true, url: 'http://example.com/x?y=1' });
    assert.deepEqual(parseUserUrl('  https://例子.台灣/  '), { ok: true, url: 'https://xn--fsqu00a.xn--kpry57d/' });
    for (const input of ['', 'chrome://settings', 'vbscript:x', 'mailto:a@b.c', 'https://', 'a b.com', 'x'.repeat(2049)]) {
      const result = parseUserUrl(input);
      assert.equal(result.ok, false, input);
      assert.match(result.error, /[\u4e00-\u9fff]/);
    }
  });
});

describe('storage-backed helpers', () => {
  test('the persistent cache is LRU with expiry and validates what it restores', async () => {
    const storage = memoryArea();
    let clock = START;
    const cache = createPersistentCache({ storage, key: 'c', maxEntries: 3, ttlMs: HOUR, now: () => clock, revive: (value) => (typeof value === 'number' ? value : null) });
    await cache.set('a', 1);
    await cache.set('b', 2);
    await cache.set('c', 3);
    assert.equal(cache.get('a'), 1);
    await cache.set('d', 4);
    assert.equal(cache.get('b'), undefined, 'least recently used entry evicted');
    clock += HOUR;
    assert.equal(cache.get('a'), undefined, 'expired');

    const stored = memoryArea();
    await stored.set({ c: [['ok', { value: 7, storedAt: clock }], ['bad', { value: 'x', storedAt: clock }], ['future', { value: 8, storedAt: clock + HOUR }], 'junk', ['old', { value: 9, storedAt: clock - 2 * HOUR }]] });
    const restored = createPersistentCache({ storage: stored, key: 'c', maxEntries: 3, ttlMs: HOUR, now: () => clock, revive: (value) => (typeof value === 'number' ? value : null) });
    await restored.load();
    assert.equal(restored.size, 1);
    assert.equal(restored.get('ok'), 7);
  });

  test('warning tokens are 128-bit random hex and stored in session storage only', async () => {
    const session = createStorageArea('session', noStorageEvents);
    let clock = START;
    const store = createWarningStore({ session, crypto: globalThis.crypto, now: () => clock });
    const tokens = new Set();
    for (let i = 0; i < 50; i++) tokens.add(await store.create({ url: SAFE_URL, domain: 'example.org', tabId: 1 }));
    assert.equal(tokens.size, 50);
    for (const token of tokens) assert.match(token, /^[0-9a-f]{32}$/);
    const [token] = tokens;
    assert.equal((await store.get(token)).domain, 'example.org');
    assert.equal((await store.consume(token)).domain, 'example.org');
    assert.equal(await store.consume(token), null);
    clock += WARNING_TTL_MS + 1;
    await store.sweep();
    assert.equal(Object.keys(await session.get(null)).length, 0, 'expired warnings are swept');
  });

  test('compact verdicts drop URLs, page facts and evidence', () => {
    const verdict = {
      engineVersion: '1', url: SCAM_URL, hostname: 'cathaybk-login.com', unicodeHostname: 'cathaybk-login.com',
      registrableDomain: 'cathaybk-login.com', unicodeRegistrableDomain: 'cathaybk-login.com', score: 140, level: 'high',
      officialBrand: null, facts: { text: 'secret' }, usedSignals: true, usedReputation: false, analyzedAt: '2026-12-18T00:00:00.000Z', elapsedMs: 2,
      findings: Array.from({ length: 30 }, (_, i) => ({ id: `rule_${i}`, layer: 'url', points: 10, severity: 'high', title: 't'.repeat(500), detail: 'd', evidence: { url: SCAM_URL } })),
      positives: [],
    };
    const slim = slimVerdict(verdict);
    assert.equal(serialized(slim).includes('/login'), false);
    assert.equal(slim.score, 100);
    assert.equal(slim.findings.length, 20);
    assert.equal(slim.findings[0].title.length, 200);
    assert.equal(findingIds(slim).length, 20);
    const forContent = contentVerdict(slim);
    assert.equal(forContent.findings.length, 5);
    assert.equal(forContent.levelLabel, '高風險');
    assert.equal(reviveVerdict({ level: 'catastrophic', registrableDomain: 'x' }), null);
    assert.equal(reviveVerdict('x'), null);
    assert.equal(reviveVerdict(slim).registrableDomain, 'cathaybk-login.com');
  });

  test('sanitizeSignals rebuilds PageSignals v1 from scratch', () => {
    assert.equal(sanitizeSignals(null), null);
    assert.equal(sanitizeSignals([]), null);
    assert.equal(sanitizeSignals({ v: '1' }), null);
    const clean = sanitizeSignals({ v: 1, extra: 'dropped', meta: { refresh: 5 }, iframes: { count: -1 } });
    assert.equal(clean.v, 1);
    assert.ok(!('extra' in clean));
    assert.equal(clean.meta.refresh, null);
    assert.equal(clean.iframes.count, 0);
    assert.deepEqual(clean.forms, []);
  });

  test('createEvent and the storage fake behave like chrome (JSON round trip)', async () => {
    const event = createEvent();
    const seen = [];
    event.addListener((value) => seen.push(value));
    await event.dispatch(1);
    assert.deepEqual(seen, [1]);
    const area = memoryArea();
    await area.set({ a: { nested: new Date(0) } });
    assert.deepEqual(await area.get('a'), { a: { nested: '1970-01-01T00:00:00.000Z' } });
  });
});
