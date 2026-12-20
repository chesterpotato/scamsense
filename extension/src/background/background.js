/**
 * ScamSense service-worker logic, built by a factory so that it can be unit-tested with
 * a fake `chrome` object and a fake engine; service-worker.js only wires the real ones.
 *
 * Flow (design spec §5.3): every listener awaits one lazy `ready` promise that restores
 * state from chrome.storage and builds the engine, because the MV3 worker may be stopped
 * and restarted at any moment. Content scripts send PageSignals; the worker analyses the
 * browser-reported URL (never a URL from a message body), adds backend reputation when
 * the page is already suspicious, stores and displays the verdict and redirects high-risk
 * pages to the warning page. onBeforeNavigate / onCommitted block domains already known
 * to be high risk (verdict cache, synced 165 list) before the page renders.
 *
 * Deviation from spec §5.3 steps 3 and 5: on shared hosts (brand data userContentHosts
 * such as sites.google.com, or platformDomains) a high verdict is about one page, not the
 * registrable domain. It is therefore not put in the per-domain verdict cache (which would
 * block all of google.com for 24 h), "仍要前往" trusts only that page (trust.js), and such
 * hosts cannot be added to the permanent allowlist.
 */
import { loadOfflineIndex } from './offline-index.js';
import { analyzeLink } from '../core/link-analyzer.js';
import { mergeFrameFields } from './frames.js';
import { LEAVE_URL, MSG, PAGES, REPORT_KINDS } from '../shared/protocol.js';
import { SETTINGS_KEY, backendPermissionPattern, loadSettings, normalizeSettings } from '../shared/settings.js';
import { createBadge } from './badge.js';
import { createBlocklist } from './blocklist.js';
import { loadEngineData } from './engine-data.js';
import { createPersistentCache } from './lru-cache.js';
import { createReputationClient } from './reputation-client.js';
import { classifySender, senderPageUrl } from './senders.js';
import { sanitizeSignals } from './signals.js';
import { createStats } from './stats.js';
import { createTabStore } from './tab-store.js';
import { createTrustStore } from './trust.js';
import { parseUserUrl } from './user-input.js';
import { isHostKey, isHttpUrl, isPlainObject, isTabId, withoutHash } from './validate.js';
import { contentVerdict, findingIds, reviveVerdict, slimVerdict } from './verdicts.js';
import { createWarningStore } from './warning-store.js';

export const BLOCKLIST_ALARM = 'scamsense-blocklist-sync';
const BLOCKLIST_PERIOD_MINUTES = 6 * 60;
const VERDICT_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const VERDICT_CACHE_MAX_ENTRIES = 1000;
// The hashed list cannot tell which 165 source matched (only a hash prefix is stored).
const LOCAL_BLOCKLIST_HIT = Object.freeze({ listed: true, sources: Object.freeze(['165_local']) });

const SKIP_MESSAGES = Object.freeze({
  invalid_url: '網址格式不正確。',
  not_http: '只能檢查 http:// 或 https:// 網址。',
  local_or_private: '這是本機或私人網路位址，不在檢查範圍內。',
  no_registrable_domain: '無法辨識這個網址的網域。',
});
const EXPIRED_WARNING = '此警告頁已失效或已使用過。請關閉此分頁，需要時再重新開啟網站。';
const SHARED_HOST_MESSAGE = '這個網址位於任何人都能建立網頁的平台（例如 Google 協作平台），無法把整個網域加入允許清單。';

/**
 * @param {object} deps
 * @param {typeof chrome} deps.chrome chrome extension API (or a test double)
 * @param {(data: object) => object} deps.engineFactory core/engine.js#createEngine
 * @param {(json: unknown) => object | null} deps.sanitizeReputation core/reputation.js#sanitizeReputation
 * @param {typeof fetch} deps.fetch
 * @param {() => number} [deps.now] clock in ms (injectable for tests)
 * @param {Crypto} [deps.crypto] provides getRandomValues and subtle
 * @param {string} [deps.engineVersion] core/engine.js#ENGINE_VERSION, for the stats export
 * @param {number} [deps.reputationTimeoutMs] defaults to 4 s
 * @param {Pick<Console, 'warn'>} [deps.log]
 */
export function createBackground({
  chrome,
  engineFactory,
  sanitizeReputation,
  fetch: fetchFn,
  now = Date.now,
  crypto = globalThis.crypto,
  engineVersion = '',
  reputationTimeoutMs,
  log = console,
}) {
  const local = chrome.storage.local;
  const session = chrome.storage.session;
  const extensionBase = chrome.runtime.getURL('');
  const warningBase = chrome.runtime.getURL(PAGES.WARNING);

  const state = { settings: normalizeSettings(null), engine: null };
  const reputation = createReputationClient({ storage: local, fetch: fetchFn, sanitize: sanitizeReputation, now, timeoutMs: reputationTimeoutMs });
  const blocklist = createBlocklist({ storage: local, fetch: fetchFn, subtle: crypto.subtle, now });
  const verdictCache = createPersistentCache({
    storage: local,
    key: 'verdictCache',
    maxEntries: VERDICT_CACHE_MAX_ENTRIES,
    ttlMs: VERDICT_CACHE_TTL_MS,
    now,
    revive: reviveVerdict,
  });
  const trust = createTrustStore({ session, local });
  const tabs = createTabStore({ session });
  const warnings = createWarningStore({ session, crypto, now });
  const stats = createStats({ storage: local, now, isEnabled: () => state.settings.localStatsEnabled });
  const badge = createBadge(chrome.action);
  /** Latest top-frame navigation seen per tab, for race checks: tabId -> URL. */
  const latestNavigation = new Map();

  let readyPromise = null;

  /**
   * Content scripts never use chrome.storage. storage.session is limited to extension
   * pages by default; storage.local is limited too where Chrome supports it, so a
   * compromised renderer cannot read the statistics or rewrite the settings.
   */
  async function restrictStorageAccess() {
    try {
      await local.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' });
    } catch {
      // Chrome versions without access levels for storage.local keep the default.
    }
  }

  async function init() {
    const [settings] = await Promise.all([
      loadSettings(local),
      restrictStorageAccess(),
      trust.load(),
      verdictCache.load(),
      reputation.load(),
      blocklist.load(),
      stats.load(),
    ]);
    state.settings = settings;
    state.engine = engineFactory(await loadEngineData({ fetch: fetchFn, getURL: (path) => chrome.runtime.getURL(path) }));
    return state;
  }

  /**
   * Single lazy start-up promise; a failed start-up is retried by the next event.
   * @returns {Promise<typeof state>}
   */
  function ready() {
    readyPromise ??= init().catch((error) => {
      readyPromise = null;
      throw error;
    });
    return readyPromise;
  }

  const parseHost = (url) => state.engine.parseHost(url, { demoMode: state.settings.demoMode });
  /** Per-site key: registrable domain, or canonical IP literal when there is no domain (EXT-07). */
  const hostKey = (host) => host.registrableDomain ?? host.hostname;

  /** Anyone can publish pages on this host, so a verdict says nothing about its domain. */
  function isSharedHost(host) {
    const index = state.engine.brandIndex;
    return Boolean(index?.isUserContentHost?.(host.hostname) || index?.isPlatformDomain?.(host.registrableDomain));
  }

  /** The user trusts the page's domain/IP (session or allowlist) or, on shared hosts, the page. */
  const isTrustedPage = (host, url) => trust.isTrusted(hostKey(host)) || trust.isPageTrusted(url);

  async function backendAllowed() {
    const pattern = backendPermissionPattern(state.settings.backendUrl);
    if (pattern === null) return true;
    // A custom backend is only used once the user granted its host permission on the
    // options page, so a tampered `settings` value cannot redirect lookups elsewhere.
    try {
      return await chrome.permissions.contains({ origins: [pattern] });
    } catch {
      return false;
    }
  }

  // The synced 32-bit registrable-domain prefix list and the bundled 128-bit
  // exact-hostname index work together in union so syncing never drops coverage.
  let offlinePromise;
  function offline() {
    offlinePromise ??= loadOfflineIndex(chrome.runtime,fetchFn).catch(()=>{
      log.warn('[ScamSense] bundled index unavailable');
      return null;
    });
    return offlinePromise;
  }
  async function lookupLocalInfo(host) {
    const syncedHit = Boolean(blocklist.status().version && host.registrableDomain && (await blocklist.has(host.registrableDomain)));
    const index = await offline();
    const offlineHit = Boolean(index && (await index.contains(host.hostname)));
    return { listed: syncedHit || offlineHit, syncedHit, offlineHit };
  }
  async function lookupLocal(host) {
    return (await lookupLocalInfo(host)).listed;
  }

  async function checkLinks(message) {
    const items=message.items;
    if (!Array.isArray(items) || items.length>64 || items.some(x=>!isPlainObject(x) ||
        typeof x.host!=='string' || !/^[a-z0-9.\-:\[\]]{1,253}$/.test(x.host) ||
        typeof x.label!=='string' || x.label.length>350 ||
        typeof x.context!=='string' || x.context.length>400 ||
        typeof x.userinfo!=='boolean' || typeof x.decoy!=='boolean')) return {error:'invalid_message'};
    if (!state.settings.protectionEnabled) return {enabled:false};
    const hosts=new Map();
    for(const {host} of items) {
      if (hosts.has(host)) continue;
      hosts.set(host,(async()=>{
        const url='https://'+host+'/';
        const parsed=parseHost(url);
        if (parsed.skip || (parsed.hostname!==host && !(parsed.isDemo && parsed.hostname+'.localhost'===host))) return null;
        const listed=await lookupLocal(parsed);
        const base=analyze(url,null,null,{
          sensitivity:state.settings.sensitivity, demoMode:state.settings.demoMode,
          userAllowlisted:trust.isAllowlisted(hostKey(parsed)),
          localBlocklist:listed?LOCAL_BLOCKLIST_HIT:null,now:now()
        });
        return {base,listed};
      })());
    }
    const results=await Promise.all(items.map(async item=>{
      const hit=await hosts.get(item.host);
      return hit ? analyzeLink(state.engine,item,hit.base,hit.listed,state.settings.sensitivity) : null;
    }));
    return {enabled:state.settings.protectionEnabled,results};
  }

  // Tell existing tabs to discard per-link decisions on policy or data changes.
  async function invalidateLinks() {
    if (!chrome.tabs.query) return;
    const list=await chrome.tabs.query({});
    await Promise.all(list.filter(t=>isTabId(t.id)).map(t=>chrome.tabs.sendMessage(t.id,
      {type:'SS_REFRESH_LINKS',enabled:state.settings.protectionEnabled},{frameId:0}).catch(()=>{})));
  }
  async function frameChanged(_message,sender) {
    if (!state.settings.protectionEnabled || !sender.documentId) return {ok:false};
    const tabId=sender.tab.id;
    const frame=await chrome.webNavigation.getFrame({tabId,frameId:sender.frameId}).catch(()=>null);
    if (frame?.documentId!==sender.documentId || frame.parentFrameId!==0) return {ok:false};
    await chrome.tabs.sendMessage(tabId,{type:'SS_FIELDS_CHANGED'},{frameId:0}).catch(()=>{});
    return {ok:true};
  }

  async function buildContext(host) {
    return {
      demoMode: state.settings.demoMode,
      sensitivity: state.settings.sensitivity,
      userAllowlisted: trust.isAllowlisted(hostKey(host)),
      localBlocklist: (await lookupLocal(host)) ? LOCAL_BLOCKLIST_HIT : null,
      now: now(),
    };
  }

  function analyze(url, signals, rep, context) {
    try {
      return state.engine.analyze({ url, signals, reputation: rep, context });
    } catch (error) {
      if (signals === null) throw error;
      // Hostile page content must not prevent at least the URL-level verdict.
      log.warn('[ScamSense] analysis with page signals failed, retrying URL-only:', error?.message);
      return state.engine.analyze({ url, signals: null, reputation: rep, context });
    }
  }

  /**
   * Engine verdict for `url`, re-evaluated with backend reputation when the engine asks
   * for it (score already suspicious) and the backend is enabled and permitted.
   */
  async function evaluate(url, host, signals) {
    const context = await buildContext(host);
    const verdict = analyze(url, signals, null, context);
    if (!verdict.needsReputation || !host.registrableDomain || !state.settings.backendEnabled || !(await backendAllowed())) return verdict;
    const result = await reputation.lookup(host.registrableDomain, state.settings.backendUrl);
    if (!result.cached && result.error !== 'backoff') {
      stats.increment('reputationQueries');
      if (!result.reputation) stats.increment('reputationFailures');
    }
    // With reputation the engine also lets the backend's exact 165 answer override a
    // local hash-prefix hit (32-bit prefixes can collide).
    return result.reputation ? analyze(url, signals, result.reputation, context) : verdict;
  }

  /** The tab still shows the analysed document and no newer navigation started. */
  async function tabStillShows(tabId, url, documentId) {
    const latest = latestNavigation.get(tabId);
    let frame = null;
    try {
      frame = await chrome.webNavigation.getFrame({ tabId, frameId: 0 });
    } catch {
      return false;
    }
    if (!frame) return false;
    if (documentId && frame.documentId) {
      // history.pushState/replaceState keep the document (and its id), so a page that
      // rewrites its own URL cannot downgrade the warning; latestNavigation only tracks
      // cross-document navigations, and one to another origin means the page is leaving.
      return frame.documentId === documentId && (latest === undefined || sameOrigin(latest, url));
    }
    if (latest !== undefined && withoutHash(latest) !== withoutHash(url)) return false;
    return withoutHash(frame.url) === withoutHash(url);
  }

  function sameOrigin(a, b) {
    try {
      return new URL(a).origin === new URL(b).origin;
    } catch {
      return false;
    }
  }

  /** blob:https://site/uuid documents belong to https://site (EXT-03). */
  function navigationUrl(url) {
    if (typeof url === 'string' && url.startsWith('blob:')) {
      try {
        const origin = new URL(url).origin;
        if (isHttpUrl(origin)) return `${origin}/`;
      } catch { /* not a URL */ }
    }
    return url;
  }

  // Commit, pre-navigation and content events can race on a cached revisit.
  // Share a redirect until the next user navigation to avoid replacing its token.
  const redirecting = new Map();
  function openWarning(tabId, entry) {
    const current=redirecting.get(tabId);
    if (current?.url===entry.url) return current.task;
    const task=redirect(tabId,entry);
    redirecting.set(tabId,{ url:entry.url, task });
    const forget=()=>{ if (redirecting.get(tabId)?.task===task) redirecting.delete(tabId); };
    task.then(ok=>{ if (!ok) forget(); },forget);
    return task;
  }
  async function redirect(tabId, entry) {
    const token = await warnings.create({ ...entry, tabId });
    try {
      await chrome.tabs.update(tabId, { url: `${warningBase}#${token}` });
    } catch {
      await warnings.consume(token);
      return false;
    }
    stats.increment('warningsShown');
    return true;
  }

  /**
   * onBeforeNavigate / onCommitted fast path: blocks a domain that is in the verdict
   * cache as high risk or in the synced 165 list without waiting for the page.
   */
  async function fastPath(details) {
    if (!state.settings.protectionEnabled) return false;
    const host = parseHost(details.url);
    if (host.skip || isTrustedPage(host, details.url)) return false;
    const domain = hostKey(host);
    let verdict = null;
    let source = null;
    const cachedVerdict = verdictCache.get(domain);
    if (cachedVerdict?.level === 'high') {
      verdict = cachedVerdict;
      source = 'verdict_cache';
    } else if (await lookupLocal(host)) {
      // URL-level verdict with the list hit, confirmed by the backend when it is reachable
      // (spec §6.1): the engine lets the backend's exact answer override a hash-prefix
      // collision and ignores hits on official brand domains.
      const listed = await evaluate(details.url, host, null);
      if (listed.level === 'high') {
        verdict = slimVerdict(listed);
        source = 'blocklist';
      }
    }
    if (!verdict) return false;
    if (details.frameId === 0 && latestNavigation.get(details.tabId) !== details.url) return false;
    const elapsedMs = Math.max(0, now() - (Number.isFinite(details.timeStamp) ? details.timeStamp : now()));
    const entry = { url: details.url, domain, sharedHost: isSharedHost(host), verdict, cached: true, source, elapsedMs };
    if (redirecting.get(details.tabId)?.url === entry.url) return redirecting.get(details.tabId).task;
    const shown = await openWarning(details.tabId, entry);
    if (shown) {
      stats.recordAnalysis({ registrableDomain: domain, level: 'high', score: verdict.score, findingIds: findingIds(verdict), elapsedMs, cached: true });
    }
    return shown;
  }

  // ---- message handlers ---------------------------------------------------------

  async function onPageSignals(message, sender) {
    const tabId = sender.tab.id;
    // sender.url is the browser-reported URL of the top frame that sent the signals.
    const url = senderPageUrl(sender);
    if (!state.settings.protectionEnabled) {
      await tabs.delete(tabId);
      return { skip: 'protection_disabled' };
    }
    const host = parseHost(url);
    if (host.skip) {
      await tabs.delete(tabId);
      await badge.clear(tabId);
      return { skip: host.reason };
    }
    const started = now();
    let verdict, fromChild = false;
    try {
      const topSignals = sanitizeSignals(message.signals);
      const initialInputs = topSignals?.inputs.length;
      const signals = await mergeFrameFields(chrome,sender,topSignals);
      fromChild = signals?.inputs.length > initialInputs;
      verdict = slimVerdict(await evaluate(url, host, signals));
    } catch (error) {
      log.warn('[ScamSense] analysis failed:', error?.message);
      return { skip: 'analysis_error' };
    }
    const elapsedMs = Math.max(0, now() - started);
    const domain = hostKey(host);
    const sharedHost = isSharedHost(host);
    const documentId = typeof sender.documentId === 'string' ? sender.documentId : null;
    await tabs.set(tabId, { url, verdict, documentId, at: now() });
    await badge.showVerdict(tabId, verdict);
    // Neither an embedded form nor a single exact-host offline hit should block sibling hosts.
    const localHit = findingIds(verdict).includes('blocklist_165') ? await lookupLocalInfo(host) : null;
    const exactOnly = Boolean(localHit && !localHit.syncedHit && localHit.offlineHit);
    if (verdict.level === 'high' && !sharedHost && !fromChild && !exactOnly) await verdictCache.set(domain, verdict);
    stats.recordAnalysis({ registrableDomain: domain, level: verdict.level, score: verdict.score, findingIds: findingIds(verdict), elapsedMs, cached: false });

    const trusted = isTrustedPage(host, url);
    let warning = false;
    if (verdict.level === 'high' && !trusted && (await tabStillShows(tabId, url, documentId))) {
      warning = await openWarning(tabId, { url, domain, sharedHost, verdict, cached: false, source: 'analysis', elapsedMs });
    }
    // A high verdict that could not be turned into a warning page still gets the banner.
    const banner = !trusted && !warning && (verdict.level === 'medium' || verdict.level === 'high');
    if (banner) stats.increment('bannersShown');
    return { verdict: contentVerdict(verdict), ui: { banner, warning } };
  }

  async function onGetTabVerdict(message) {
    const { tabId } = message;
    if (!isTabId(tabId)) return { error: 'invalid_message' };
    if (!state.settings.protectionEnabled) return { verdict: null, skip: 'protection_disabled' };
    const stored = await tabs.get(tabId);
    let frame = null;
    try {
      frame = await chrome.webNavigation.getFrame({ tabId, frameId: 0 });
    } catch {
      frame = null;
    }
    if (!frame) {
      // getFrame returns null for the extension's own warning page.
      const latest = latestNavigation.get(tabId);
      if (typeof latest === 'string' && latest.startsWith(warningBase)) return { verdict: null, skip: 'warning_page' };
      return stored ? { verdict: stored.verdict, partial: false } : { verdict: null, skip: 'unavailable' };
    }
    if (typeof frame.url === 'string' && frame.url.startsWith(warningBase)) return { verdict: null, skip: 'warning_page' };
    if (!isHttpUrl(frame.url)) return { verdict: null, skip: 'not_http' };
    if (stored && withoutHash(stored.url) === withoutHash(frame.url)) return { verdict: stored.verdict, partial: false };
    // No page analysis yet (e.g. the tab was open before installation): URL-only verdict.
    const host = parseHost(frame.url);
    if (host.skip) return { verdict: null, skip: host.reason };
    const verdict = analyze(frame.url, null, null, await buildContext(host));
    return { verdict: slimVerdict(verdict), partial: true };
  }

  async function liveWarning(message, sender) {
    const entry = await warnings.get(message.token);
    return entry && entry.tabId === sender.tab.id ? entry : null;
  }

  async function onGetWarning(message, sender) {
    const entry = await liveWarning(message, sender);
    if (!entry) return { error: 'expired', message: EXPIRED_WARNING };
    return { url: entry.url, verdict: entry.verdict, cached: entry.cached, source: entry.source, elapsedMs: entry.elapsedMs };
  }

  async function onProceed(message, sender) {
    const entry = (await liveWarning(message, sender)) && (await warnings.consume(message.token));
    if (!entry || !isHttpUrl(entry.url)) return { error: 'expired', message: EXPIRED_WARNING };
    if (entry.sharedHost === true) await trust.trustPageForSession(entry.url);
    else if (isHostKey(entry.domain)) await trust.trustForSession(entry.domain);
    stats.increment('proceeds');
    return { url: entry.url };
  }

  async function onLeave(message, sender) {
    // Leaving is always allowed, even with an expired token.
    if (await liveWarning(message, sender)) await warnings.consume(message.token);
    stats.increment('leaves');
    await chrome.tabs.update(sender.tab.id, { url: LEAVE_URL });
    return { ok: true };
  }

  async function reportSubject(message, sender, kind) {
    if (kind === 'warning') {
      const entry = await liveWarning(message, sender);
      return entry ? { domain: entry.domain, verdict: entry.verdict } : null;
    }
    const tabId = kind === 'content' ? sender.tab.id : message.tabId;
    if (!isTabId(tabId)) return null;
    const stored = await tabs.get(tabId);
    if (stored && (kind !== 'content' || withoutHash(stored.url) === withoutHash(senderPageUrl(sender)))) {
      return { domain: stored.verdict.registrableDomain ?? stored.verdict.hostname, verdict: stored.verdict };
    }
    const url = kind === 'content' ? senderPageUrl(sender) : (await chrome.webNavigation.getFrame({ tabId, frameId: 0 }).catch(() => null))?.url;
    const host = isHttpUrl(url) ? parseHost(url) : null;
    return host && !host.skip ? { domain: hostKey(host), verdict: null } : null;
  }

  async function onReport(message, sender, kind) {
    if (!REPORT_KINDS.includes(message.kind)) return { error: 'invalid_message' };
    const subject = await reportSubject(message, sender, kind);
    const recorded = stats.recordReport({
      kind: message.kind,
      registrableDomain: subject?.domain ?? null,
      level: subject?.verdict?.level ?? null,
      score: subject?.verdict?.score ?? null,
      findingIds: subject?.verdict ? findingIds(subject.verdict) : [],
      source: kind,
    });
    return { ok: true, recorded };
  }

  async function onCheckUrl(message) {
    const parsed = parseUserUrl(message.input);
    if (!parsed.ok) return { error: 'invalid_input', message: parsed.error };
    const host = parseHost(parsed.url);
    if (host.skip) return { error: host.reason, message: SKIP_MESSAGES[host.reason] ?? '無法檢查這個網址。' };
    const verdict = await evaluate(parsed.url, host, null);
    stats.increment('manualChecks');
    return { verdict: slimVerdict(verdict) };
  }

  async function onAllowlistAdd(message) {
    const parsed = parseUserUrl(message.input);
    if (!parsed.ok) return { error: 'invalid_input', message: parsed.error };
    const host = parseHost(parsed.url);
    if (host.skip) return { error: host.reason, message: SKIP_MESSAGES[host.reason] ?? '無法加入這個網址。' };
    if (isSharedHost(host)) return { error: 'shared_host', message: SHARED_HOST_MESSAGE };
    const key = hostKey(host);
    const result = await trust.addToAllowlist(key);
    if (!result.ok) return { error: result.error, message: '允許清單已滿（上限 1,000 筆），請先移除不需要的項目。' };
    await verdictCache.delete(key);
    await invalidateLinks();
    return { ok: true, domain: key, domains: trust.allowlistEntries() };
  }

  async function onAllowlistRemove(message) {
    if (!isHostKey(message.domain)) return { error: 'invalid_message' };
    await trust.removeFromAllowlist(message.domain);
    await invalidateLinks();
    return { ok: true, domains: trust.allowlistEntries() };
  }

  async function onClearStats() {
    await stats.clear();
    return { ok: true };
  }

  async function onClearCaches() {
    await Promise.all([verdictCache.clear(), reputation.clear(), trust.clearSession()]);
    return { ok: true };
  }

  async function onResetBlocklist() {
    await blocklist.clear();
    await invalidateLinks();
    return { ok: true };
  }

  async function onGetStatus() {
    const backup = await offline();
    return {
      engineVersion,
      extensionVersion: chrome.runtime.getManifest().version,
      settings: { ...state.settings },
      blocklist: blocklist.status(),
      ...(backup ? {offlineIndex:{month:backup.month,count:backup.count}} : {}),
      verdictCacheSize: verdictCache.size,
      allowlistSize: trust.allowlistEntries().length,
      backendPermitted: await backendAllowed(),
    };
  }

  function onExportStats() {
    const { sensitivity, protectionEnabled, backendEnabled, blocklistSyncEnabled, demoMode } = state.settings;
    return stats.exportData({
      extensionVersion: chrome.runtime.getManifest().version,
      engineVersion,
      settings: { sensitivity, protectionEnabled, backendEnabled, blocklistSyncEnabled, demoMode },
    });
  }

  async function syncBlocklist({ force = false } = {}) {
    if (!force && !state.settings.blocklistSyncEnabled) return { status: 'disabled' };
    if (!(await backendAllowed())) return { status: 'not_permitted' };
    try {
      const result = await blocklist.sync(state.settings.backendUrl);
      if (result.status === 'updated') await invalidateLinks();
      return result;
    } catch (error) {
      log.warn('[ScamSense] blocklist sync failed:', error?.message);
      return { status: 'error' };
    } finally {
      await warnings.sweep();
    }
  }

  /** Message type -> sender kinds allowed to send it, and its handler. */
  const ROUTES = Object.freeze({
    [MSG.LINK_CHECK]: { from: ['content'], handle: checkLinks },
    [MSG.FRAME_FIELDS]: { from: ['content_frame'], handle: frameChanged },
    [MSG.PAGE_SIGNALS]: { from: ['content'], handle: onPageSignals },
    [MSG.GET_TAB_VERDICT]: { from: ['popup'], handle: onGetTabVerdict },
    [MSG.GET_WARNING]: { from: ['warning'], handle: onGetWarning },
    [MSG.PROCEED]: { from: ['warning'], handle: onProceed },
    [MSG.LEAVE]: { from: ['warning'], handle: onLeave },
    [MSG.REPORT]: { from: ['popup', 'warning', 'content'], handle: onReport },
    [MSG.CHECK_URL]: { from: ['popup', 'options'], handle: onCheckUrl },
    [MSG.GET_STATS]: { from: ['options'], handle: () => ({ stats: stats.snapshot() }) },
    [MSG.EXPORT_STATS]: { from: ['options'], handle: onExportStats },
    [MSG.CLEAR_STATS]: { from: ['options'], handle: onClearStats },
    [MSG.GET_ALLOWLIST]: { from: ['options'], handle: () => ({ domains: trust.allowlistEntries() }) },
    [MSG.ALLOWLIST_ADD]: { from: ['options'], handle: onAllowlistAdd },
    [MSG.ALLOWLIST_REMOVE]: { from: ['options'], handle: onAllowlistRemove },
    [MSG.CLEAR_CACHES]: { from: ['options'], handle: onClearCaches },
    [MSG.GET_STATUS]: { from: ['options', 'popup'], handle: onGetStatus },
    [MSG.SYNC_BLOCKLIST]: { from: ['options'], handle: () => syncBlocklist({ force: true }) },
    [MSG.RESET_BLOCKLIST]: { from: ['options'], handle: onResetBlocklist },
  });

  /**
   * Validates and dispatches a runtime message. Always resolves with a response object.
   * @param {unknown} message
   * @param {chrome.runtime.MessageSender} sender
   * @returns {Promise<object>}
   */
  async function handleMessage(message, sender) {
    if (!isPlainObject(message) || typeof message.type !== 'string') return { error: 'invalid_message' };
    const route = Object.hasOwn(ROUTES, message.type) ? ROUTES[message.type] : null;
    if (!route) return { error: 'unknown_type' };
    const kind = classifySender(sender, chrome.runtime.id, extensionBase);
    if (!route.from.includes(kind)) return { error: 'forbidden' };
    try {
      await ready();
    } catch (error) {
      log.warn('[ScamSense] start-up failed:', error?.message);
      return { error: 'not_ready' };
    }
    try {
      return await route.handle(message, sender, kind);
    } catch (error) {
      log.warn('[ScamSense] message handler failed:', error?.message);
      return { error: 'internal_error' };
    }
  }

  // ---- event handlers -----------------------------------------------------------

  async function onBeforeNavigate(details) {
    if (!isTabId(details.tabId)) return;
    const url = navigationUrl(details.url);
    // A blocked site loaded in a (full-viewport) iframe is blocked for the whole tab.
    if (details.frameId !== 0) {
      if (!isHttpUrl(url)) return;
      await ready();
      await fastPath({ ...details, url });
      return;
    }
    if (!url?.startsWith(warningBase)) redirecting.delete(details.tabId);
    latestNavigation.set(details.tabId, url);
    if (!isHttpUrl(url)) return;
    await ready();
    await fastPath({ ...details, url });
  }

  async function onCommitted(details) {
    if (details.frameId !== 0 || !isTabId(details.tabId)) return;
    details = { ...details, url: navigationUrl(details.url) };
    latestNavigation.set(details.tabId, details.url);
    await ready();
    await tabs.delete(details.tabId);
    if (typeof details.url === 'string' && details.url.startsWith(warningBase)) {
      await badge.showBlocked(details.tabId);
      return;
    }
    await badge.clear(details.tabId);
    // Catches server-side redirects (e.g. short links) to a domain already known as high risk.
    if (isHttpUrl(details.url)) await fastPath(details);
  }

  async function onHistoryStateUpdated(details) {
    if (details.frameId !== 0 || !isTabId(details.tabId)) return;
    // Same-document URL changes do not update latestNavigation (EXT-01/02): a page that
    // rewrites its URL must not cancel a pending warning or the 165 fast path.
    await ready();
    if (!state.settings.protectionEnabled) return;
    try {
      await chrome.tabs.sendMessage(details.tabId, { type: MSG.RESCAN }, { frameId: 0 });
    } catch {
      // No content script in this tab (opened before installation, or a restricted page).
    }
  }

  async function onTabRemoved(tabId) {
    redirecting.delete(tabId);
    latestNavigation.delete(tabId);
    await ready();
    await tabs.delete(tabId);
  }

  async function onAlarm(alarm) {
    if (alarm?.name !== BLOCKLIST_ALARM) return;
    await ready();
    await syncBlocklist();
  }

  async function ensureAlarm() {
    const existing = await chrome.alarms.get(BLOCKLIST_ALARM);
    if (!existing) await chrome.alarms.create(BLOCKLIST_ALARM, { delayInMinutes: 1, periodInMinutes: BLOCKLIST_PERIOD_MINUTES });
  }

  async function onInstalled() {
    await ready();
    await ensureAlarm();
    await syncBlocklist();
  }

  async function onStartup() {
    await ready();
    await ensureAlarm();
  }

  async function onStorageChanged(changes, areaName) {
    if (areaName !== 'local' || !isPlainObject(changes) || !changes[SETTINGS_KEY]) return;
    await ready();
    const previous = state.settings;
    state.settings = normalizeSettings(changes[SETTINGS_KEY].newValue);
    const next = state.settings;
    await invalidateLinks();
    if (previous.sensitivity !== next.sensitivity || previous.demoMode !== next.demoMode) await verdictCache.clear();
    if (previous.protectionEnabled && !next.protectionEnabled) {
      for (const tabId of await tabs.clear()) await badge.clear(tabId);
    }
    if (next.blocklistSyncEnabled && (!previous.blocklistSyncEnabled || previous.backendUrl !== next.backendUrl)) {
      await syncBlocklist();
    }
  }

  /** Wraps an event handler so a failure is logged instead of becoming an unhandled rejection. */
  const guarded = (name, handler) => async (...args) => {
    try {
      await handler(...args);
    } catch (error) {
      log.warn(`[ScamSense] ${name} failed:`, error?.message);
    }
  };

  return {
    ready,
    handleMessage,
    onBeforeNavigate: guarded('onBeforeNavigate', onBeforeNavigate),
    onCommitted: guarded('onCommitted', onCommitted),
    onHistoryStateUpdated: guarded('onHistoryStateUpdated', onHistoryStateUpdated),
    onTabRemoved: guarded('onTabRemoved', onTabRemoved),
    onAlarm: guarded('onAlarm', onAlarm),
    onInstalled: guarded('onInstalled', onInstalled),
    onStartup: guarded('onStartup', onStartup),
    onStorageChanged: guarded('onStorageChanged', onStorageChanged),
    /** Test hook: resolves when pending statistics writes reached storage. */
    flushStats: () => stats.flush(),
  };
}

/**
 * Registers the background handlers on the chrome event objects. Must run synchronously
 * during the service worker's first evaluation (MV3 requirement for event delivery).
 * @param {typeof chrome} chrome
 * @param {ReturnType<typeof createBackground>} background
 */
export function wireListeners(chrome, background) {
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    background.handleMessage(message, sender).then(sendResponse, () => sendResponse({ error: 'internal_error' }));
    return true;
  });
  chrome.webNavigation.onBeforeNavigate.addListener(background.onBeforeNavigate);
  chrome.webNavigation.onCommitted.addListener(background.onCommitted);
  chrome.webNavigation.onHistoryStateUpdated.addListener(background.onHistoryStateUpdated);
  chrome.tabs.onRemoved.addListener(background.onTabRemoved);
  chrome.alarms.onAlarm.addListener(background.onAlarm);
  chrome.runtime.onInstalled.addListener(background.onInstalled);
  chrome.runtime.onStartup.addListener(background.onStartup);
  chrome.storage.onChanged.addListener(background.onStorageChanged);
}
