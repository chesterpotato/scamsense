/*
 * ScamSense content-script controller (top frame only, injected at document_idle).
 *
 * - Collects PageSignals and sends them to the service worker (SS_PAGE_SIGNALS); the
 *   worker analyses the browser-reported tab URL, never a URL from this script.
 * - Shows the in-page banner when the worker asks for it (medium risk) and the one-time
 *   bubble when a sensitive field is focused on such a page.
 * - Re-sends once new password / card / OTP inputs appear later (debounced
 *   MutationObserver, at most 3 re-sends) and rescans after SPA navigations (SS_RESCAN)
 *   and back/forward-cache restores.
 * - Link warnings: when the pointer rests on (or the keyboard focuses) a link to another
 *   host for a moment, sends that link's URL to the worker (SS_CHECK_LINK) and shows a
 *   tooltip next to it for a medium or high URL-only verdict. Hovering never loads the
 *   link; the worker analyses the URL string locally (no backend lookup).
 * - Link marks: right after the page scan (and again, debounced, when links are added
 *   later) every link to another host is grouped by host and the hosts are sent in
 *   batches (SS_CHECK_LINKS, root URL of each host only). Links to medium / high-risk
 *   hosts get a red wavy underline (inline !important styles) and a
 *   data-scamsense-risk attribute, so they stand out before the user hovers them.
 *
 * Classic script: message types are literal strings kept in sync with
 * src/shared/protocol.js by tests/unit/extension-static.test.mjs. Defines
 * globalThis.ScamSenseContent = { createController, isSensitiveField } (used by tests)
 * and starts itself when it runs as the extension's content script.
 */
(() => {
  'use strict';

  const MESSAGE = Object.freeze({
    PAGE_SIGNALS: 'SS_PAGE_SIGNALS',
    REPORT: 'SS_REPORT',
    RESCAN: 'SS_RESCAN',
    CHECK_LINK: 'SS_CHECK_LINK',
    CHECK_LINKS: 'SS_CHECK_LINKS',
  });
  const DEFAULT_TIMING = Object.freeze({ resendDelayMs: 1500, rescanDelayMs: 500, hoverDelayMs: 250, linkScanDelayMs: 1000 });
  // Link marks: anchors inspected per scan, distinct hosts per page, hosts per message
  // (kept in step with MAX_LINKS_PER_REQUEST in src/shared/protocol.js), scans per page.
  const LINK_SCAN = Object.freeze({ maxAnchors: 3000, maxHosts: 300, batchSize: 100, maxScans: 30 });
  const MARK_STYLE = Object.freeze([
    ['text-decoration-line', 'underline'],
    ['text-decoration-style', 'wavy'],
    ['text-decoration-color', '#d93025'],
    ['text-decoration-thickness', '2px'],
    ['text-underline-offset', '3px'],
  ]);
  const RISK_ATTRIBUTE = 'data-scamsense-risk';
  const MAX_LINK_URL_LENGTH = 2048;
  const MAX_TIP_REASONS = 2;
  const MAX_RESENDS = 3;
  const MAX_INPUTS_CHECKED = 2000;
  const SENSITIVE_AUTOCOMPLETE = /^(?:cc-number|cc-csc|cc-exp(?:-month|-year)?|one-time-code)$/;
  // Mirrors the card / CVV / OTP field rules of design spec §3.2 (plain 驗證碼 is a captcha).
  const SENSITIVE_HINT = /card.?(?:no|num)|cc.?num|cardnumber|卡號|信用卡|cvv|cvc|csc|安全碼|末三碼|otp|one.?time|簡訊驗證碼|動態密碼|一次性密碼|sms.?code|驗證簡訊/i;
  const NON_TEXT_TYPES = new Set(['hidden', 'checkbox', 'radio', 'submit', 'button', 'reset', 'image', 'file', 'range', 'color']);

  /**
   * True for a password, card, CVV or one-time-code input.
   * @param {unknown} element
   * @returns {boolean}
   */
  function isSensitiveField(element) {
    if (!element || element.localName !== 'input') return false;
    const type = String(element.type || 'text').toLowerCase();
    if (type === 'password') return true;
    if (NON_TEXT_TYPES.has(type)) return false;
    const attribute = (name) => String(element.getAttribute(name) || '').slice(0, 200);
    if (SENSITIVE_AUTOCOMPLETE.test(attribute('autocomplete').trim().toLowerCase())) return true;
    return SENSITIVE_HINT.test([attribute('name'), attribute('id'), attribute('placeholder'), attribute('aria-label')].join(' '));
  }

  /**
   * @param {object} deps
   * @param {Document} deps.doc
   * @param {Window} deps.win
   * @param {typeof chrome.runtime} deps.runtime
   * @param {{collectPageSignals: Function}} deps.collector
   * @param {ReturnType<typeof ScamSenseBanner.create>} deps.banner
   * @param {{resendDelayMs: number, rescanDelayMs: number, hoverDelayMs?: number}} [deps.timing]
   */
  function createController({ doc, win, runtime, collector, banner, timing = DEFAULT_TIMING }) {
    // Document methods are taken from the prototypes: <img name="querySelectorAll"> or
    // <img name="prerendering"> must not be able to break or silence the extension.
    const DocumentProto = win.Document.prototype;
    const querySelectorAll = (selector) => DocumentProto.querySelectorAll.call(doc, selector);
    const documentElement = Object.getOwnPropertyDescriptor(DocumentProto, 'documentElement').get;
    const prerenderingGetter = Object.getOwnPropertyDescriptor(DocumentProto, 'prerendering')?.get;
    const listen = (target, type, handler, options) => win.EventTarget.prototype.addEventListener.call(target, type, handler, options);
    const baseURI = Object.getOwnPropertyDescriptor(win.Node.prototype, 'baseURI').get;
    const closest = (element, selector) => win.Element.prototype.closest.call(element, selector);
    const getAttribute = (element, name) => win.Element.prototype.getAttribute.call(element, name);
    const contains = (node, other) => win.Node.prototype.contains.call(node, other);
    const hoverDelayMs = Number.isFinite(timing.hoverDelayMs) ? timing.hoverDelayMs : DEFAULT_TIMING.hoverDelayMs;
    const linkScanDelayMs = Number.isFinite(timing.linkScanDelayMs) ? timing.linkScanDelayMs : DEFAULT_TIMING.linkScanDelayMs;
    const styleOf = Object.getOwnPropertyDescriptor(win.HTMLElement.prototype, 'style').get;
    const setAttribute = (element, name, value) => win.Element.prototype.setAttribute.call(element, name, value);

    let generation = 0;
    let resends = 0;
    let knownSensitive = 0;
    let resendTimer = null;
    let rescanTimer = null;
    let observer = null;
    let bannerActive = false;
    let hoverTimer = null;
    let hoverAnchor = null;
    let hoverGeneration = 0;
    /** host -> 'medium' | 'high' (marked), false (not risky) or null (being checked). */
    const hostRisk = new Map();
    const markedLinks = new Set();
    let linkScanTimer = null;
    let linkScans = 0;
    let linkObserver = null;

    function countSensitiveInputs() {
      const inputs = querySelectorAll('input');
      const limit = Math.min(inputs.length, MAX_INPUTS_CHECKED);
      let count = 0;
      for (let i = 0; i < limit; i++) if (isSensitiveField(inputs[i])) count += 1;
      return count;
    }

    async function report() {
      try {
        const response = await runtime.sendMessage({ type: MESSAGE.REPORT, kind: 'false_positive' });
        return Boolean(response && response.ok);
      } catch {
        return false;
      }
    }

    function bannerView(verdict) {
      const findings = Array.isArray(verdict.findings) ? verdict.findings : [];
      const domain = String(verdict.unicodeRegistrableDomain || verdict.unicodeHostname || '');
      const score = Number.isFinite(verdict.score) ? verdict.score : 0;
      return {
        title: 'ScamSense 提醒：這個網站可能是詐騙網站',
        summary: `${String(verdict.levelLabel || '有風險')}・風險分數 ${score}／100・${domain}`,
        reasons: findings
          .filter((finding) => finding && typeof finding.title === 'string' && finding.title)
          .map((finding) => ({ title: finding.title, detail: typeof finding.detail === 'string' ? finding.detail : '' })),
      };
    }

    function apply(response) {
      const verdict = response && typeof response === 'object' ? response.verdict : null;
      bannerActive = Boolean(verdict && response.ui && response.ui.banner === true);
      if (bannerActive) banner.show(bannerView(verdict), { onReport: report });
      else banner.hide();
    }

    /** Collects and sends the page signals; stale answers (after a rescan) are ignored. */
    async function scan() {
      const current = ++generation;
      const signals = collector.collectPageSignals(doc, win);
      let response;
      try {
        response = await runtime.sendMessage({ type: MESSAGE.PAGE_SIGNALS, signals });
      } catch {
        return; // Extension reloaded or worker unavailable: never break the page.
      }
      if (current !== generation) return;
      try {
        apply(response);
      } catch {
        // The page's DOM could not host the banner; the badge still shows the risk.
      }
    }

    function stopObserving() {
      if (observer) observer.disconnect();
      observer = null;
    }

    function checkForNewSensitiveInputs() {
      resendTimer = null;
      const count = countSensitiveInputs();
      if (count <= knownSensitive) return;
      knownSensitive = count;
      resends += 1;
      if (resends >= MAX_RESENDS) stopObserving();
      scan();
    }

    function onMutation() {
      if (resends >= MAX_RESENDS) return;
      win.clearTimeout(resendTimer);
      resendTimer = win.setTimeout(checkForNewSensitiveInputs, timing.resendDelayMs);
    }

    function observe() {
      if (observer || resends >= MAX_RESENDS || typeof win.MutationObserver !== 'function') return;
      const root = documentElement.call(doc);
      if (!root) return;
      observer = new win.MutationObserver(onMutation);
      observer.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['type', 'autocomplete', 'name', 'placeholder'] });
    }

    /** Treats an SPA route change (or bfcache restore) as a new page. */
    function rescan() {
      rescanTimer = null;
      win.clearTimeout(resendTimer);
      resendTimer = null;
      resends = 0;
      knownSensitive = countSensitiveInputs();
      bannerActive = false;
      clearLink();
      banner.reset();
      scan();
      observe();
      scheduleLinkScan();
    }

    function scheduleRescan() {
      win.clearTimeout(rescanTimer);
      rescanTimer = win.setTimeout(rescan, timing.rescanDelayMs);
    }

    // ---- link warnings ---------------------------------------------------------------

    /**
     * The link under `target` when it points to an http(s) URL on another host, with the
     * fragment removed; null otherwise. Same-host links are covered by the page verdict.
     */
    function linkAt(target) {
      if (!(target instanceof win.Element)) return null;
      const anchor = closest(target, 'a[href], area[href]');
      if (!anchor) return null;
      const raw = String(getAttribute(anchor, 'href') ?? '').trim();
      if (raw === '' || raw.length > MAX_LINK_URL_LENGTH) return null;
      let url;
      try {
        url = new win.URL(raw, baseURI.call(doc));
      } catch {
        return null;
      }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
      if (url.host === win.location.host) return null;
      url.hash = '';
      return url.href.length > MAX_LINK_URL_LENGTH ? null : { anchor, url: url.href, host: url.host, root: `${url.origin}/` };
    }

    // ---- link marks ----------------------------------------------------------------------

    function markLink(anchor, level) {
      if (markedLinks.has(anchor) || !(anchor instanceof win.HTMLElement)) return;
      const style = styleOf.call(anchor);
      for (const [property, value] of MARK_STYLE) style.setProperty(property, value, 'important');
      setAttribute(anchor, RISK_ATTRIBUTE, level);
      markedLinks.add(anchor);
    }

    function markHost(anchors, host) {
      const level = hostRisk.get(host);
      if (level === 'medium' || level === 'high') for (const anchor of anchors) markLink(anchor, level);
    }

    async function checkHosts(roots, anchorsByHost) {
      let response;
      try {
        response = await runtime.sendMessage({ type: MESSAGE.CHECK_LINKS, urls: roots.map((entry) => entry.root) });
      } catch {
        response = null;
      }
      const results = response && Array.isArray(response.results) ? response.results : null;
      for (const [index, entry] of roots.entries()) {
        const result = results ? results[index] : null;
        if (!result || result.url !== entry.root) {
          hostRisk.delete(entry.host); // unanswered: retried by a later scan
          continue;
        }
        hostRisk.set(entry.host, result.mark === true && (result.level === 'medium' || result.level === 'high') ? result.level : false);
        markHost(anchorsByHost.get(entry.host), entry.host);
      }
    }

    /** Groups the page's links by host, marks known risky hosts and checks new ones. */
    async function scanLinks() {
      linkScanTimer = null;
      if (linkScans >= LINK_SCAN.maxScans) return;
      linkScans += 1;
      const anchors = querySelectorAll('a[href]');
      const limit = Math.min(anchors.length, LINK_SCAN.maxAnchors);
      const anchorsByHost = new Map();
      const roots = [];
      for (let i = 0; i < limit; i++) {
        if (markedLinks.has(anchors[i])) continue;
        const link = linkAt(anchors[i]);
        if (!link) continue;
        if (!anchorsByHost.has(link.host)) anchorsByHost.set(link.host, []);
        anchorsByHost.get(link.host).push(link.anchor);
        if (!hostRisk.has(link.host) && hostRisk.size < LINK_SCAN.maxHosts) {
          hostRisk.set(link.host, null);
          roots.push({ host: link.host, root: link.root });
        }
      }
      for (const [host, list] of anchorsByHost) markHost(list, host);
      const batches = [];
      for (let i = 0; i < roots.length; i += LINK_SCAN.batchSize) batches.push(roots.slice(i, i + LINK_SCAN.batchSize));
      await Promise.all(batches.map((batch) => checkHosts(batch, anchorsByHost)));
    }

    function scheduleLinkScan() {
      if (linkScanTimer !== null || linkScans >= LINK_SCAN.maxScans) return;
      linkScanTimer = win.setTimeout(scanLinks, linkScanDelayMs);
    }

    function observeLinks() {
      if (linkObserver || typeof win.MutationObserver !== 'function') return;
      const root = documentElement.call(doc);
      if (!root) return;
      linkObserver = new win.MutationObserver((records) => {
        if (linkScans >= LINK_SCAN.maxScans) {
          linkObserver.disconnect();
          return;
        }
        if (records.some((record) => record.type === 'childList' ? record.addedNodes.length > 0 : record.attributeName === 'href')) scheduleLinkScan();
      });
      linkObserver.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['href'] });
    }

    function linkTipView(verdict) {
      const findings = Array.isArray(verdict.findings) ? verdict.findings : [];
      const domain = String(verdict.unicodeRegistrableDomain || verdict.unicodeHostname || '');
      const score = Number.isFinite(verdict.score) ? verdict.score : 0;
      const high = verdict.level === 'high';
      return {
        level: high ? 'high' : 'medium',
        title: high ? 'ScamSense 警告：這個連結很可能是詐騙網站' : 'ScamSense 提醒：這個連結可能是詐騙網站',
        summary: `${String(verdict.levelLabel || '有風險')}・風險分數 ${score}／100・${domain}`,
        reasons: findings
          .filter((finding) => finding && typeof finding.title === 'string' && finding.title)
          .slice(0, MAX_TIP_REASONS)
          .map((finding) => ({ title: finding.title, detail: typeof finding.detail === 'string' ? finding.detail : '' })),
        advice: '請不要點擊這個連結，也不要輸入任何資料。如有疑慮，請撥打 165 反詐騙專線。',
      };
    }

    /** Forgets the pending or shown link warning. */
    function clearLink() {
      win.clearTimeout(hoverTimer);
      hoverTimer = null;
      hoverAnchor = null;
      hoverGeneration += 1;
      banner.hideLinkTip();
    }

    async function checkLink(link, generation) {
      hoverTimer = null;
      let response;
      try {
        response = await runtime.sendMessage({ type: MESSAGE.CHECK_LINK, url: link.url });
      } catch {
        return; // Extension reloaded or worker unavailable: never break the page.
      }
      if (generation !== hoverGeneration || hoverAnchor !== link.anchor) return;
      const verdict = response && typeof response === 'object' ? response.verdict : null;
      if (!verdict || response.tip !== true) return;
      try {
        banner.showLinkTip(link.anchor, linkTipView(verdict));
      } catch {
        // The page's DOM could not host the tooltip.
      }
    }

    function watchLink(target) {
      const link = linkAt(target);
      if (!link || link.anchor === hoverAnchor) return;
      clearLink();
      hoverAnchor = link.anchor;
      const generation = hoverGeneration;
      hoverTimer = win.setTimeout(() => checkLink(link, generation), hoverDelayMs);
    }

    function onPointerOver(event) {
      watchLink(event.target);
    }

    function onPointerOut(event) {
      if (!hoverAnchor) return;
      const next = event.relatedTarget;
      if (next instanceof win.Node && contains(hoverAnchor, next)) return;
      clearLink();
    }

    function onFocusOut(event) {
      if (hoverAnchor && event.target instanceof win.Node && contains(hoverAnchor, event.target)) clearLink();
    }

    function onKeyDown(event) {
      if (event.key === 'Escape' && hoverAnchor) clearLink();
    }

    function onFocusIn(event) {
      if (bannerActive && isSensitiveField(event.target)) banner.warnField(event.target);
      else watchLink(event.target);
    }

    function onMessage(message, sender) {
      if (!sender || sender.id !== runtime.id || sender.tab) return;
      if (message && message.type === MESSAGE.RESCAN) scheduleRescan();
    }

    function begin() {
      knownSensitive = countSensitiveInputs();
      scan();
      observe();
      scanLinks();
      observeLinks();
      listen(doc, 'focusin', onFocusIn, true);
      listen(doc, 'focusout', onFocusOut, true);
      listen(doc, 'mouseover', onPointerOver, true);
      listen(doc, 'mouseout', onPointerOut, true);
      listen(doc, 'keydown', onKeyDown, true);
      listen(win, 'scroll', clearLink, { capture: true, passive: true });
      listen(win, 'pagehide', clearLink);
      listen(win, 'pageshow', (event) => {
        if (event.persisted) scheduleRescan();
      });
      runtime.onMessage.addListener(onMessage);
    }

    return {
      /** Starts scanning; waits for activation when the page is being prerendered. */
      start() {
        if (prerenderingGetter && prerenderingGetter.call(doc) === true) {
          listen(doc, 'prerenderingchange', begin, { once: true });
        } else {
          begin();
        }
      },
      scan,
      scanLinks,
      /** For tests: re-sends, banner, the watched link, marked links and link scans so far. */
      state: () => ({ resends, bannerActive, observing: observer !== null, watchingLink: hoverAnchor !== null, markedLinks: markedLinks.size, linkScans }),
    };
  }

  globalThis.ScamSenseContent = Object.freeze({ createController, isSensitiveField });

  const extension = globalThis.chrome;
  if (extension && extension.runtime && extension.runtime.id && window.top === window
    && globalThis.ScamSenseCollector && globalThis.ScamSenseBanner) {
    createController({
      doc: document,
      win: window,
      runtime: extension.runtime,
      collector: globalThis.ScamSenseCollector,
      banner: globalThis.ScamSenseBanner.create(document, window),
    }).start();
  }
})();
