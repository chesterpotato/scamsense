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
 *
 * Classic script: message types are literal strings kept in sync with
 * src/shared/protocol.js by tests/unit/extension-static.test.mjs. Defines
 * globalThis.ScamSenseContent = { createController, isSensitiveField } (used by tests)
 * and starts itself when it runs as the extension's content script.
 */
(() => {
  'use strict';

  const MESSAGE = Object.freeze({ PAGE_SIGNALS: 'SS_PAGE_SIGNALS', REPORT: 'SS_REPORT', RESCAN: 'SS_RESCAN', CHECK_LINK: 'SS_CHECK_LINK' });
  const DEFAULT_TIMING = Object.freeze({ resendDelayMs: 1500, rescanDelayMs: 500, hoverDelayMs: 250 });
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
      return url.href.length > MAX_LINK_URL_LENGTH ? null : { anchor, url: url.href };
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
      /** For tests: re-sends used so far, whether the banner is active, the watched link. */
      state: () => ({ resends, bannerActive, observing: observer !== null, watchingLink: hoverAnchor !== null }),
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
