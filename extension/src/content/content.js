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
 *
 * Classic script: message types are literal strings kept in sync with
 * src/shared/protocol.js by tests/unit/extension-static.test.mjs. Defines
 * globalThis.ScamSenseContent = { createController, isSensitiveField } (used by tests)
 * and starts itself when it runs as the extension's content script.
 */
(() => {
  'use strict';

  const MESSAGE = Object.freeze({ PAGE_SIGNALS: 'SS_PAGE_SIGNALS', REPORT: 'SS_REPORT', RESCAN: 'SS_RESCAN' });
  const DEFAULT_TIMING = Object.freeze({ resendDelayMs: 1500, rescanDelayMs: 500 });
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
   * @param {{resendDelayMs: number, rescanDelayMs: number}} [deps.timing]
   */
  function createController({ doc, win, runtime, collector, banner, timing = DEFAULT_TIMING }) {
    // Document methods are taken from the prototypes: <img name="querySelectorAll"> or
    // <img name="prerendering"> must not be able to break or silence the extension.
    const DocumentProto = win.Document.prototype;
    const querySelectorAll = (selector) => DocumentProto.querySelectorAll.call(doc, selector);
    const documentElement = Object.getOwnPropertyDescriptor(DocumentProto, 'documentElement').get;
    const prerenderingGetter = Object.getOwnPropertyDescriptor(DocumentProto, 'prerendering')?.get;
    const listen = (target, type, handler, options) => win.EventTarget.prototype.addEventListener.call(target, type, handler, options);

    let generation = 0;
    let resends = 0;
    let knownSensitive = 0;
    let resendTimer = null;
    let rescanTimer = null;
    let observer = null;
    let bannerActive = false;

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
      banner.reset();
      scan();
      observe();
    }

    function scheduleRescan() {
      win.clearTimeout(rescanTimer);
      rescanTimer = win.setTimeout(rescan, timing.rescanDelayMs);
    }

    function onFocusIn(event) {
      if (bannerActive && isSensitiveField(event.target)) banner.warnField(event.target);
    }

    let fieldsTimer, fieldScans=0;
    function onMessage(message, sender) {
      if (!sender || sender.id !== runtime.id || sender.tab) return;
      if (message?.type === MESSAGE.RESCAN) { fieldScans=0; scheduleRescan(); }
      if (message?.type === 'SS_FIELDS_CHANGED' && fieldScans<8 && !fieldsTimer) {
        fieldsTimer=win.setTimeout(()=>{ fieldsTimer=null; fieldScans++; scan(); },300);
      }
    }

    function begin() {
      knownSensitive = countSensitiveInputs();
      scan();
      observe();
      listen(doc, 'focusin', onFocusIn, true);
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
      /** For tests: re-sends used so far, and whether the banner is active. */
      state: () => ({ resends, bannerActive, observing: observer !== null }),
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
