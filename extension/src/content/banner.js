/*
 * ScamSense in-page banner for medium-risk pages (design spec §2.6, §5.6).
 *
 * Classic content script defining globalThis.ScamSenseBanner = { create(doc, win) }.
 * - The UI lives in a CLOSED shadow root on a custom host element whose inline style is
 *   `all: initial` plus !important positioning, so page CSS cannot restyle or hide it
 *   and page scripts cannot reach into it.
 * - Styles are applied through CSSOM (style.cssText, adoptedStyleSheets), which a strict
 *   page Content-Security-Policy does not block.
 * - Every string is inserted as a text node; document methods are called through the
 *   prototypes so DOM clobbering (<img name="createElement">) cannot interfere.
 * - Also provides a one-time bubble shown when the user focuses a password / card / OTP
 *   field on a medium-risk page, and the link tooltip shown next to a link whose URL
 *   looks medium or high risk (pointer-events: none, so it never blocks the page).
 */
(() => {
  'use strict';

  const HOST_TAG = 'scamsense-banner';
  const HOST_STYLE = [
    'all: initial !important',
    'position: fixed !important',
    'top: 0 !important',
    'left: 0 !important',
    'right: 0 !important',
    'z-index: 2147483647 !important',
    'display: block !important',
    'pointer-events: none !important',
  ].join('; ');

  const CSS = `
    .banner, .bubble {
      box-sizing: border-box;
      pointer-events: auto;
      font: 14px/1.55 system-ui, -apple-system, "PingFang TC", "Noto Sans TC", "Microsoft JhengHei", sans-serif;
      color: #3b2a00;
      background: #fff4e0;
      text-align: start;
    }
    .banner {
      display: flex;
      gap: 12px;
      align-items: flex-start;
      max-width: 980px;
      margin: 0 auto;
      padding: 12px 16px;
      border: 2px solid #f29900;
      border-top: 0;
      border-radius: 0 0 10px 10px;
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.28);
    }
    .icon {
      flex: none;
      width: 28px;
      height: 28px;
      border-radius: 50%;
      background: #f29900;
      color: #202124;
      font-weight: 700;
      font-size: 18px;
      line-height: 28px;
      text-align: center;
    }
    .main { flex: 1; min-width: 0; }
    .title { margin: 0; font-size: 15px; font-weight: 700; }
    .summary { margin: 2px 0 0; overflow-wrap: anywhere; }
    .reasons { margin: 8px 0 0; padding: 0 0 0 20px; }
    .reasons li { margin: 6px 0 0; }
    .reason-title { font-weight: 600; }
    .reason-detail { display: block; color: #5b4300; overflow-wrap: anywhere; }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; flex: none; }
    button {
      font: inherit;
      padding: 6px 12px;
      border: 1px solid #9a5b00;
      border-radius: 6px;
      background: #ffffff;
      color: #3b2a00;
      cursor: pointer;
    }
    button.primary { background: #9a5b00; border-color: #9a5b00; color: #ffffff; }
    button:disabled { cursor: default; opacity: 0.75; }
    button:focus-visible { outline: 3px solid #1a73e8; outline-offset: 2px; }
    .bubble {
      position: fixed;
      max-width: 340px;
      padding: 12px 14px;
      border: 2px solid #f29900;
      border-radius: 10px;
      box-shadow: 0 6px 18px rgba(0, 0, 0, 0.3);
    }
    .bubble p { margin: 0 0 8px; }
    .bubble .title { margin-bottom: 4px; }
    .tip {
      position: fixed;
      box-sizing: border-box;
      pointer-events: none;
      max-width: 380px;
      padding: 10px 14px;
      border: 2px solid #f29900;
      border-radius: 10px;
      box-shadow: 0 6px 18px rgba(0, 0, 0, 0.3);
      font: 14px/1.5 system-ui, -apple-system, "PingFang TC", "Noto Sans TC", "Microsoft JhengHei", sans-serif;
      color: #3b2a00;
      background: #fff4e0;
      text-align: start;
    }
    .tip.high { border-color: #c5221f; background: #fce8e6; color: #5c0b07; }
    .tip p { margin: 0; }
    .tip .title { font-size: 15px; font-weight: 700; }
    .tip .summary { margin-top: 2px; overflow-wrap: anywhere; }
    .tip ul { margin: 6px 0 0; padding: 0 0 0 18px; }
    .tip li { margin: 4px 0 0; }
    .tip .advice { margin-top: 8px; font-weight: 600; }
    .tip.high .reason-detail { color: #7a1a14; }
    [hidden] { display: none !important; }
    @media (max-width: 640px) {
      .banner { flex-wrap: wrap; border-radius: 0; }
      .actions { width: 100%; }
    }
  `;

  const BUBBLE_TIMEOUT_MS = 15000;

  /**
   * Creates the banner controller for a document.
   * @param {Document} doc
   * @param {Window} win
   */
  function create(doc, win) {
    const DocumentProto = win.Document.prototype;
    const documentElement = Object.getOwnPropertyDescriptor(DocumentProto, 'documentElement').get;
    const body = Object.getOwnPropertyDescriptor(DocumentProto, 'body').get;
    const createElement = (tag) => DocumentProto.createElement.call(doc, tag);
    const boundingRect = (node) => win.Element.prototype.getBoundingClientRect.call(node);

    let host = null;
    let shadow = null;
    let banner = null;
    let bubble = null;
    let bubbleShown = false;
    let bubbleTimer = null;
    let tip = null;

    function element(tag, className, text) {
      const node = createElement(tag);
      if (className) node.className = className;
      if (text !== undefined) node.textContent = text;
      return node;
    }

    function button(label, onClick, className) {
      const node = element('button', className, label);
      node.type = 'button';
      node.addEventListener('click', onClick);
      return node;
    }

    function applyStyles(root) {
      if (typeof win.CSSStyleSheet === 'function' && 'adoptedStyleSheets' in root) {
        try {
          const sheet = new win.CSSStyleSheet();
          sheet.replaceSync(CSS);
          root.adoptedStyleSheets = [sheet];
          return;
        } catch {
          // Fall through to a <style> element.
        }
      }
      root.appendChild(element('style', null, CSS));
    }

    /**
     * Returns the shadow root, (re)attaching the host when the page removed it, or null
     * for documents that cannot host it (no HTML body, e.g. XML documents).
     */
    function ensureShadow() {
      const parent = documentElement.call(doc);
      if (!parent || !body.call(doc)) return null;
      if (!host) {
        host = createElement(HOST_TAG);
        host.style.cssText = HOST_STYLE;
        shadow = host.attachShadow({ mode: 'closed' });
        applyStyles(shadow);
      }
      if (!host.isConnected) parent.appendChild(host);
      return shadow;
    }

    function removeHostIfEmpty() {
      if (host && !banner && !bubble && !tip) host.remove();
    }

    function hide() {
      if (banner) banner.remove();
      banner = null;
      removeHostIfEmpty();
    }

    function hideBubble() {
      win.clearTimeout(bubbleTimer);
      bubbleTimer = null;
      if (bubble) bubble.remove();
      bubble = null;
      removeHostIfEmpty();
    }

    /**
     * Shows (or replaces) the banner.
     * @param {{title: string, summary: string, reasons: Array<{title: string, detail?: string}>}} view
     * @param {{onReport?: () => Promise<boolean>, onClose?: () => void}} [handlers]
     * @returns {boolean} false when the document cannot host the banner
     */
    function show(view, handlers = {}) {
      const root = ensureShadow();
      if (!root) return false;
      if (banner) banner.remove();
      banner = element('div', 'banner');
      banner.setAttribute('role', 'alert');

      const icon = element('div', 'icon', '!');
      icon.setAttribute('aria-hidden', 'true');

      const main = element('div', 'main');
      main.append(element('p', 'title', view.title), element('p', 'summary', view.summary));
      const reasons = element('ul', 'reasons');
      reasons.id = 'scamsense-reasons';
      reasons.hidden = true;
      for (const reason of view.reasons) {
        const item = element('li');
        item.append(element('span', 'reason-title', reason.title));
        if (reason.detail) item.append(element('span', 'reason-detail', reason.detail));
        reasons.append(item);
      }
      main.append(reasons);

      const toggle = button('查看原因', () => {
        const open = reasons.hidden;
        reasons.hidden = !open;
        toggle.textContent = open ? '隱藏原因' : '查看原因';
        toggle.setAttribute('aria-expanded', String(open));
      }, 'primary');
      toggle.setAttribute('aria-expanded', 'false');
      toggle.setAttribute('aria-controls', reasons.id);
      toggle.disabled = view.reasons.length === 0;

      const report = button('回報誤判', async () => {
        report.disabled = true;
        const ok = handlers.onReport ? await handlers.onReport() : false;
        report.textContent = ok ? '已回報，謝謝！' : '回報失敗，請稍後再試';
        if (!ok) report.disabled = false;
      });

      const close = button('關閉', () => {
        hide();
        if (handlers.onClose) handlers.onClose();
      });
      close.setAttribute('aria-label', '關閉 ScamSense 提醒');

      const actions = element('div', 'actions');
      actions.append(toggle, report, close);
      banner.append(icon, main, actions);
      root.append(banner);
      return true;
    }

    /**
     * Shows the sensitive-field bubble next to `field`, once per page.
     * @param {Element} field the focused password / card / OTP input
     * @returns {boolean} true when the bubble was shown now
     */
    function warnField(field) {
      if (bubbleShown) return false;
      const root = ensureShadow();
      if (!root) return false;
      bubbleShown = true;
      bubble = element('div', 'bubble');
      bubble.setAttribute('role', 'alert');
      bubble.append(
        element('p', 'title', '請小心：這個網站可能是詐騙網站'),
        element('p', null, '請勿在此輸入密碼、信用卡號或簡訊驗證碼。如有疑慮，請撥打 165 反詐騙專線。'),
        button('我知道了', hideBubble, 'primary'),
      );
      const rect = field.getBoundingClientRect();
      const width = Math.max(200, Math.min(340, win.innerWidth - 16));
      const left = Math.min(Math.max(8, rect.left), Math.max(8, win.innerWidth - width - 8));
      const below = rect.bottom + 8;
      const top = below + 140 > win.innerHeight ? Math.max(8, rect.top - 148) : below;
      bubble.style.width = `${width}px`;
      bubble.style.left = `${Math.round(left)}px`;
      bubble.style.top = `${Math.round(top)}px`;
      root.append(bubble);
      bubbleTimer = win.setTimeout(hideBubble, BUBBLE_TIMEOUT_MS);
      return true;
    }

    function hideLinkTip() {
      if (tip) tip.remove();
      tip = null;
      removeHostIfEmpty();
    }

    /**
     * Shows the warning tooltip for a risky link, below it (or above when there is no
     * room). Replaces any tooltip shown for another link.
     * @param {Element} anchor the link the pointer rests on
     * @param {{level: 'medium'|'high', title: string, summary: string,
     *   reasons: Array<{title: string, detail?: string}>, advice: string}} view
     * @returns {boolean} false when the document cannot host the tooltip
     */
    function showLinkTip(anchor, view) {
      hideLinkTip();
      const root = ensureShadow();
      if (!root) return false;
      tip = element('div', view.level === 'high' ? 'tip high' : 'tip');
      tip.setAttribute('role', 'status');
      tip.setAttribute('aria-live', 'polite');
      tip.append(element('p', 'title', view.title), element('p', 'summary', view.summary));
      if (view.reasons.length > 0) {
        const reasons = element('ul');
        for (const reason of view.reasons) {
          const item = element('li');
          item.append(element('span', 'reason-title', reason.title));
          if (reason.detail) item.append(element('span', 'reason-detail', reason.detail));
          reasons.append(item);
        }
        tip.append(reasons);
      }
      tip.append(element('p', 'advice', view.advice));

      const rect = boundingRect(anchor);
      const width = Math.max(220, Math.min(380, win.innerWidth - 16));
      const left = Math.min(Math.max(8, rect.left), Math.max(8, win.innerWidth - width - 8));
      tip.style.width = `${width}px`;
      tip.style.left = `${Math.round(left)}px`;
      tip.style.top = `${Math.round(rect.bottom + 8)}px`;
      root.append(tip);
      const height = boundingRect(tip).height || 180;
      if (rect.bottom + 8 + height > win.innerHeight && rect.top - 8 - height >= 0) {
        tip.style.top = `${Math.round(rect.top - 8 - height)}px`;
      }
      return true;
    }

    /** Removes everything and re-arms the one-time bubble (after an SPA navigation). */
    function reset() {
      hideLinkTip();
      hideBubble();
      hide();
      bubbleShown = false;
    }

    return {
      show,
      hide,
      warnField,
      reset,
      showLinkTip,
      hideLinkTip,
      isShown: () => banner !== null,
      isLinkTipShown: () => tip !== null,
      /** The closed shadow root (reachable only from the extension's isolated world). */
      get shadowRoot() {
        return shadow;
      },
    };
  }

  globalThis.ScamSenseBanner = Object.freeze({ create });
})();
