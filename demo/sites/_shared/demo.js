/*
 * Shared behaviour of every ScamSense demo page (served at /_shared/demo.js).
 *
 * - No form ever sends anything: every submit is cancelled and a notice is shown.
 *   The server's CSP (form-action 'none') blocks submissions even without this script.
 * - Elements marked data-demo-external (mock "LINE group" links, social-login buttons)
 *   never navigate; they only show a notice.
 * - Elements with data-demo-countdown="<seconds>" show a ticking HH:MM:SS countdown,
 *   the kind of pressure timer real scam pages use.
 *
 * Text is only ever set with textContent.
 */
(() => {
  'use strict';

  const FORM_NOTICE = '（示範頁：資料未送出）';
  const LINK_NOTICE = '（示範頁：不會開啟外部連結）';

  function showNotice(container, text) {
    let notice = container.querySelector(':scope > .demo-notice');
    if (!notice) {
      notice = document.createElement('p');
      notice.className = 'demo-notice';
      notice.setAttribute('role', 'status');
      container.append(notice);
    }
    notice.textContent = text;
  }

  document.addEventListener('submit', (event) => {
    event.preventDefault();
    const form = event.target;
    if (form instanceof HTMLFormElement) showNotice(form, FORM_NOTICE);
  }, true);

  document.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target.closest('[data-demo-external]') : null;
    if (!target) return;
    event.preventDefault();
    showNotice(target.closest('form, section, main') || document.body, LINK_NOTICE);
  }, true);

  const pad = (value) => String(value).padStart(2, '0');
  for (const element of document.querySelectorAll('[data-demo-countdown]')) {
    let remaining = Number.parseInt(element.getAttribute('data-demo-countdown'), 10);
    if (!Number.isSafeInteger(remaining) || remaining <= 0) continue;
    const render = () => {
      element.textContent = `${pad(Math.floor(remaining / 3600))}:${pad(Math.floor(remaining / 60) % 60)}:${pad(remaining % 60)}`;
    };
    render();
    const timer = setInterval(() => {
      remaining -= 1;
      render();
      if (remaining <= 0) clearInterval(timer);
    }, 1000);
  }
})();
