/**
 * Talks to the ScamSense service worker the way the extension's own pages do: through
 * chrome.runtime.sendMessage from extension pages opened in tabs. The service worker
 * classifies senders by page URL (src/background/senders.js), so
 *   - the "control" tab shows popup.html and may send SS_GET_TAB_VERDICT / SS_CHECK_URL,
 *   - the "options" tab shows options.html and may send SS_GET_STATUS / SS_CLEAR_CACHES.
 * No test hook is added to the extension, and nothing is evaluated in the service worker.
 */
import { randomUUID } from 'node:crypto';

import { VIEWPORT } from './chrome.mjs';

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Polls `probe` until it returns a truthy value. Errors thrown while a page navigates
 * ("Execution context was destroyed") count as "not yet".
 * @template T
 * @param {() => Promise<T>} probe
 * @param {{timeoutMs?: number, intervalMs?: number, what?: string}} [options]
 * @returns {Promise<T>}
 */
export async function waitFor(probe, { timeoutMs = 10_000, intervalMs = 20, what = '條件成立' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  for (;;) {
    try {
      const value = await probe();
      if (value) return value;
    } catch (error) {
      lastError = error;
    }
    if (Date.now() >= deadline) {
      throw new Error(`逾時 ${timeoutMs} 毫秒：等待${what}${lastError ? `（最後錯誤：${lastError.message}）` : ''}`);
    }
    await sleep(intervalMs);
  }
}

/**
 * @param {object} options
 * @param {import('puppeteer-core').Browser} options.browser
 * @param {string} options.extensionId
 * @param {number} options.demoPort port of the demo server (its 127.0.0.1 portal marks tabs)
 */
export async function createDriver({ browser, extensionId, demoPort }) {
  const base = `chrome-extension://${extensionId}/`;
  const pageUrl = (name) => `${base}src/${name}/${name}.html`;

  async function newPage() {
    const page = await browser.newPage();
    await page.setViewport(VIEWPORT);
    return page;
  }

  const control = await newPage();
  await control.goto(pageUrl('popup'));
  const options = await newPage();
  await options.goto(pageUrl('options'));

  const send = (page, message) => page.evaluate((payload) => chrome.runtime.sendMessage(payload), message);

  return {
    base,
    control,
    options,
    newPage,
    popupUrl: pageUrl('popup'),
    optionsUrl: pageUrl('options'),
    warningPrefix: `${pageUrl('warning')}#`,
    warningUrl: (token) => `${pageUrl('warning')}#${token}`,
    isWarningUrl: (url) => typeof url === 'string' && url.startsWith(pageUrl('warning')),

    /** SS_GET_TAB_VERDICT as the popup sends it. */
    tabVerdict: (tabId) => send(control, { type: 'SS_GET_TAB_VERDICT', tabId }),
    /** SS_CHECK_URL (manual check) as the popup sends it. */
    checkUrl: (input) => send(control, { type: 'SS_CHECK_URL', input }),
    status: () => send(options, { type: 'SS_GET_STATUS' }),
    clearCaches: () => send(options, { type: 'SS_CLEAR_CACHES' }),

    /** Badge text and background colour of a tab, read with chrome.action. */
    badge: (tabId) => control.evaluate(async (id) => ({
      text: await chrome.action.getBadgeText({ tabId: id }),
      color: await chrome.action.getBadgeBackgroundColor({ tabId: id }),
      title: await chrome.action.getTitle({ tabId: id }),
    }), tabId),

    /**
     * chrome.tabs id of a puppeteer page. Extension pages only see the URLs of tabs on
     * hosts they have permission for, so the tab first opens the 127.0.0.1 portal with
     * a random marker and is then found with chrome.tabs.query.
     * @param {import('puppeteer-core').Page} page
     */
    async tabIdOf(page) {
      const marker = randomUUID();
      await page.goto(`http://127.0.0.1:${demoPort}/?e2e-tab=${marker}`, { waitUntil: 'domcontentloaded' });
      const tabId = await control.evaluate(async (needle) => {
        const tabs = await chrome.tabs.query({ url: 'http://127.0.0.1/*' });
        return tabs.find((tab) => typeof tab.url === 'string' && tab.url.includes(needle))?.id ?? null;
      }, marker);
      if (!Number.isInteger(tabId)) throw new Error('無法取得分頁編號（chrome.tabs.query 沒有找到標記分頁）');
      return tabId;
    },
  };
}

/** [r, g, b, a] -> "#rrggbb". */
export function hexColor(rgba) {
  if (!Array.isArray(rgba)) return '';
  return `#${rgba.slice(0, 3).map((value) => value.toString(16).padStart(2, '0')).join('')}`;
}
