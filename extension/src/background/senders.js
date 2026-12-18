/**
 * Classifies the sender of a runtime message (design spec §5.2) using only fields the
 * browser fills in (sender.id, sender.url, sender.tab, sender.frameId) — never anything
 * from the message body.
 */
import { PAGES } from '../shared/protocol.js';
import { isTabId } from './validate.js';

/**
 * @typedef {'popup'|'warning'|'options'|'extension'|'content'|'content_frame'|'foreign'|'unknown'} SenderKind
 */

/**
 * @param {chrome.runtime.MessageSender | undefined} sender
 * @param {string} runtimeId chrome.runtime.id
 * @param {string} extensionBaseUrl chrome.runtime.getURL('') ("chrome-extension://<id>/")
 * @returns {SenderKind}
 */
export function classifySender(sender, runtimeId, extensionBaseUrl) {
  if (!sender || typeof sender !== 'object' || sender.id !== runtimeId) return 'foreign';
  const url = typeof sender.url === 'string' ? sender.url : '';
  if (url.startsWith(extensionBaseUrl)) {
    const path = url.slice(extensionBaseUrl.length).split(/[?#]/, 1)[0];
    if (path === PAGES.POPUP) return 'popup';
    if (path === PAGES.OPTIONS) return 'options';
    // The warning page always lives in a tab: it needs sender.tab for its token checks.
    if (path === PAGES.WARNING && isTabId(sender.tab?.id)) return 'warning';
    return 'extension';
  }
  if (isTabId(sender.tab?.id) && senderPageUrl(sender) !== null) {
    return sender.frameId === 0 ? 'content' : 'content_frame';
  }
  return 'unknown';
}

/**
 * The page URL a content script stands for: its http(s) URL, or for blob: and
 * about:blank documents the http(s) origin the browser reports for them (EXT-03).
 * Never a URL taken from the message itself.
 * @returns {string|null}
 */
export function senderPageUrl(sender) {
  const url = typeof sender?.url === 'string' ? sender.url : '';
  if (/^https?:\/\//i.test(url)) return url;
  const origin = typeof sender?.origin === 'string' ? sender.origin : '';
  if (/^(?:blob|about):/i.test(url) && /^https?:\/\/[^/]+$/i.test(origin)) return `${origin}/`;
  return null;
}
