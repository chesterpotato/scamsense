/**
 * Message contract between content scripts, extension pages and the service worker
 * (design spec §5.2). Every message is a plain object `{ type, ...payload }` sent with
 * `chrome.runtime.sendMessage`; the service worker validates the sender per type.
 *
 * Deviation from the spec table (additive only): the options page manages the permanent
 * allowlist, clears caches, reads status and triggers a blocklist sync through the
 * service worker (GET_ALLOWLIST … SYNC_BLOCKLIST below), because only the worker holds
 * the engine (PSL) needed to reduce user input to a registrable domain.
 *
 * CHECK_LINK (also additive) lets the top-frame content script ask for a URL-only verdict
 * of a link the user is hovering, for the link tooltip; it never triggers a backend lookup.
 * CHECK_LINKS does the same for up to MAX_LINKS_PER_REQUEST host root URLs at once, so
 * the content script can underline risky links as soon as a page is shown.
 *
 * Content scripts are classic scripts and cannot import this module; they use the same
 * literal strings ('SS_PAGE_SIGNALS', 'SS_REPORT', 'SS_RESCAN', 'SS_CHECK_LINK',
 * 'SS_CHECK_LINKS'), which
 * tests/unit/extension-static.test.mjs keeps in sync with this file.
 */

export const MSG = Object.freeze({
  PAGE_SIGNALS: 'SS_PAGE_SIGNALS',
  GET_TAB_VERDICT: 'SS_GET_TAB_VERDICT',
  GET_WARNING: 'SS_GET_WARNING',
  PROCEED: 'SS_PROCEED',
  LEAVE: 'SS_LEAVE',
  REPORT: 'SS_REPORT',
  CHECK_URL: 'SS_CHECK_URL',
  CHECK_LINK: 'SS_CHECK_LINK',
  CHECK_LINKS: 'SS_CHECK_LINKS',
  GET_STATS: 'SS_GET_STATS',
  EXPORT_STATS: 'SS_EXPORT_STATS',
  CLEAR_STATS: 'SS_CLEAR_STATS',
  GET_ALLOWLIST: 'SS_GET_ALLOWLIST',
  ALLOWLIST_ADD: 'SS_ALLOWLIST_ADD',
  ALLOWLIST_REMOVE: 'SS_ALLOWLIST_REMOVE',
  CLEAR_CACHES: 'SS_CLEAR_CACHES',
  GET_STATUS: 'SS_GET_STATUS',
  SYNC_BLOCKLIST: 'SS_SYNC_BLOCKLIST',
  /** Service worker -> content script (chrome.tabs.sendMessage) after an SPA navigation. */
  RESCAN: 'SS_RESCAN',
});

export const REPORT_KINDS = Object.freeze(['false_positive', 'missed_scam']);

/** Maximum length of user input for a manual URL / domain check (characters). */
export const MAX_CHECK_INPUT_LENGTH = 2048;

/** Most URLs one SS_CHECK_LINKS message may carry (content.js batches hosts by this size). */
export const MAX_LINKS_PER_REQUEST = 100;

/** Warning-page tokens are 128 random bits, hex encoded. */
export const WARNING_TOKEN_PATTERN = /^[0-9a-f]{32}$/;

/** Extension page paths, relative to the extension root (chrome.runtime.getURL). */
export const PAGES = Object.freeze({
  WARNING: 'src/warning/warning.html',
  POPUP: 'src/popup/popup.html',
  OPTIONS: 'src/options/options.html',
});

/** Where "離開此網站" sends the tab. */
export const LEAVE_URL = 'chrome://newtab/';
