/**
 * Domains the user trusts (design spec §5.3.5):
 * - the browser-session trust list, filled by "仍要前往" on the warning page and kept in
 *   chrome.storage.session (cleared when the browser closes);
 * - the permanent allowlist, edited only on the options page (chrome.storage.local).
 * Entries are ASCII registrable domains; anything else read from storage is ignored.
 *
 * Deviation from spec §5.3.5: on shared hosts, where anyone can publish pages
 * (sites.google.com, page.line.me, ...), "仍要前往" trusts only that page (origin + path)
 * instead of the whole registrable domain, so one proceed on a Google Sites page does not
 * silence warnings for every other page on google.com. These page keys are kept in a
 * second session list.
 */
import { isAsciiDomain, isHttpUrl } from './validate.js';

const SESSION_KEY = 'trustedDomains';
const SESSION_PAGES_KEY = 'trustedPages';
const ALLOWLIST_KEY = 'allowlist';
const MAX_SESSION_ENTRIES = 500;
const MAX_SESSION_PAGES = 200;
const MAX_PAGE_KEY_LENGTH = 2048;
export const MAX_ALLOWLIST_ENTRIES = 1000;

function readDomainSet(value, max) {
  return new Set((Array.isArray(value) ? value : []).filter(isAsciiDomain).slice(0, max));
}

/**
 * Key for page-level trust: origin and path, without query string or fragment.
 * @param {unknown} url
 * @returns {string | null} null for non-http(s) URLs and keys longer than 2,048 characters
 */
export function pageKey(url) {
  if (!isHttpUrl(url)) return null;
  const { origin, pathname } = new URL(url);
  const key = origin + pathname;
  return key.length <= MAX_PAGE_KEY_LENGTH ? key : null;
}

function readPageSet(value) {
  const keys = (Array.isArray(value) ? value : []).filter((entry) => typeof entry === 'string' && pageKey(entry) === entry);
  return new Set(keys.slice(0, MAX_SESSION_PAGES));
}

/** Adds `entry` as the most recent member of `set`, dropping the oldest beyond `max`. */
function addRecent(set, entry, max) {
  set.delete(entry);
  set.add(entry);
  while (set.size > max) set.delete(set.values().next().value);
}

/**
 * @param {object} deps
 * @param {chrome.storage.StorageArea} deps.session chrome.storage.session
 * @param {chrome.storage.StorageArea} deps.local chrome.storage.local
 */
export function createTrustStore({ session, local }) {
  let sessionTrusted = new Set();
  let sessionPages = new Set();
  let allowlist = new Set();

  return {
    async load() {
      const [sessionData, localData] = await Promise.all([session.get([SESSION_KEY, SESSION_PAGES_KEY]), local.get(ALLOWLIST_KEY)]);
      sessionTrusted = readDomainSet(sessionData?.[SESSION_KEY], MAX_SESSION_ENTRIES);
      sessionPages = readPageSet(sessionData?.[SESSION_PAGES_KEY]);
      allowlist = readDomainSet(localData?.[ALLOWLIST_KEY], MAX_ALLOWLIST_ENTRIES);
    },

    /** True when the user trusts `domain` for this session or permanently. */
    isTrusted(domain) {
      return sessionTrusted.has(domain) || allowlist.has(domain);
    },

    /** True when the user trusts the page at `url` (origin + path) for this session. */
    isPageTrusted(url) {
      const key = pageKey(url);
      return key !== null && sessionPages.has(key);
    },

    /** True when `domain` is on the permanent allowlist. */
    isAllowlisted(domain) {
      return allowlist.has(domain);
    },

    /**
     * Trusts `domain` until the browser closes.
     * @param {string} domain
     * @returns {Promise<boolean>} false when `domain` is not a valid registrable domain
     */
    async trustForSession(domain) {
      if (!isAsciiDomain(domain)) return false;
      addRecent(sessionTrusted, domain, MAX_SESSION_ENTRIES);
      await session.set({ [SESSION_KEY]: [...sessionTrusted] });
      return true;
    },

    /**
     * Trusts only the page at `url` (origin + path) until the browser closes.
     * @param {string} url
     * @returns {Promise<boolean>} false when `url` is not a usable http(s) URL
     */
    async trustPageForSession(url) {
      const key = pageKey(url);
      if (key === null) return false;
      addRecent(sessionPages, key, MAX_SESSION_PAGES);
      await session.set({ [SESSION_PAGES_KEY]: [...sessionPages] });
      return true;
    },

    /** Sorted copy of the permanent allowlist. */
    allowlistEntries() {
      return [...allowlist].sort();
    },

    /**
     * @param {string} domain
     * @returns {Promise<{ok: true} | {ok: false, error: 'invalid_domain' | 'allowlist_full'}>}
     */
    async addToAllowlist(domain) {
      if (!isAsciiDomain(domain)) return { ok: false, error: 'invalid_domain' };
      if (!allowlist.has(domain) && allowlist.size >= MAX_ALLOWLIST_ENTRIES) {
        return { ok: false, error: 'allowlist_full' };
      }
      allowlist.add(domain);
      await local.set({ [ALLOWLIST_KEY]: [...allowlist] });
      return { ok: true };
    },

    /**
     * @param {string} domain
     * @returns {Promise<boolean>} whether an entry was removed
     */
    async removeFromAllowlist(domain) {
      if (!allowlist.delete(domain)) return false;
      await local.set({ [ALLOWLIST_KEY]: [...allowlist] });
      return true;
    },

    async clearSession() {
      sessionTrusted.clear();
      sessionPages.clear();
      await session.remove([SESSION_KEY, SESSION_PAGES_KEY]);
    },
  };
}
