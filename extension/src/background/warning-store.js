/**
 * Handoff of a blocked page to the warning page (design spec §5.3.4). The warning page
 * URL carries only a random 128-bit token (`warning.html#<token>`); the URL and verdict
 * stay in chrome.storage.session under `warn:<token>`, which content scripts cannot
 * read. Entries expire after one hour and are deleted once used by "仍要前往" or
 * "離開此網站".
 */
import { WARNING_TOKEN_PATTERN } from '../shared/protocol.js';
import { isPlainObject } from './validate.js';

const PREFIX = 'warn:';
export const WARNING_TTL_MS = 60 * 60 * 1000;

/**
 * @typedef {object} WarningEntry
 * @property {string} url the original (blocked) URL
 * @property {string} domain registrable domain that "仍要前往" will trust
 * @property {boolean} sharedHost the page is on a shared host: "仍要前往" trusts only the page
 * @property {object} verdict compact verdict
 * @property {number} tabId tab the warning was shown in
 * @property {boolean} cached decided by the onBeforeNavigate fast path
 * @property {'analysis' | 'verdict_cache' | 'blocklist'} source
 * @property {number} elapsedMs detection latency
 * @property {number} expiresAt
 */

/**
 * @param {object} deps
 * @param {chrome.storage.StorageArea} deps.session chrome.storage.session
 * @param {Crypto} deps.crypto provides getRandomValues
 * @param {() => number} deps.now
 */
export function createWarningStore({ session, crypto, now }) {
  const consumed = new Set();

  function newToken() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  }

  async function sweep() {
    const stored = await session.get(null);
    const expired = Object.entries(stored ?? {})
      .filter(([key, entry]) => key.startsWith(PREFIX) && !(isPlainObject(entry) && entry.expiresAt > now()))
      .map(([key]) => key);
    if (expired.length > 0) await session.remove(expired);
  }

  async function get(token) {
    if (typeof token !== 'string' || !WARNING_TOKEN_PATTERN.test(token) || consumed.has(token)) return null;
    const entry = (await session.get(PREFIX + token))?.[PREFIX + token];
    if (!isPlainObject(entry)) return null;
    if (!(entry.expiresAt > now())) {
      await session.remove(PREFIX + token);
      return null;
    }
    return entry;
  }

  return {
    /**
     * Stores a warning and returns its token.
     * @param {Omit<WarningEntry, 'expiresAt'>} entry
     * @returns {Promise<string>}
     */
    async create(entry) {
      await sweep();
      const token = newToken();
      await session.set({ [PREFIX + token]: { ...entry, createdAt: now(), expiresAt: now() + WARNING_TTL_MS } });
      return token;
    },

    /**
     * The live entry for `token`, or null when unknown, used or expired.
     * @param {string} token
     * @returns {Promise<WarningEntry | null>}
     */
    get,

    /**
     * Returns the entry and deletes it; a token can be consumed only once.
     * @param {string} token
     * @returns {Promise<WarningEntry | null>}
     */
    async consume(token) {
      const entry = await get(token);
      if (!entry || consumed.has(token)) return null;
      consumed.add(token);
      await session.remove(PREFIX + token);
      return entry;
    },

    sweep,
  };
}
