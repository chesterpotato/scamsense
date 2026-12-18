/**
 * Latest verdict per tab, held in memory and mirrored to chrome.storage.session so the
 * popup still finds it after the service worker has been restarted. Entries are removed
 * when the tab navigates to another document or closes.
 */
import { isHttpUrl, isPlainObject } from './validate.js';

const PREFIX = 'tab:';

/**
 * @typedef {object} TabEntry
 * @property {string} url the browser-reported URL that was analysed
 * @property {object} verdict compact verdict (verdicts.js#slimVerdict)
 * @property {string | null} documentId
 * @property {number} at analysis time (ms)
 */

/**
 * @param {object} deps
 * @param {chrome.storage.StorageArea} deps.session chrome.storage.session
 */
export function createTabStore({ session }) {
  /** @type {Map<number, TabEntry>} */
  const memory = new Map();

  return {
    /**
     * @param {number} tabId
     * @param {TabEntry} entry
     */
    async set(tabId, entry) {
      memory.set(tabId, entry);
      await session.set({ [PREFIX + tabId]: entry });
    },

    /**
     * @param {number} tabId
     * @returns {Promise<TabEntry | null>}
     */
    async get(tabId) {
      if (memory.has(tabId)) return memory.get(tabId);
      const stored = (await session.get(PREFIX + tabId))?.[PREFIX + tabId];
      if (!isPlainObject(stored) || !isHttpUrl(stored.url) || !isPlainObject(stored.verdict)) return null;
      memory.set(tabId, stored);
      return stored;
    },

    /** @param {number} tabId */
    async delete(tabId) {
      memory.delete(tabId);
      await session.remove(PREFIX + tabId);
    },

    /**
     * Removes every entry and returns the tab ids that had one.
     * @returns {Promise<number[]>}
     */
    async clear() {
      const stored = await session.get(null);
      const keys = Object.keys(stored ?? {}).filter((key) => key.startsWith(PREFIX));
      const ids = new Set([...memory.keys(), ...keys.map((key) => Number(key.slice(PREFIX.length)))]);
      memory.clear();
      if (keys.length > 0) await session.remove(keys);
      return [...ids].filter(Number.isSafeInteger);
    },
  };
}
