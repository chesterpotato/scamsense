/**
 * Least-recently-used cache with per-entry expiry, persisted to a chrome.storage area.
 * Used for the high-risk verdict cache (24 h, 1,000 entries) and the reputation cache
 * (12 h). The MV3 worker can be killed at any time, so every write is persisted
 * immediately (serialised through a promise chain to keep writes in order).
 */

/**
 * @template V
 * @param {object} options
 * @param {chrome.storage.StorageArea} options.storage
 * @param {string} options.key storage key holding the serialised entries
 * @param {number} options.maxEntries
 * @param {number} options.ttlMs
 * @param {() => number} options.now
 * @param {(value: unknown) => V | null} [options.revive] validates a stored value;
 *   returning null drops the entry (storage content is not trusted blindly)
 */
export function createPersistentCache({ storage, key, maxEntries, ttlMs, now, revive = (v) => v }) {
  /** @type {Map<string, {value: V, storedAt: number}>} */
  const entries = new Map();
  let writes = Promise.resolve();

  const isFresh = (entry) => now() - entry.storedAt < ttlMs;

  function serialise() {
    const out = [];
    for (const [entryKey, entry] of entries) {
      if (isFresh(entry)) out.push([entryKey, { value: entry.value, storedAt: entry.storedAt }]);
    }
    return out;
  }

  function persist() {
    writes = writes
      .then(() => storage.set({ [key]: serialise() }))
      .catch(() => {});
    return writes;
  }

  function evictOverflow() {
    while (entries.size > maxEntries) entries.delete(entries.keys().next().value);
  }

  return {
    /** Restores entries from storage, dropping malformed and expired ones. */
    async load() {
      const stored = (await storage.get(key))?.[key];
      entries.clear();
      if (!Array.isArray(stored)) return;
      for (const item of stored) {
        if (!Array.isArray(item) || typeof item[0] !== 'string') continue;
        const entry = item[1];
        if (entry === null || typeof entry !== 'object' || !Number.isFinite(entry.storedAt)) continue;
        if (entry.storedAt > now() || !isFresh(entry)) continue;
        const value = revive(entry.value);
        if (value !== null && value !== undefined) entries.set(item[0], { value, storedAt: entry.storedAt });
      }
      evictOverflow();
    },

    /**
     * Returns the fresh value for `entryKey` and marks it most recently used.
     * @param {string} entryKey
     * @returns {V | undefined}
     */
    get(entryKey) {
      const entry = entries.get(entryKey);
      if (!entry) return undefined;
      entries.delete(entryKey);
      if (!isFresh(entry)) {
        persist();
        return undefined;
      }
      entries.set(entryKey, entry);
      return entry.value;
    },

    /**
     * Stores `value`, evicting the least recently used entries beyond maxEntries.
     * @param {string} entryKey
     * @param {V} value
     * @returns {Promise<void>} resolves when persisted
     */
    set(entryKey, value) {
      entries.delete(entryKey);
      entries.set(entryKey, { value, storedAt: now() });
      evictOverflow();
      return persist();
    },

    /** @param {string} entryKey */
    delete(entryKey) {
      return entries.delete(entryKey) ? persist() : writes;
    },

    clear() {
      entries.clear();
      return persist();
    },

    get size() {
      return entries.size;
    },
  };
}
