/**
 * Local copy of the 165 anti-fraud blocklist in the hashed format of design spec §6.1:
 * base64 of a big-endian uint32 array holding the first 4 bytes of
 * SHA-256(utf8(registrableDomain)) for every listed domain, sorted ascending and unique.
 * Lookups hash the visited registrable domain locally and binary-search the array, so
 * this check sends nothing about the user's browsing to any server.
 */
import { requestJson } from './http.js';
import { clampCount, clampString, isPlainObject } from './validate.js';

export const BLOCKLIST_FORMAT = 'sha256-prefix32-sorted-base64';
const DATA_KEY = 'blocklist';
const META_KEY = 'blocklistMeta';
const MAX_PREFIXES = 1_000_000;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const SYNC_TIMEOUT_MS = 15_000;
const BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;
const ETAG_PATTERN = /^[\x21-\x7e]{1,200}$/;

/**
 * Decodes and validates the base64 prefix array.
 * @param {unknown} base64
 * @returns {Uint32Array}
 * @throws {Error} when the encoding is invalid, too large, or not strictly ascending
 */
export function decodePrefixes(base64) {
  if (typeof base64 !== 'string' || base64.length % 4 !== 0 || !BASE64_PATTERN.test(base64)) {
    throw new Error('blocklist: invalid base64');
  }
  if (base64.length > Math.ceil((MAX_PREFIXES * 4) / 3) + 4) throw new Error('blocklist: too large');
  const binary = atob(base64);
  if (binary.length % 4 !== 0) throw new Error('blocklist: length is not a multiple of 4 bytes');
  const prefixes = new Uint32Array(binary.length / 4);
  for (let i = 0; i < prefixes.length; i++) {
    const offset = i * 4;
    const value = ((binary.charCodeAt(offset) << 24)
      | (binary.charCodeAt(offset + 1) << 16)
      | (binary.charCodeAt(offset + 2) << 8)
      | binary.charCodeAt(offset + 3)) >>> 0;
    if (i > 0 && value <= prefixes[i - 1]) throw new Error('blocklist: prefixes are not sorted and unique');
    prefixes[i] = value;
  }
  return prefixes;
}

/**
 * Binary search in a sorted Uint32Array.
 * @param {Uint32Array} prefixes
 * @param {number} value
 * @returns {boolean}
 */
export function containsPrefix(prefixes, value) {
  let low = 0;
  let high = prefixes.length - 1;
  while (low <= high) {
    const mid = (low + high) >>> 1;
    const current = prefixes[mid];
    if (current === value) return true;
    if (current < value) low = mid + 1;
    else high = mid - 1;
  }
  return false;
}

/**
 * First 4 bytes of SHA-256(utf8(domain)) as an unsigned big-endian integer.
 * @param {string} domain ASCII lower-case registrable domain
 * @param {SubtleCrypto} subtle
 * @returns {Promise<number>}
 */
export async function domainPrefix(domain, subtle) {
  const digest = await subtle.digest('SHA-256', new TextEncoder().encode(domain));
  return new DataView(digest).getUint32(0, false);
}

function sanitizeSources(sources) {
  if (!Array.isArray(sources)) return [];
  return sources.slice(0, 10).filter(isPlainObject).map((source) => ({
    key: clampString(source.key, 64),
    name: clampString(source.name, 100),
    count: clampCount(source.count),
  }));
}

function parsePayload(json) {
  if (!isPlainObject(json) || json.format !== BLOCKLIST_FORMAT) {
    throw new Error('blocklist: unsupported format');
  }
  const prefixes = decodePrefixes(json.prefixes);
  if (json.count !== undefined && json.count !== prefixes.length) {
    throw new Error('blocklist: count does not match the prefix array');
  }
  return {
    prefixes,
    base64: json.prefixes,
    meta: {
      version: clampString(json.version, 64),
      updatedAt: clampString(json.updated_at, 64),
      count: prefixes.length,
      sources: sanitizeSources(json.sources),
    },
  };
}

/**
 * @param {object} deps
 * @param {chrome.storage.StorageArea} deps.storage chrome.storage.local
 * @param {typeof fetch} deps.fetch
 * @param {SubtleCrypto} deps.subtle
 * @param {() => number} deps.now
 * @param {number} [deps.timeoutMs]
 */
export function createBlocklist({ storage, fetch: fetchFn, subtle, now, timeoutMs = SYNC_TIMEOUT_MS }) {
  let prefixes = new Uint32Array(0);
  let meta = null;

  function reset() {
    prefixes = new Uint32Array(0);
    meta = null;
  }

  return {
    /** Restores the list saved by the last successful sync; corrupt data is discarded. */
    async load() {
      const stored = await storage.get([DATA_KEY, META_KEY]);
      if (stored?.[DATA_KEY] === undefined) return;
      try {
        const storedMeta = stored[META_KEY];
        if (!isPlainObject(storedMeta)) throw new Error('blocklist: missing metadata');
        prefixes = decodePrefixes(stored[DATA_KEY]);
        meta = {
          version: clampString(storedMeta.version, 64),
          updatedAt: clampString(storedMeta.updatedAt, 64),
          count: prefixes.length,
          sources: sanitizeSources(storedMeta.sources),
          etag: typeof storedMeta.etag === 'string' && ETAG_PATTERN.test(storedMeta.etag) ? storedMeta.etag : null,
          fetchedAt: clampCount(storedMeta.fetchedAt, Number.MAX_SAFE_INTEGER),
        };
      } catch {
        reset();
        await storage.remove([DATA_KEY, META_KEY]);
      }
    },

    /**
     * True when the registrable domain's hash prefix is listed. A 32-bit prefix can
     * collide (about 1 in 43,000 for a 100,000-entry list), so callers confirm hits
     * with the backend whenever it is reachable.
     * @param {string} domain
     * @returns {Promise<boolean>}
     */
    async has(domain) {
      if (prefixes.length === 0 || typeof domain !== 'string' || domain === '') return false;
      return containsPrefix(prefixes, await domainPrefix(domain, subtle));
    },

    /**
     * Downloads the list from `{backendUrl}/api/v1/blocklist` using If-None-Match.
     * @param {string} backendUrl validated base URL
     * @returns {Promise<{status: 'updated' | 'not_modified', count: number}>}
     * @throws {Error | import('./http.js').HttpError} on network or format errors
     */
    async sync(backendUrl) {
      const headers = { Accept: 'application/json' };
      if (meta?.etag) headers['If-None-Match'] = meta.etag;
      const response = await requestJson(fetchFn, `${backendUrl}/api/v1/blocklist`, {
        headers,
        timeoutMs,
        maxBytes: MAX_RESPONSE_BYTES,
        allowNotModified: true,
      });
      if (response.status === 304) {
        if (!meta) throw new Error('blocklist: 304 without a local copy');
        meta = { ...meta, fetchedAt: now() };
        await storage.set({ [META_KEY]: meta });
        return { status: 'not_modified', count: prefixes.length };
      }
      const payload = parsePayload(response.json);
      const etag = response.headers.get('etag');
      prefixes = payload.prefixes;
      meta = { ...payload.meta, etag: etag && ETAG_PATTERN.test(etag) ? etag : null, fetchedAt: now() };
      await storage.set({ [DATA_KEY]: payload.base64, [META_KEY]: meta });
      return { status: 'updated', count: prefixes.length };
    },

    /** Metadata for the options page. */
    status() {
      return meta
        ? { count: meta.count, version: meta.version, updatedAt: meta.updatedAt, fetchedAt: meta.fetchedAt, sources: meta.sources }
        : { count: 0, version: '', updatedAt: '', fetchedAt: 0, sources: [] };
    },

    async clear() {
      reset();
      await storage.remove([DATA_KEY, META_KEY]);
    },
  };
}
