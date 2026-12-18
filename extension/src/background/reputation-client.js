/**
 * Client for the backend reputation endpoint (design spec §6.1):
 * `POST {backendUrl}/api/v1/reputation` with `{"domain": "<registrable domain>"}`.
 *
 * Privacy: only a registrable domain is ever sent, and the caller only asks when local
 * analysis already finds the page suspicious (engine.shouldQueryReputation).
 * Robustness: 4 s timeout, response size limit, JSON-only, every response (fresh or
 * cached) passes through the core's sanitizeReputation, results are cached for 12 h,
 * and any failure degrades to local-only analysis with a 60 s back-off so a backend
 * that is down never slows browsing down.
 */
import { HttpError, requestJson } from './http.js';
import { createPersistentCache } from './lru-cache.js';
import { isAsciiDomain } from './validate.js';

const CACHE_KEY = 'reputationCache';
const CACHE_TTL_MS = 12 * 60 * 60 * 1000;
const CACHE_MAX_ENTRIES = 500;
const TIMEOUT_MS = 4000;
const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_CACHED_JSON_CHARS = 8 * 1024;
const BACKOFF_MS = 60_000;

/**
 * @typedef {object} ReputationResult
 * @property {object | null} reputation sanitized reputation, or null (local-only analysis)
 * @property {boolean} cached served from the 12 h cache
 * @property {string | null} error why no reputation is available
 */

/**
 * @param {object} deps
 * @param {chrome.storage.StorageArea} deps.storage chrome.storage.local
 * @param {typeof fetch} deps.fetch
 * @param {(json: unknown) => object | null} deps.sanitize core/reputation.js#sanitizeReputation
 * @param {() => number} deps.now
 * @param {number} [deps.timeoutMs]
 */
export function createReputationClient({ storage, fetch: fetchFn, sanitize, now, timeoutMs = TIMEOUT_MS }) {
  const safeSanitize = (json) => {
    try {
      return sanitize(json) ?? null;
    } catch {
      return null;
    }
  };
  // The raw (size-checked) backend JSON is cached and re-sanitized on every read, so
  // sanitizeReputation stays the single gatekeeper even for data restored from storage.
  const cache = createPersistentCache({
    storage,
    key: CACHE_KEY,
    maxEntries: CACHE_MAX_ENTRIES,
    ttlMs: CACHE_TTL_MS,
    now,
    revive: (json) => (safeSanitize(json) ? json : null),
  });
  const inFlight = new Map();
  let backoffUntil = 0;

  async function fetchReputation(domain, backendUrl) {
    try {
      const { json } = await requestJson(fetchFn, `${backendUrl}/api/v1/reputation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ domain }),
        timeoutMs,
        maxBytes: MAX_RESPONSE_BYTES,
      });
      const reputation = safeSanitize(json);
      // The answer must be about the requested domain (or a parent of it) before it may
      // be cached under that domain.
      if (!reputation || !(domain === reputation.domain || domain.endsWith(`.${reputation.domain}`))) {
        return { reputation: null, cached: false, error: 'invalid_response' };
      }
      if (JSON.stringify(json).length <= MAX_CACHED_JSON_CHARS) await cache.set(domain, json);
      return { reputation, cached: false, error: null };
    } catch (error) {
      const kind = error instanceof HttpError ? error.kind : 'network';
      // A 4xx answer concerns this request only; anything else means the service is
      // unhealthy, so stop asking for a while.
      const clientError = kind === 'status' && error.status >= 400 && error.status < 500 && error.status !== 429;
      if (!clientError) backoffUntil = now() + BACKOFF_MS;
      return { reputation: null, cached: false, error: kind };
    }
  }

  /**
   * Cached, sanitized reputation without any network access (or null).
   * @param {string} domain
   * @returns {object | null}
   */
  function peek(domain) {
    const json = cache.get(domain);
    return json === undefined ? null : safeSanitize(json);
  }

  /**
   * Reputation for a registrable domain from the cache or the backend.
   * @param {string} domain ASCII registrable domain
   * @param {string} backendUrl validated backend base URL
   * @returns {Promise<ReputationResult>}
   */
  async function lookup(domain, backendUrl) {
    if (!isAsciiDomain(domain)) return { reputation: null, cached: false, error: 'invalid_domain' };
    const cached = peek(domain);
    if (cached) return { reputation: cached, cached: true, error: null };
    if (now() < backoffUntil) return { reputation: null, cached: false, error: 'backoff' };
    const key = `${backendUrl}\n${domain}`;
    let pending = inFlight.get(key);
    if (!pending) {
      pending = fetchReputation(domain, backendUrl).finally(() => inFlight.delete(key));
      inFlight.set(key, pending);
    }
    return pending;
  }

  return { load: () => cache.load(), lookup, peek, clear: () => cache.clear() };
}
