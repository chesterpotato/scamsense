/**
 * Small type guards used wherever data crosses a trust boundary into the service worker
 * (messages, storage, network responses).
 */

const DOMAIN_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{1,63}$/;

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * True for an ASCII, lower-case domain name with at least two labels (punycode allowed).
 * @param {unknown} value
 * @returns {value is string}
 */
export function isAsciiDomain(value) {
  return typeof value === 'string' && DOMAIN_PATTERN.test(value);
}

/**
 * @param {unknown} value
 * @returns {value is number}
 */
export function isTabId(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

/**
 * Returns `value` cut to `max` characters, or '' when it is not a string.
 * @param {unknown} value
 * @param {number} max
 * @returns {string}
 */
export function clampString(value, max) {
  return typeof value === 'string' ? value.slice(0, max) : '';
}

/**
 * Returns a non-negative integer no larger than `max`, or 0 for anything else.
 * @param {unknown} value
 * @param {number} [max]
 * @returns {number}
 */
export function clampCount(value, max = 1_000_000_000) {
  return Number.isFinite(value) && value > 0 ? Math.min(Math.floor(value), max) : 0;
}

/**
 * The URL without its fragment, or '' when it cannot be parsed.
 * @param {unknown} value
 * @returns {string}
 */
export function withoutHash(value) {
  if (typeof value !== 'string') return '';
  try {
    const url = new URL(value);
    url.hash = '';
    return url.href;
  } catch {
    return '';
  }
}

/**
 * True for an absolute http: or https: URL.
 * @param {unknown} value
 * @returns {value is string}
 */
export function isHttpUrl(value) {
  if (typeof value !== 'string') return false;
  try {
    const { protocol } = new URL(value);
    return protocol === 'http:' || protocol === 'https:';
  } catch {
    return false;
  }
}
