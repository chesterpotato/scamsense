/**
 * Small type guards used wherever data crosses a trust boundary into the service worker
 * (messages, storage, network responses).
 */

import { isIPv4, isIPv6 } from '../core/domain.js';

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
 * True for a domain key or canonical IP host key (`203.0.113.9` or `[2606:4700::1111]`).
 * @param {unknown} value
 * @returns {value is string}
 */
export function isHostKey(value) {
  if (typeof value !== 'string') return false;
  if (isAsciiDomain(value) || isIPv4(value)) return true;
  return value.startsWith('[') && value.endsWith(']') && value === value.toLowerCase() && isIPv6(value);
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
