/**
 * zh-TW formatting helpers for the extension pages. Pure functions; no DOM access.
 */

const SEVERITIES = Object.freeze({
  critical: Object.freeze({ label: '極高', symbol: '!!' }),
  high: Object.freeze({ label: '高', symbol: '!' }),
  medium: Object.freeze({ label: '中', symbol: '!' }),
  low: Object.freeze({ label: '低', symbol: 'i' }),
  info: Object.freeze({ label: '參考', symbol: 'i' }),
});

/**
 * Formats a number with zh-TW digit grouping ("12,345"); non-numbers become "—".
 * @param {unknown} value
 * @returns {string}
 */
export function formatNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString('zh-TW') : '—';
}

/**
 * Formats a duration in milliseconds, e.g. "3 毫秒".
 * @param {unknown} ms
 * @returns {string}
 */
export function formatMs(ms) {
  const value = typeof ms === 'number' && Number.isFinite(ms) ? Math.max(0, Math.round(ms)) : 0;
  return `${formatNumber(value)} 毫秒`;
}

/**
 * Formats a timestamp (ms or ISO string) as a zh-TW local date and time.
 * @param {number | string} value
 * @returns {string}
 */
export function formatDateTime(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString('zh-TW', { hour12: false });
}

/**
 * Display data for a finding severity: zh-TW label and a short symbol for the icon.
 * @param {string} severity
 * @returns {{key: string, label: string, symbol: string}}
 */
export function severityInfo(severity) {
  const key = Object.hasOwn(SEVERITIES, severity) ? severity : 'info';
  return { key, ...SEVERITIES[key] };
}

/**
 * Host names to show for a verdict: the Unicode form, plus the ASCII (punycode) form
 * when it differs so that homoglyph tricks become visible.
 * @param {{hostname?: string, unicodeHostname?: string}} verdict
 * @returns {{unicode: string, ascii: string, differs: boolean}}
 */
export function hostDisplay(verdict) {
  const ascii = typeof verdict?.hostname === 'string' ? verdict.hostname : '';
  const unicode = typeof verdict?.unicodeHostname === 'string' && verdict.unicodeHostname ? verdict.unicodeHostname : ascii;
  return { unicode, ascii, differs: ascii !== '' && unicode !== ascii };
}

/**
 * Shortens text to `max` characters, ending with "…" when cut.
 * @param {unknown} text
 * @param {number} max
 * @returns {string}
 */
export function truncate(text, max) {
  const value = typeof text === 'string' ? text : '';
  return value.length > max ? `${value.slice(0, Math.max(0, max - 1))}…` : value;
}
