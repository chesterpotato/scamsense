/**
 * Turns text typed by the user (manual check in the popup, allowlist entry on the
 * options page) into an absolute http(s) URL. Input without a scheme is treated as a
 * host name ("example.com/path" -> "https://example.com/path"); any other scheme
 * (javascript:, data:, file:, chrome:, …) is refused.
 */
import { MAX_CHECK_INPUT_LENGTH } from '../shared/protocol.js';

const SCHEME_PATTERN = /^([a-z][a-z0-9+.-]*):/i;

/**
 * @param {unknown} input
 * @returns {{ok: true, url: string} | {ok: false, error: string}}
 */
export function parseUserUrl(input) {
  if (typeof input !== 'string' || input.trim() === '') return { ok: false, error: '請輸入網址或網域。' };
  if (input.length > MAX_CHECK_INPUT_LENGTH) {
    return { ok: false, error: `輸入內容太長（上限 ${MAX_CHECK_INPUT_LENGTH.toLocaleString('zh-TW')} 個字元）。` };
  }
  const text = input.trim();
  if (/[\s\u0000-\u001f\u007f-\u009f]/.test(text)) return { ok: false, error: '網址中不可包含空白或控制字元。' };
  const scheme = SCHEME_PATTERN.exec(text);
  const isHttp = scheme !== null && /^https?$/i.test(scheme[1]);
  // "example.com:8080" also matches the scheme pattern; a digit after the colon means
  // host:port rather than a scheme.
  const isHostPort = scheme !== null && /^\d/.test(text.slice(scheme[0].length));
  if (scheme && !isHttp && !isHostPort) return { ok: false, error: '只能檢查 http:// 或 https:// 網址。' };
  let url;
  try {
    url = new URL(isHttp ? text : `https://${text}`);
  } catch {
    return { ok: false, error: '網址格式不正確。' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return { ok: false, error: '只能檢查 http:// 或 https:// 網址。' };
  return { ok: true, url: url.href };
}
