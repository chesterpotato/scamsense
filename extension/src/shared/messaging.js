/**
 * Promise wrapper around chrome.runtime.sendMessage for the extension pages. It never
 * throws: when the service worker is unreachable (extension reloading, worker crash)
 * the caller receives `{ error: 'unreachable' }` and can show a friendly message.
 */

/**
 * Sends `{ type, ...payload }` to the service worker.
 * @param {string} type one of MSG.* (shared/protocol.js)
 * @param {object} [payload]
 * @returns {Promise<object>}
 */
export async function sendMessage(type, payload = {}) {
  try {
    const response = await chrome.runtime.sendMessage({ ...payload, type });
    return response !== null && typeof response === 'object' ? response : { error: 'no_response' };
  } catch {
    return { error: 'unreachable' };
  }
}

const ERROR_TEXT = Object.freeze({
  unreachable: '無法連線到 ScamSense 背景服務，請稍後再試或重新載入擴充功能。',
  no_response: 'ScamSense 背景服務沒有回應，請稍後再試。',
  forbidden: '此操作不被允許。',
  not_ready: 'ScamSense 尚未準備好，請稍後再試。',
  invalid_message: '要求格式不正確。',
});

/**
 * zh-TW text for an error response; prefers the worker's own `message` when present.
 * @param {{error?: string, message?: string}} response
 * @returns {string}
 */
export function errorText(response) {
  if (typeof response?.message === 'string' && response.message) return response.message;
  return ERROR_TEXT[response?.error] ?? '發生未預期的錯誤，請稍後再試。';
}
