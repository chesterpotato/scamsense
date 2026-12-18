/**
 * JSON-over-HTTP helper for calls to the ScamSense backend. Every request has a hard
 * timeout (AbortController), never sends cookies, never follows redirects, and the
 * response must be JSON within a byte budget, so a slow, broken or hostile server can
 * neither hang the service worker nor exhaust its memory.
 */

export class HttpError extends Error {
  /**
   * @param {'timeout'|'network'|'status'|'content_type'|'too_large'|'json'} kind
   * @param {number} [status]
   */
  constructor(kind, status = 0) {
    super(status ? `${kind} (${status})` : kind);
    this.name = 'HttpError';
    this.kind = kind;
    this.status = status;
  }
}

async function readTextLimited(response, maxBytes) {
  const reader = response.body?.getReader?.();
  if (!reader) {
    const text = await response.text();
    if (text.length > maxBytes) throw new HttpError('too_large');
    return text;
  }
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      reader.cancel().catch(() => {});
      throw new HttpError('too_large');
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new HttpError('json');
  }
}

/**
 * Performs a request and parses a JSON response.
 * @param {typeof fetch} fetchFn
 * @param {string} url
 * @param {object} options
 * @param {string} [options.method]
 * @param {Record<string, string>} [options.headers]
 * @param {string} [options.body]
 * @param {number} options.timeoutMs whole-request budget, including the body download
 * @param {number} options.maxBytes maximum response body size
 * @param {boolean} [options.allowNotModified] treat 304 as success (json = null)
 * @returns {Promise<{status: number, headers: Headers, json: unknown}>}
 * @throws {HttpError}
 */
export async function requestJson(fetchFn, url, { method = 'GET', headers = {}, body, timeoutMs, maxBytes, allowNotModified = false }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let response;
    try {
      response = await fetchFn(url, {
        method,
        headers,
        body,
        signal: controller.signal,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
      });
    } catch {
      throw new HttpError(controller.signal.aborted ? 'timeout' : 'network');
    }
    if (allowNotModified && response.status === 304) {
      return { status: 304, headers: response.headers, json: null };
    }
    if (!response.ok) throw new HttpError('status', response.status);
    const contentType = response.headers.get('content-type') ?? '';
    if (!/^application\/json\s*(;|$)/i.test(contentType.trim())) throw new HttpError('content_type');
    const declaredLength = Number(response.headers.get('content-length'));
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) throw new HttpError('too_large');
    let text;
    try {
      text = await readTextLimited(response, maxBytes);
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(controller.signal.aborted ? 'timeout' : 'network');
    }
    try {
      return { status: response.status, headers: response.headers, json: JSON.parse(text) };
    } catch {
      throw new HttpError('json');
    }
  } finally {
    clearTimeout(timer);
  }
}
