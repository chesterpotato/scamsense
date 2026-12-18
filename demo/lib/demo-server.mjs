/**
 * ScamSense demo server: serves the simulated scam pages and the benign controls in
 * demo/sites/ on 127.0.0.1, choosing the site by the Host header (*.localhost names
 * resolve to 127.0.0.1 in Chrome, so no /etc/hosts change is needed).
 *
 * Security properties (tested in tests/e2e/demo-server.test.mjs):
 * - listens on 127.0.0.1 only; GET and HEAD only;
 * - unknown hosts get a 404 page; nothing from the request is echoed into a response;
 * - request paths are confined to the site directory (static-files.mjs): no traversal,
 *   no hidden files, no symbolic links out of the site, no directory listing;
 * - Content-Type comes from a fixed extension table, with X-Content-Type-Options: nosniff;
 * - a Content-Security-Policy that forbids every request to another origin, inline
 *   scripts and styles, framing and form submission;
 * - one log line per request (method, host, path, status), never the query string.
 */
import http from 'node:http';
import { readFile } from 'node:fs/promises';

import { loadHostMap, normalizeHostHeader } from './host-map.mjs';
import { requestPath, resolveStaticFile } from './static-files.mjs';

/** The server never listens on another interface. */
export const LISTEN_HOST = '127.0.0.1';
export const SHARED_PREFIX = '/_shared/';

/**
 * Same-origin resources only; no connections, frames, plugins or form submissions.
 * `form-action 'none'` backs up the pages' own submit handlers: even with JavaScript
 * disabled, a demo form cannot send anything anywhere.
 */
export const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'none'",
  "media-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
  "manifest-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'none'",
  "base-uri 'none'",
].join('; ');

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy': CONTENT_SECURITY_POLICY,
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
  // Every visit reaches the server and the extension sees fresh pages while they are edited.
  'Cache-Control': 'no-store',
});

const ERROR_PAGES = Object.freeze({
  301: { title: '頁面已移動', text: '請改用以斜線（/）結尾的網址。' },
  400: { title: '要求格式不正確', text: '這個網址的格式不正確。' },
  404: { title: '找不到這個頁面', text: '這個示範網站或頁面不存在。示範頁清單請見 http://demo.localhost/ 入口頁（請加上伺服器的埠號）。' },
  405: { title: '不支援的要求方法', text: '示範伺服器只接受 GET 與 HEAD 要求，表單不會送出任何資料。' },
  500: { title: '伺服器錯誤', text: '示範伺服器發生錯誤。' },
});

/** Fixed status page: static text only, nothing taken from the request. */
function errorPage(status) {
  const { title, text } = ERROR_PAGES[status] ?? ERROR_PAGES[500];
  return `<!doctype html>
<html lang="zh-Hant-TW">
<head><meta charset="utf-8"><title>${status} ${title}</title></head>
<body>
<h1>${status} ${title}</h1>
<p>${text}</p>
<p>ScamSense 課堂示範用模擬網頁：表單不會送出任何資料</p>
</body>
</html>
`;
}

/** Printable, single-line, bounded copy of a request value for the log. */
export function logSafe(value, max = 200) {
  if (typeof value !== 'string' || value === '') return '-';
  const text = value.replace(/[^\x21-\x7e]/g, '?');
  return text.length > max ? `${text.slice(0, max - 1)}~` : text;
}

/**
 * Request handler factory.
 * @param {object} options
 * @param {ReturnType<typeof loadHostMap>} options.hostMap
 * @param {(line: string) => void} options.log
 * @param {() => Date} [options.clock]
 * @returns {(req: http.IncomingMessage, res: http.ServerResponse) => void}
 */
export function createRequestHandler({ hostMap, log, clock = () => new Date() }) {
  function send(req, res, status, body, headers = {}) {
    const buffer = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
    res.writeHead(status, {
      ...SECURITY_HEADERS,
      'Content-Type': 'text/html; charset=utf-8',
      ...headers,
      'Content-Length': buffer.length,
    });
    res.end(req.method === 'HEAD' ? undefined : buffer);
  }

  async function handle(req, res, context) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      send(req, res, 405, errorPage(405), { Allow: 'GET, HEAD' });
      return;
    }
    const host = normalizeHostHeader(req.headers.host);
    const rawPath = requestPath(req.url);
    context.host = host;
    context.path = rawPath;
    if (host === null || rawPath === null) {
      send(req, res, 400, errorPage(400));
      return;
    }
    const site = hostMap.lookup.get(host);
    if (!site) {
      send(req, res, 404, errorPage(404));
      return;
    }
    const shared = rawPath.startsWith(SHARED_PREFIX);
    const root = shared ? hostMap.sharedDir : site.dir;
    const result = await resolveStaticFile(root, shared ? rawPath.slice(SHARED_PREFIX.length - 1) : rawPath);
    if (result.ok) {
      send(req, res, 200, await readFile(result.file), { 'Content-Type': result.contentType });
    } else if (result.status === 301) {
      const location = shared ? `${SHARED_PREFIX.slice(0, -1)}${result.location}` : result.location;
      send(req, res, 301, errorPage(301), { Location: location });
    } else {
      send(req, res, result.status, errorPage(result.status));
    }
  }

  return (req, res) => {
    const context = { host: null, path: null };
    res.on('finish', () => {
      log(`${clock().toISOString()} ${logSafe(req.method, 10)} ${logSafe(context.host ?? undefined)} ${logSafe(context.path ?? undefined)} ${res.statusCode}`);
    });
    handle(req, res, context).catch(() => {
      if (!res.headersSent) send(req, res, 500, errorPage(500));
      else res.destroy();
    });
  };
}

/**
 * Creates (but does not start) the demo HTTP server.
 * @param {object} [options]
 * @param {ReturnType<typeof loadHostMap>} [options.hostMap] defaults to demo/sites/hosts.json
 * @param {(line: string) => void} [options.log] one call per request; defaults to stdout
 */
export function createDemoServer({ hostMap = loadHostMap(), log = (line) => process.stdout.write(`${line}\n`) } = {}) {
  const server = http.createServer(createRequestHandler({ hostMap, log }));
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  // Requests that Node's HTTP parser rejects (control characters in headers, oversized
  // headers, timeouts) never reach the handler; they are answered and logged here.
  server.on('clientError', (error, socket) => {
    if (error.code === 'ECONNRESET' || !socket.writable) {
      socket.destroy();
      return;
    }
    const status = error.code === 'HPE_HEADER_OVERFLOW' ? 431 : error.code === 'ERR_HTTP_REQUEST_TIMEOUT' ? 408 : 400;
    log(`${new Date().toISOString()} - - - ${status}`);
    socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  });
  return server;
}

/**
 * Starts the demo server on 127.0.0.1.
 * @param {object} [options]
 * @param {number} [options.port] 0 picks a free port; defaults to hosts.json#defaultPort (8787)
 * @param {ReturnType<typeof loadHostMap>} [options.hostMap]
 * @param {(line: string) => void} [options.log]
 * @returns {Promise<{server: http.Server, port: number, hostMap: object, url: (host: string, path?: string) => string, close: () => Promise<void>}>}
 */
export async function startDemoServer({ port, hostMap = loadHostMap(), log } = {}) {
  const server = createDemoServer({ hostMap, log });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port ?? hostMap.defaultPort, LISTEN_HOST, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const actualPort = server.address().port;
  return {
    server,
    port: actualPort,
    hostMap,
    url: (host, path = '/') => `http://${host}:${actualPort}${path}`,
    close: () => new Promise((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    }),
  };
}
