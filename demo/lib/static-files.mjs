/**
 * Safe mapping of request paths to files for the demo server.
 *
 * The request path is attacker-controlled (any local process or web page can send
 * requests to 127.0.0.1), so it is decoded exactly once, every segment is checked, and
 * the final file must stay inside the site directory even after symbolic links are
 * resolved. Hidden files (".git", ".DS_Store") and unknown file types are never served,
 * and directories are never listed.
 */
import { realpath, stat } from 'node:fs/promises';
import path from 'node:path';

/** Content types of the files the demo sites may contain. Anything else is not served. */
export const CONTENT_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
});

const MAX_PATH_LENGTH = 1024;
const MAX_SEGMENTS = 16;
// Control characters, backslashes (Windows separators) and NUL never appear in a demo path.
const FORBIDDEN_CHARS = /[\u0000-\u001f\u007f\\]/;

/**
 * Content type for a file name, or null when the extension is not allowed.
 * @param {string} file
 * @returns {string | null}
 */
export function contentTypeFor(file) {
  const ext = path.extname(file).toLowerCase();
  return Object.hasOwn(CONTENT_TYPES, ext) ? CONTENT_TYPES[ext] : null;
}

/**
 * Splits the request target into its path and drops the query string and fragment.
 * Only origin-form targets ("/path?query") are accepted; absolute-form
 * ("http://host/path") and asterisk-form ("*") targets are rejected.
 * @param {unknown} target req.url
 * @returns {string | null} the raw (still percent-encoded) path
 */
export function requestPath(target) {
  if (typeof target !== 'string' || !target.startsWith('/') || target.startsWith('//')) return null;
  const end = target.search(/[?#]/);
  const rawPath = end === -1 ? target : target.slice(0, end);
  return rawPath.length <= MAX_PATH_LENGTH ? rawPath : null;
}

/**
 * Validates a raw request path and turns it into path segments.
 *
 * @param {string} rawPath percent-encoded path starting with "/"
 * @returns {{ok: true, segments: string[], trailingSlash: boolean}
 *   | {ok: false, status: 400 | 404, reason: string}}
 */
export function parseRequestPath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.startsWith('/') || rawPath.length > MAX_PATH_LENGTH) {
    return { ok: false, status: 400, reason: 'bad_path' };
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return { ok: false, status: 400, reason: 'bad_encoding' };
  }
  if (FORBIDDEN_CHARS.test(decoded)) return { ok: false, status: 400, reason: 'forbidden_character' };
  const segments = decoded.split('/').filter((segment) => segment !== '');
  if (segments.length > MAX_SEGMENTS) return { ok: false, status: 400, reason: 'too_deep' };
  // "." and ".." are rejected outright instead of being normalised away: a demo page
  // never needs them, so their presence means a traversal attempt.
  if (segments.some((segment) => segment === '.' || segment === '..')) {
    return { ok: false, status: 400, reason: 'traversal' };
  }
  if (segments.some((segment) => segment.startsWith('.'))) return { ok: false, status: 404, reason: 'hidden_file' };
  return { ok: true, segments, trailingSlash: decoded.endsWith('/') };
}

/** True when `candidate` is `root` itself or inside it (both absolute, normalised). */
export function isInside(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

/**
 * Resolves a request path to a readable file inside `root`.
 *
 * Directories are served only through their index.html; a directory requested without
 * a trailing slash is redirected so that relative links keep working.
 *
 * @param {string} root absolute path of the site directory
 * @param {string} rawPath percent-encoded request path
 * @returns {Promise<{ok: true, file: string, contentType: string, size: number}
 *   | {ok: false, status: 301, location: string}
 *   | {ok: false, status: 400 | 404, reason: string}>}
 */
export async function resolveStaticFile(root, rawPath) {
  const parsed = parseRequestPath(rawPath);
  if (!parsed.ok) return parsed;
  const realRoot = await realpath(root);
  const candidate = path.join(realRoot, ...parsed.segments);
  if (!isInside(realRoot, candidate)) return { ok: false, status: 400, reason: 'traversal' };

  let file;
  let info;
  try {
    // realpath resolves symbolic links: a link pointing outside the site is refused.
    file = await realpath(candidate);
    if (!isInside(realRoot, file)) return { ok: false, status: 404, reason: 'outside_root' };
    info = await stat(file);
    if (info.isDirectory()) {
      if (!parsed.trailingSlash && parsed.segments.length > 0) {
        // Rebuilt from the validated segments, so the Location header can never be a
        // protocol-relative ("//host") or otherwise surprising URL.
        return { ok: false, status: 301, location: `/${parsed.segments.map(encodeURIComponent).join('/')}/` };
      }
      file = await realpath(path.join(file, 'index.html'));
      if (!isInside(realRoot, file)) return { ok: false, status: 404, reason: 'outside_root' };
      info = await stat(file);
    }
  } catch {
    return { ok: false, status: 404, reason: 'not_found' };
  }
  if (!info.isFile()) return { ok: false, status: 404, reason: 'not_a_file' };
  const contentType = contentTypeFor(file);
  if (contentType === null) return { ok: false, status: 404, reason: 'type_not_served' };
  return { ok: true, file, contentType, size: info.size };
}
