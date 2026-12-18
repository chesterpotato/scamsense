/**
 * Text normalisation and keyword matching (design spec §2.1, §4.2).
 *
 * Page text is normalised once (NFKC, lower-case, invisible format characters
 * removed so that "保\u200b證獲利" still matches, whitespace collapsed). ASCII
 * keywords then match on word boundaries of the normalised text, where a boundary
 * is the start/end of the text or any character outside [a-z0-9] ("line" matches
 * "LINE官方" but not "online"); keywords containing non-ASCII characters match as
 * substrings of the compact text (normalised text without whitespace), so that
 * "保證 獲利" and "保證獲利" are the same phrase.
 */

/**
 * Invisible characters: format characters (zero-width joiner/space, BOM, soft hyphen,
 * bidi controls) plus every other default-ignorable code point (combining grapheme
 * joiner, variation selectors, Hangul fillers) and the blank Braille pattern, which a
 * page can interleave with text to break keyword matching.
 */
const FORMAT_CHARS = /[\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]/gu;
const WHITESPACE_RUN = /\s+/g;
const ASCII_ONLY = /^[\x00-\x7f]*$/;

/**
 * NFKC, lower-case, format characters removed, whitespace collapsed to single spaces.
 * @param {unknown} text
 * @returns {string}  '' for non-strings
 */
export function normalizeText(text) {
  if (typeof text !== 'string' || text === '') return '';
  return text.replace(FORMAT_CHARS, '').normalize('NFKC').toLowerCase().replace(WHITESPACE_RUN, ' ').trim();
}

/**
 * normalizeText() with all whitespace removed.
 * @param {unknown} text
 * @returns {string}
 */
export function compactText(text) {
  return normalizeText(text).replaceAll(' ', '');
}

/** Compact form of an already normalised string. */
export function compactNormalized(normalized) {
  return normalized.replaceAll(' ', '');
}

function isAsciiAlnum(code) {
  return (code >= 0x61 && code <= 0x7a) || (code >= 0x30 && code <= 0x39);
}

function prepareKeyword(keyword) {
  const normalized = normalizeText(keyword);
  if (normalized === '') return null;
  if (!ASCII_ONLY.test(normalized)) return { needle: compactNormalized(normalized), ascii: false };
  return {
    needle: normalized,
    ascii: true,
    // Like \b: a boundary is only required next to an alphanumeric edge of the keyword.
    boundedStart: isAsciiAlnum(normalized.charCodeAt(0)),
    boundedEnd: isAsciiAlnum(normalized.charCodeAt(normalized.length - 1)),
  };
}

function boundaryOk(text, start, keyword) {
  if (keyword.boundedStart && start > 0 && isAsciiAlnum(text.charCodeAt(start - 1))) return false;
  const end = start + keyword.needle.length;
  return !(keyword.boundedEnd && end < text.length && isAsciiAlnum(text.charCodeAt(end)));
}

/**
 * True when `keyword` occurs in the text (see module comment for the rules).
 * `norm` and `compact` must come from normalizeText() / compactText() of the same text.
 * @param {string} norm
 * @param {string} compact
 * @param {string} keyword
 * @returns {boolean}
 */
export function containsKeyword(norm, compact, keyword) {
  const prepared = prepareKeyword(keyword);
  if (prepared === null) return false;
  if (!prepared.ascii) return typeof compact === 'string' && compact.includes(prepared.needle);
  if (typeof norm !== 'string') return false;
  for (let at = norm.indexOf(prepared.needle); at !== -1; at = norm.indexOf(prepared.needle, at + 1)) {
    if (boundaryOk(norm, at, prepared)) return true;
  }
  return false;
}

function buildGroup(entries) {
  const firstChars = new Uint8Array(0x10000);
  const buckets = new Map();
  for (const entry of entries) {
    const first = entry.keyword.needle.charCodeAt(0);
    firstChars[first] = 1;
    if (!buckets.has(first)) buckets.set(first, []);
    buckets.get(first).push(entry);
  }
  return { firstChars, buckets, size: entries.length };
}

function scan(text, group, found, result, ascii) {
  if (group.size === 0 || typeof text !== 'string') return;
  const { firstChars, buckets } = group;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (firstChars[code] === 0) continue;
    for (const entry of buckets.get(code)) {
      if (found[entry.index] === 1 || !text.startsWith(entry.keyword.needle, i)) continue;
      if (ascii && !boundaryOk(text, i, entry.keyword)) continue;
      found[entry.index] = 1;
      result.push(entry.index);
    }
  }
}

/**
 * @typedef {object} KeywordMatcher
 * @property {number} size  number of usable keywords
 * @property {(norm: string, compact: string) => number[]} findAll
 *   indices (into the original keyword list, ascending) of all keywords found
 */

/**
 * Compiles a keyword list once for repeated matching. Each text is scanned once
 * per group (ASCII / non-ASCII) with a first-character table, so the cost grows
 * with the text length rather than with the number of keywords.
 * @param {string[]} keywords
 * @returns {KeywordMatcher}
 */
export function createKeywordMatcher(keywords) {
  const ascii = [];
  const other = [];
  const list = Array.isArray(keywords) ? keywords : [];
  list.forEach((raw, index) => {
    const keyword = prepareKeyword(raw);
    if (keyword !== null) (keyword.ascii ? ascii : other).push({ index, keyword });
  });
  const asciiGroup = buildGroup(ascii);
  const otherGroup = buildGroup(other);
  return Object.freeze({
    size: ascii.length + other.length,
    findAll(norm, compact) {
      const found = new Uint8Array(list.length);
      const result = [];
      scan(norm, asciiGroup, found, result, true);
      scan(compact, otherGroup, found, result, false);
      return result.sort((x, y) => x - y);
    },
  });
}
