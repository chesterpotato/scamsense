/**
 * String similarity helpers for brand look-alike detection (design spec §3.1, §4.4).
 *
 * Deviation from spec §4.4 (additive): the skeleton also folds diacritics of
 * characters the confusables map does not cover ("pàypal" -> "paypal"), because
 * accented look-alikes are a common IDN phishing trick. Characters present in the
 * map are always mapped exactly as the map says.
 */

const SURROGATE = /[\ud800-\udfff]/;
const ASCII_ONLY = /^[\x00-\x7f]*$/;
const COMBINING_MARKS = /\p{M}/gu;

function codesOf(text) {
  if (!SURROGATE.test(text)) {
    const codes = new Array(text.length);
    for (let i = 0; i < text.length; i++) codes[i] = text.charCodeAt(i);
    return codes;
  }
  return Array.from(text, (ch) => ch.codePointAt(0));
}

/**
 * Damerau-Levenshtein distance, optimal string alignment variant (adjacent
 * transpositions count as one edit; no substring is edited twice).
 *
 * @param {string} a
 * @param {string} b
 * @param {number} [maxDistance=Infinity]  stop early once the distance must exceed this
 * @returns {number}  the distance, or `maxDistance + 1` when it exceeds `maxDistance`
 */
export function damerauLevenshtein(a, b, maxDistance = Infinity) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    throw new TypeError('damerauLevenshtein: arguments must be strings');
  }
  const max = typeof maxDistance === 'number' && maxDistance >= 0 ? maxDistance : Infinity;
  if (a === b) return 0;
  const s = codesOf(a);
  const t = codesOf(b);
  const n = s.length;
  const m = t.length;
  if (Math.abs(n - m) > max) return max + 1;
  if (n === 0 || m === 0) return Math.max(n, m);

  let before = new Array(m + 1).fill(0); // row i - 2
  let previous = new Array(m + 1); // row i - 1
  let current = new Array(m + 1);
  for (let j = 0; j <= m; j++) previous[j] = j;
  for (let i = 1; i <= n; i++) {
    current[0] = i;
    let rowMinimum = i;
    const si = s[i - 1];
    for (let j = 1; j <= m; j++) {
      const cost = si === t[j - 1] ? 0 : 1;
      let value = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost);
      if (i > 1 && j > 1 && si === t[j - 2] && s[i - 2] === t[j - 1] && before[j - 2] + 1 < value) {
        value = before[j - 2] + 1;
      }
      current[j] = value;
      if (value < rowMinimum) rowMinimum = value;
    }
    // Row minima never decrease, so the final distance is at least this row's minimum.
    if (rowMinimum > max) return max + 1;
    [before, previous, current] = [previous, current, before];
  }
  const distance = previous[m];
  return distance > max ? max + 1 : distance;
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Builds the skeleton function of spec §4.4 from confusables.json:
 * lower-case, map every character through `map`, then replace `asciiSequences`
 * (longest first, left to right, e.g. "rn" -> "m", "0" -> "o").
 *
 * @param {{map?: Object<string,string>, asciiSequences?: Object<string,string>}} confusables
 * @returns {(text: string) => string}
 */
export function createSkeletonizer(confusables) {
  const source = confusables !== null && typeof confusables === 'object' ? confusables : {};
  const map = new Map();
  if (source.map !== null && typeof source.map === 'object') {
    for (const [from, to] of Object.entries(source.map)) {
      if (typeof to === 'string' && to !== '' && [...from].length === 1) map.set(from, to.toLowerCase());
    }
  }
  const sequences = [];
  if (source.asciiSequences !== null && typeof source.asciiSequences === 'object') {
    for (const [from, to] of Object.entries(source.asciiSequences)) {
      if (from !== '' && typeof to === 'string') sequences.push([from.toLowerCase(), to.toLowerCase()]);
    }
  }
  sequences.sort((x, y) => y[0].length - x[0].length || (x[0] < y[0] ? -1 : 1));
  const replacements = new Map(sequences);
  const sequencePattern = sequences.length > 0 ? new RegExp(sequences.map(([from]) => escapeRegExp(from)).join('|'), 'g') : null;

  function mapChar(ch) {
    const mapped = map.get(ch);
    if (mapped !== undefined) return mapped;
    if (ch.charCodeAt(0) < 0x80) return ch;
    const base = ch.normalize('NFD').replace(COMBINING_MARKS, '');
    if (base === ch || base === '') return ch;
    let out = '';
    for (const part of base) out += map.get(part) ?? part;
    return out;
  }

  return function skeleton(text) {
    if (typeof text !== 'string') return '';
    const lower = text.toLowerCase();
    let out = '';
    if (ASCII_ONLY.test(lower)) {
      out = lower;
    } else {
      for (const ch of lower) out += mapChar(ch);
    }
    return sequencePattern === null ? out : out.replace(sequencePattern, (match) => replacements.get(match));
  };
}

const SCRIPT_PATTERNS = [
  ['latin', /\p{Script=Latin}/u],
  ['cyrillic', /\p{Script=Cyrillic}/u],
  ['greek', /\p{Script=Greek}/u],
  ['armenian', /\p{Script=Armenian}/u],
  ['han', /\p{Script=Han}/u],
  ['hiragana', /\p{Script=Hiragana}/u],
  ['katakana', /\p{Script=Katakana}/u],
  ['hangul', /\p{Script=Hangul}/u],
  ['thai', /\p{Script=Thai}/u],
  ['arabic', /\p{Script=Arabic}/u],
  ['hebrew', /\p{Script=Hebrew}/u],
  ['georgian', /\p{Script=Georgian}/u],
];
/** Characters that belong to no particular script (punctuation, combining marks, ...). */
const SCRIPTLESS = /[\p{Script=Common}\p{Script=Inherited}]/u;
const ASCII_LETTER = /[a-z]/i;
/** Alphabets whose letters can pass for each other in a domain name. */
const CONFUSABLE_ALPHABETS = ['latin', 'cyrillic', 'greek', 'armenian'];

/**
 * Returns the set of scripts used by a label ('latin', 'cyrillic', 'greek',
 * 'armenian', 'han', 'hiragana', 'katakana', 'hangul', ..., or 'other').
 * ASCII digits, hyphens and script-neutral characters are ignored.
 * @param {string} label
 * @returns {Set<string>}
 */
export function scriptsOf(label) {
  const scripts = new Set();
  if (typeof label !== 'string') return scripts;
  if (ASCII_ONLY.test(label)) {
    if (ASCII_LETTER.test(label)) scripts.add('latin');
    return scripts;
  }
  for (const ch of label) {
    if ((ch >= '0' && ch <= '9') || ch === '-' || SCRIPTLESS.test(ch)) continue;
    let name = 'other';
    for (const [script, pattern] of SCRIPT_PATTERNS) {
      if (pattern.test(ch)) {
        name = script;
        break;
      }
    }
    scripts.add(name);
  }
  return scripts;
}

/**
 * True when a label mixes alphabets that can imitate each other: Latin with
 * Cyrillic, Greek or Armenian (or two of the latter). Legitimate mixes such as
 * Han + Latin ("momo購物") or Japanese kana + kanji are not reported.
 * @param {string} label
 * @returns {boolean}
 */
export function hasMixedScripts(label) {
  const scripts = scriptsOf(label);
  let alphabets = 0;
  for (const script of CONFUSABLE_ALPHABETS) if (scripts.has(script)) alphabets++;
  return alphabets >= 2;
}
