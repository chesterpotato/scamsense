/**
 * Punycode (RFC 3492) and label-wise IDN conversion.
 *
 * Hostnames from the WHATWG URL parser are already ASCII (UTS #46 mapped,
 * lower-cased, punycode-encoded). This module converts between that form and
 * Unicode for display, for comparing labels with brand names, and for turning
 * the Unicode rules of the Public Suffix List into ASCII. It intentionally does
 * not implement the UTS #46 mapping step: callers pass lower-case NFC input.
 */

const BASE = 36;
const T_MIN = 1;
const T_MAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 0x80;
const DELIMITER = 0x2d; // '-'
const MAX_INT = 0x7fffffff;
const ACE_PREFIX = 'xn--';
/** DNS limits a label to 63 octets; longer labels are never valid and are left untouched. */
const MAX_LABEL_LENGTH = 63;
const NON_ASCII = /[^\x00-\x7f]/;

function adapt(delta, numPoints, firstTime) {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((BASE - T_MIN) * T_MAX) >> 1) {
    d = Math.floor(d / (BASE - T_MIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - T_MIN + 1) * d) / (d + SKEW));
}

function threshold(k, bias) {
  if (k <= bias) return T_MIN;
  if (k >= bias + T_MAX) return T_MAX;
  return k - bias;
}

/** 0..25 -> 'a'..'z', 26..35 -> '0'..'9' (lower-case output). */
function digitToBasic(digit) {
  return digit < 26 ? digit + 0x61 : digit - 26 + 0x30;
}

function basicToDigit(codeUnit) {
  if (codeUnit >= 0x30 && codeUnit <= 0x39) return codeUnit - 0x30 + 26;
  if (codeUnit >= 0x41 && codeUnit <= 0x5a) return codeUnit - 0x41;
  if (codeUnit >= 0x61 && codeUnit <= 0x7a) return codeUnit - 0x61;
  return BASE;
}

/**
 * Decodes a Punycode string (without the "xn--" prefix) to Unicode.
 * @param {string} input
 * @returns {string}
 * @throws {RangeError} on invalid input or overflow
 */
export function decode(input) {
  if (typeof input !== 'string') throw new TypeError('decode: input must be a string');
  const output = [];
  let basicEnd = input.lastIndexOf('-');
  if (basicEnd < 0) basicEnd = 0;
  for (let j = 0; j < basicEnd; j++) {
    const c = input.charCodeAt(j);
    if (c >= 0x80) throw new RangeError('decode: non-basic code point before the delimiter');
    output.push(c);
  }

  let n = INITIAL_N;
  let bias = INITIAL_BIAS;
  let i = 0;
  for (let index = basicEnd > 0 ? basicEnd + 1 : 0; index < input.length;) {
    const oldI = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (index >= input.length) throw new RangeError('decode: truncated input');
      const digit = basicToDigit(input.charCodeAt(index++));
      if (digit >= BASE) throw new RangeError('decode: invalid digit');
      if (digit > Math.floor((MAX_INT - i) / w)) throw new RangeError('decode: overflow');
      i += digit * w;
      const t = threshold(k, bias);
      if (digit < t) break;
      if (w > Math.floor(MAX_INT / (BASE - t))) throw new RangeError('decode: overflow');
      w *= BASE - t;
    }
    const length = output.length + 1;
    bias = adapt(i - oldI, length, oldI === 0);
    if (Math.floor(i / length) > MAX_INT - n) throw new RangeError('decode: overflow');
    n += Math.floor(i / length);
    i %= length;
    if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) throw new RangeError('decode: invalid code point');
    output.splice(i++, 0, n);
  }
  let result = '';
  for (const codePoint of output) result += String.fromCodePoint(codePoint);
  return result;
}

/**
 * Encodes a Unicode string to Punycode (without the "xn--" prefix).
 * @param {string} input
 * @returns {string}
 * @throws {RangeError} on lone surrogates or overflow
 */
export function encode(input) {
  if (typeof input !== 'string') throw new TypeError('encode: input must be a string');
  const codePoints = [];
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) throw new RangeError('encode: lone surrogate');
    codePoints.push(cp);
  }

  let output = '';
  for (const cp of codePoints) if (cp < 0x80) output += String.fromCharCode(cp);
  const basicLength = output.length;
  let handled = basicLength;
  if (basicLength > 0) output += String.fromCharCode(DELIMITER);

  let n = INITIAL_N;
  let delta = 0;
  let bias = INITIAL_BIAS;
  while (handled < codePoints.length) {
    let m = MAX_INT;
    for (const cp of codePoints) if (cp >= n && cp < m) m = cp;
    const handledPlusOne = handled + 1;
    if (m - n > Math.floor((MAX_INT - delta) / handledPlusOne)) throw new RangeError('encode: overflow');
    delta += (m - n) * handledPlusOne;
    n = m;
    for (const cp of codePoints) {
      if (cp < n && ++delta > MAX_INT) throw new RangeError('encode: overflow');
      if (cp !== n) continue;
      let q = delta;
      for (let k = BASE; ; k += BASE) {
        const t = threshold(k, bias);
        if (q < t) break;
        output += String.fromCharCode(digitToBasic(t + ((q - t) % (BASE - t))));
        q = Math.floor((q - t) / (BASE - t));
      }
      output += String.fromCharCode(digitToBasic(q));
      bias = adapt(delta, handledPlusOne, handled === basicLength);
      delta = 0;
      handled++;
    }
    delta++;
    n++;
  }
  return output;
}

function labelToUnicode(label) {
  if (label.length <= ACE_PREFIX.length || label.length > MAX_LABEL_LENGTH) return label;
  if (label.slice(0, ACE_PREFIX.length).toLowerCase() !== ACE_PREFIX) return label;
  const encoded = label.slice(ACE_PREFIX.length).toLowerCase();
  try {
    const decoded = decode(encoded);
    // Only canonical encodings are decoded. "xn--paypal-" decodes to "paypal" but is
    // not a valid IDN; showing it as "paypal" would hide exactly what we warn about.
    if (!NON_ASCII.test(decoded) || encode(decoded) !== encoded) return label;
    return decoded;
  } catch {
    return label;
  }
}

function labelToASCII(label) {
  if (!NON_ASCII.test(label) || label.length > MAX_LABEL_LENGTH) return label;
  try {
    return ACE_PREFIX + encode(label);
  } catch {
    return label;
  }
}

/**
 * Converts the "xn--" labels of a domain to Unicode. Labels that are not valid,
 * canonical Punycode are returned unchanged.
 * @param {string} domain
 * @returns {string}
 */
export function toUnicode(domain) {
  if (typeof domain !== 'string') return '';
  return domain.split('.').map(labelToUnicode).join('.');
}

/**
 * Converts the non-ASCII labels of a domain to "xn--" Punycode. ASCII labels and
 * labels that cannot be encoded are returned unchanged; no case mapping is done.
 * @param {string} domain
 * @returns {string}
 */
export function toASCII(domain) {
  if (typeof domain !== 'string') return '';
  return domain.split('.').map(labelToASCII).join('.');
}
