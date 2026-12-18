/**
 * URL -> HostInfo (design spec §2.3).
 *
 * Uses the WHATWG URL parser, so hostnames arrive ASCII, lower-cased and with
 * IPv4 shorthand normalised (http://0x7f.1/ -> 127.0.0.1). Hosts that cannot be
 * a public web site (local names, private/loopback/link-local IPs, single-label
 * names, hostnames that DNS cannot carry) are skipped instead of analysed.
 */
import { toUnicode } from './punycode.js';
import { lookupHost } from './psl.js';

const DEMO_SUFFIX = '.localhost';
const MAX_HOSTNAME_LENGTH = 253;
const MAX_LABEL_LENGTH = 63;
const MAX_USERINFO_LENGTH = 256;
/** Special-use names that never resolve on the public Internet (RFC 6761, 6762, 8375; ICANN .internal). */
const LOCAL_NAMES = ['localhost', 'local', 'localdomain', 'internal', 'lan', 'home.arpa'];
const IPV4_PATTERN = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/**
 * @typedef {object} HostInfo  See design spec §2.3.
 * @typedef {{skip: true, reason: 'invalid_url'|'not_http'|'local_or_private'|'no_registrable_domain'}} Skip
 */

/**
 * True for a dotted-quad IPv4 address in canonical form (as the URL parser emits it).
 * @param {string} host
 * @returns {boolean}
 */
export function isIPv4(host) {
  return typeof host === 'string' && IPV4_PATTERN.test(host);
}

/**
 * True for an IPv6 address, with or without the URL brackets.
 * @param {string} host
 * @returns {boolean}
 */
export function isIPv6(host) {
  return parseIPv6(host) !== null;
}

/** Parses an IPv6 address into eight 16-bit words, or returns null. */
function parseIPv6(input) {
  if (typeof input !== 'string') return null;
  let text = input;
  if (text.startsWith('[')) {
    if (!text.endsWith(']')) return null;
    text = text.slice(1, -1);
  }
  if (text.length < 2 || text.length > 45 || /[^0-9a-f:.]/i.test(text)) return null;
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] === '' ? [] : halves[0].split(':');
  const tail = halves.length === 2 && halves[1] !== '' ? halves[1].split(':') : [];
  const last = halves.length === 2 ? tail : head;
  if (last.length > 0 && last[last.length - 1].includes('.')) {
    const quad = last.pop();
    if (!isIPv4(quad)) return null;
    const o = quad.split('.').map(Number);
    last.push(((o[0] << 8) | o[1]).toString(16), ((o[2] << 8) | o[3]).toString(16));
  }
  const groups = head.length + tail.length;
  if (halves.length === 1 ? groups !== 8 : groups > 7) return null;
  const words = [];
  for (const group of head) words.push(group);
  for (let i = groups; i < 8 && halves.length === 2; i++) words.push('0');
  for (const group of tail) words.push(group);
  if (words.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return null;
  return words.map((group) => parseInt(group, 16));
}

function isPrivateIPv4(host) {
  const [a, b, c] = host.split('.').map(Number);
  return (
    a === 0 || // "this network"
    a === 10 ||
    a === 127 || // loopback
    (a === 100 && b >= 64 && b <= 127) || // carrier-grade NAT
    (a === 169 && b === 254) || // link-local
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && c === 0) || // IETF protocol assignments
    (a === 198 && (b === 18 || b === 19)) || // benchmarking
    a >= 224 // multicast, reserved, broadcast
  );
}

function embeddedIPv4(words) {
  return `${words[6] >> 8}.${words[6] & 255}.${words[7] >> 8}.${words[7] & 255}`;
}

function isPrivateIPv6(words) {
  const firstSixZero = words.slice(0, 6).every((w) => w === 0);
  if (firstSixZero) return true; // ::, ::1 and deprecated IPv4-compatible addresses
  const mapped = words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff;
  const nat64 = words[0] === 0x64 && words[1] === 0xff9b && words.slice(2, 6).every((w) => w === 0);
  if (mapped || nat64) return isPrivateIPv4(embeddedIPv4(words));
  const w0 = words[0];
  return (
    (w0 & 0xffc0) === 0xfe80 || // link-local
    (w0 & 0xffc0) === 0xfec0 || // site-local (deprecated)
    (w0 & 0xfe00) === 0xfc00 || // unique local
    (w0 & 0xff00) === 0xff00 || // multicast
    (w0 === 0x2001 && words[1] === 0x0db8) || // documentation
    (w0 === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) // discard-only
  );
}

function isLocalName(host) {
  return LOCAL_NAMES.some((name) => host === name || host.endsWith(`.${name}`));
}

/**
 * True when a host cannot be a public web site: local names (localhost,
 * *.localhost, .local, .internal, ...), private/loopback/link-local IPs and
 * single-label names.
 * @param {string} host  hostname as produced by the URL parser
 * @returns {boolean}
 */
export function isPrivateHost(host) {
  if (typeof host !== 'string' || host === '') return true;
  let name = host.toLowerCase();
  if (name.endsWith('.')) name = name.slice(0, -1);
  if (isIPv4(name)) return isPrivateIPv4(name);
  if (name.startsWith('[') || name.includes(':')) {
    const words = parseIPv6(name);
    return words === null || isPrivateIPv6(words);
  }
  return !name.includes('.') || isLocalName(name);
}

function skip(reason) {
  return { skip: true, reason };
}

function userinfoOf(url) {
  const userinfo = url.username || (url.password ? `:${url.password}` : '');
  return userinfo.length > MAX_USERINFO_LENGTH ? userinfo.slice(0, MAX_USERINFO_LENGTH) : userinfo;
}

function ipHostInfo(url, hostname, ipVersion, isDemo) {
  return {
    url: url.href,
    protocol: url.protocol,
    port: url.port,
    hostname,
    unicodeHostname: hostname,
    registrableDomain: null,
    unicodeRegistrableDomain: null,
    publicSuffix: null,
    publicSuffixIsPrivate: false,
    sld: '',
    unicodeSld: '',
    subdomainLabels: [],
    pathname: url.pathname,
    username: userinfoOf(url),
    isIp: true,
    ipVersion,
    hasPunycode: false,
    isDemo,
  };
}

/**
 * Parses a browser URL into HostInfo, or explains why it is not analysed.
 *
 * Demo mode (spec §2.3): `cathaybk-login.com.localhost` is analysed as
 * `cathaybk-login.com`; the port is dropped and `url` is rewritten accordingly.
 *
 * @param {string} url
 * @param {{psl: import('./psl.js').PslRules, demoMode?: boolean}} options
 * @returns {HostInfo|Skip}
 */
export function parseHostInfo(url, { psl, demoMode = false } = {}) {
  if (!psl) throw new TypeError('parseHostInfo: options.psl is required');
  if (typeof url !== 'string' || url === '') return skip('invalid_url');
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return skip('invalid_url');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return skip('not_http');

  let hostname = parsed.hostname.toLowerCase();
  if (hostname.endsWith('.')) hostname = hostname.slice(0, -1);
  let isDemo = false;
  if (demoMode === true && hostname.endsWith(DEMO_SUFFIX)) {
    hostname = hostname.slice(0, -DEMO_SUFFIX.length);
    isDemo = true;
  }
  if (hostname === '' || hostname.length > MAX_HOSTNAME_LENGTH) return skip('invalid_url');
  if (isDemo) {
    try {
      parsed.hostname = hostname;
      parsed.port = '';
    } catch {
      return skip('invalid_url');
    }
  }

  if (hostname.startsWith('[')) {
    const words = parseIPv6(hostname);
    if (words === null) return skip('invalid_url');
    if (isPrivateIPv6(words)) return skip('local_or_private');
    return ipHostInfo(parsed, hostname, 6, isDemo);
  }
  if (isIPv4(hostname)) {
    if (isPrivateIPv4(hostname)) return skip('local_or_private');
    return ipHostInfo(parsed, hostname, 4, isDemo);
  }

  const labels = hostname.split('.');
  if (labels.some((label) => label === '' || label.length > MAX_LABEL_LENGTH)) return skip('invalid_url');
  if (labels.length < 2 || isLocalName(hostname)) return skip('local_or_private');

  const info = lookupHost(hostname, psl);
  if (info === null) return skip('no_registrable_domain');
  let { registrableDomain, publicSuffix } = info;
  if (registrableDomain === null) {
    // Bare ICANN suffixes ("com.tw") are not sites. A host that is itself a PRIVATE
    // suffix (e.g. a default cloud hostname under a wildcard rule) still serves pages:
    // analyse it as its own shared site instead of skipping it.
    if (!info.isPrivate || !hostname.includes('.')) return skip('no_registrable_domain');
    registrableDomain = hostname;
    publicSuffix = hostname.slice(hostname.indexOf('.') + 1);
  }
  const sld = registrableDomain.slice(0, registrableDomain.length - publicSuffix.length - 1);
  const registrableLabelCount = registrableDomain.split('.').length;

  return {
    url: parsed.href,
    protocol: parsed.protocol,
    port: parsed.port,
    hostname,
    unicodeHostname: toUnicode(hostname),
    registrableDomain,
    unicodeRegistrableDomain: toUnicode(registrableDomain),
    publicSuffix,
    publicSuffixIsPrivate: info.isPrivate,
    sld,
    unicodeSld: toUnicode(sld),
    subdomainLabels: labels.slice(0, labels.length - registrableLabelCount),
    pathname: parsed.pathname,
    username: userinfoOf(parsed),
    isIp: false,
    ipVersion: null,
    hasPunycode: labels.some((label) => label.startsWith('xn--')),
    isDemo,
  };
}
