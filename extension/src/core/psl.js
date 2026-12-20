/**
 * Public Suffix List (https://publicsuffix.org/list/) parser and lookup.
 *
 * Implements the full algorithm of the list: normal rules, wildcard rules
 * ("*.ck"), exception rules ("!www.ck"), the ICANN and PRIVATE sections, and the
 * implicit "*" rule for unknown TLDs. Unicode rules (e.g. "台灣", "公司.香港") are
 * stored in their ASCII (punycode) form so that they match hostnames produced by
 * the WHATWG URL parser. The rules are kept in a trie keyed by label from the
 * right, so a lookup costs one map access per label of the host.
 *
 * Hosts must be domain names: IP addresses are the caller's business.
 */
import { toASCII } from './punycode.js';

const ABSENT = 0;
const ICANN = 1;
const PRIVATE = 2;

const PRIVATE_SECTION_MARKER = '===BEGIN PRIVATE DOMAINS===';
const ICANN_SECTION_MARKER = '===BEGIN ICANN DOMAINS===';
const NON_ASCII = /[^\x00-\x7f]/;

/**
 * @typedef {object} PslRules  Parsed list, created by parsePsl (treat as opaque).
 * @property {number} size  Number of rules stored.
 */

function createNode() {
  // `rule`, `wildcard` and `exception` hold ABSENT, ICANN or PRIVATE.
  return { children: null, rule: ABSENT, wildcard: ABSENT, exception: ABSENT };
}

function childOf(node, label, create) {
  let child = node.children === null ? undefined : node.children.get(label);
  if (child === undefined && create) {
    if (node.children === null) node.children = new Map();
    child = createNode();
    node.children.set(label, child);
  }
  return child;
}

function addRule(root, text, section) {
  let ruleText = text.toLowerCase();
  const isException = ruleText.startsWith('!');
  if (isException) ruleText = ruleText.slice(1);
  const labels = toASCII(ruleText).split('.');
  const isWildcard = labels[0] === '*';
  if (isWildcard) labels.shift();
  // Only a leftmost "*" is supported (the list uses no other form); skip anything odd.
  if (labels.length === 0 || (isException && isWildcard)) return false;
  for (const label of labels) {
    if (label === '' || label.includes('*') || label.includes('!')) return false;
  }

  let node = root;
  for (let i = labels.length - 1; i >= 0; i--) node = childOf(node, labels[i], true);
  const field = isException ? 'exception' : isWildcard ? 'wildcard' : 'rule';
  if (node[field] === ABSENT) node[field] = section;
  return true;
}

/**
 * Parses the text of public_suffix_list.dat.
 * @param {string} text
 * @returns {PslRules}
 */
export function parsePsl(text) {
  if (typeof text !== 'string') throw new TypeError('parsePsl: text must be a string');
  const root = createNode();
  let section = ICANN;
  let size = 0;
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (line === '') continue;
    if (line.startsWith('//')) {
      if (line.includes(PRIVATE_SECTION_MARKER)) section = PRIVATE;
      else if (line.includes(ICANN_SECTION_MARKER)) section = ICANN;
      continue;
    }
    // Each line is only read up to the first whitespace (list format).
    const ruleText = line.split(/\s/, 1)[0];
    if (addRule(root, ruleText, section)) size++;
  }
  return Object.freeze({ root, size });
}

function toLabels(host) {
  if (typeof host !== 'string') return null;
  let name = host.toLowerCase();
  if (name.endsWith('.')) name = name.slice(0, -1);
  if (name === '') return null;
  if (NON_ASCII.test(name)) name = toASCII(name);
  const labels = name.split('.');
  for (const label of labels) if (label === '') return null;
  return labels;
}

/** Returns the number of labels of the public suffix of `labels` and its section. */
function matchSuffix(labels, rules) {
  let suffixLength = 1; // implicit "*" rule
  let section = ICANN;
  let node = rules.root;
  for (let depth = 1; depth <= labels.length; depth++) {
    // `node` holds the rules for the rightmost (depth - 1) labels.
    if (node.wildcard !== ABSENT) {
      suffixLength = depth;
      section = node.wildcard;
    }
    const child = childOf(node, labels[labels.length - depth], false);
    if (child === undefined) break;
    // An exception rule prevails over every other match; its suffix drops the leftmost label.
    if (child.exception !== ABSENT) return { suffixLength: depth - 1, section: child.exception };
    if (child.rule !== ABSENT) {
      suffixLength = depth;
      section = child.rule;
    }
    node = child;
  }
  return { suffixLength, section };
}

function assertRules(rules) {
  if (!rules || typeof rules !== 'object' || !rules.root) {
    throw new TypeError('psl: rules must come from parsePsl()');
  }
}

/**
 * Looks up a host once and returns its public suffix, whether the prevailing rule
 * is in the PRIVATE section, and its registrable domain (null when the host is
 * itself a public suffix). Returns null for an empty or malformed host.
 *
 * @param {string} host  domain name (ASCII or Unicode; a trailing dot is ignored)
 * @param {PslRules} rules
 * @returns {{publicSuffix: string, isPrivate: boolean, registrableDomain: string|null}|null}
 */
export function lookupHost(host, rules) {
  assertRules(rules);
  const labels = toLabels(host);
  if (labels === null) return null;
  const { suffixLength, section } = matchSuffix(labels, rules);
  return {
    publicSuffix: labels.slice(labels.length - suffixLength).join('.'),
    isPrivate: section === PRIVATE,
    registrableDomain: labels.length > suffixLength ? labels.slice(labels.length - suffixLength - 1).join('.') : null,
  };
}

/**
 * Returns the public suffix of a host and whether its rule is a PRIVATE one
 * (e.g. github.io), or null for an empty or malformed host.
 * @param {string} host
 * @param {PslRules} rules
 * @returns {{suffix: string, isPrivate: boolean}|null}
 */
export function getPublicSuffix(host, rules) {
  const info = lookupHost(host, rules);
  return info === null ? null : { suffix: info.publicSuffix, isPrivate: info.isPrivate };
}

/**
 * Returns the registrable domain (eTLD+1, ASCII) of a host, or null when the host
 * is a public suffix itself or malformed.
 * @param {string} host
 * @param {PslRules} rules
 * @returns {string|null}
 */
export function getRegistrableDomain(host, rules) {
  const info = lookupHost(host, rules);
  return info === null ? null : info.registrableDomain;
}

/**
 * True when `host` ends in an explicit TLD from the Public Suffix List (not the
 * implicit "*" fallback) and has a registrable domain (not a bare suffix itself).
 * @param {string} host
 * @param {PslRules} rules
 * @returns {boolean}
 */
export function hasKnownTld(host, rules) {
  assertRules(rules);
  const labels = toLabels(host);
  if (labels === null || labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  if (rules.root.children === null || !rules.root.children.has(tld)) return false;
  const { suffixLength } = matchSuffix(labels, rules);
  return labels.length > suffixLength;
}
