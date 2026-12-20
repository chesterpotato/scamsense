/**
 * Host map of the demo server: which site directory answers for which Host header.
 *
 * demo/sites/hosts.json is the single source of truth for the demo pages. Besides the
 * host -> directory mapping it records, for every page, the scenario and the risk level
 * the extension is expected to show; the offline page test (tests/e2e/demo-pages.test.mjs),
 * the browser E2E (tests/e2e/run-e2e.mjs) and docs/demo-guide.md all use it.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const DEFAULT_SITES_DIR = fileURLToPath(new URL('../sites/', import.meta.url));
export const HOSTS_FILE = 'hosts.json';
export const LEVELS = Object.freeze(['safe', 'low', 'medium', 'high']);
export const KINDS = Object.freeze(['scam', 'benign']);

const SITE_DIR_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
const HOST_PATTERN = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const FINDING_ID_PATTERN = /^[a-z0-9_]{1,64}$/;
const HOVER_LINK_PATTERN = /^https:\/\/[a-z0-9.-]+\/$/;
const SHARED_DIR = '_shared';

/**
 * Normalises a Host header value: lower case, port and trailing dot removed.
 * IPv6 literals ("[::1]:8787") are kept in brackets.
 * @param {unknown} value
 * @returns {string | null} null when the header is missing or malformed
 */
export function normalizeHostHeader(value) {
  if (typeof value !== 'string' || value === '' || value.length > 260) return null;
  let host = value.trim().toLowerCase();
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    if (end < 0) return null;
    const rest = host.slice(end + 1);
    if (rest !== '' && !/^:\d{1,5}$/.test(rest)) return null;
    host = host.slice(0, end + 1);
    return /^\[[0-9a-f:.]{2,45}\]$/.test(host) ? host : null;
  }
  const colon = host.lastIndexOf(':');
  if (colon >= 0) {
    if (!/^\d{1,5}$/.test(host.slice(colon + 1))) return null;
    host = host.slice(0, colon);
  }
  if (host.endsWith('.')) host = host.slice(0, -1);
  return HOST_PATTERN.test(host) ? host : null;
}

function fail(message) {
  throw new Error(`demo/sites/${HOSTS_FILE}: ${message}`);
}

function checkSiteDir(sitesDir, site, where) {
  if (typeof site !== 'string' || !SITE_DIR_PATTERN.test(site) || site === SHARED_DIR) fail(`${where}: invalid site directory "${site}"`);
  const dir = path.join(sitesDir, site);
  if (!existsSync(dir) || !statSync(dir).isDirectory()) fail(`${where}: missing directory sites/${site}/`);
  if (!existsSync(path.join(dir, 'index.html'))) fail(`${where}: sites/${site}/index.html is missing`);
  return dir;
}

function checkLevels(value, where) {
  if (!Array.isArray(value) || value.length === 0 || !value.every((level) => LEVELS.includes(level))) {
    fail(`${where}: levels must be a non-empty subset of ${LEVELS.join(', ')}`);
  }
  return Object.freeze([...value]);
}

/**
 * Links whose tooltip the page demonstrates: [{href, expectedLevel, note}], where href is
 * the root URL of a real domain (https://<domain>/). Absent -> empty list.
 */
function checkHoverLinks(value, where) {
  if (value === undefined) return Object.freeze([]);
  if (!Array.isArray(value) || value.length === 0) fail(`${where}: must be a non-empty array`);
  const seen = new Set();
  return Object.freeze(value.map((link, index) => {
    const at = `${where}[${index}]`;
    if (link === null || typeof link !== 'object') fail(`${at}: not an object`);
    if (typeof link.href !== 'string' || !HOVER_LINK_PATTERN.test(link.href)) fail(`${at}: href must look like https://<domain>/`);
    if (link.href.includes('.localhost/')) fail(`${at}: hover links are real domains, not demo hosts`);
    if (seen.has(link.href)) fail(`${at}: duplicate href ${link.href}`);
    seen.add(link.href);
    if (!LEVELS.includes(link.expectedLevel)) fail(`${at}: expectedLevel must be one of ${LEVELS.join(', ')}`);
    if (typeof link.note !== 'string' || link.note.trim() === '') fail(`${at}: note is required`);
    return Object.freeze({ href: link.href, expectedLevel: link.expectedLevel, note: link.note });
  }));
}

/**
 * Validates the parsed hosts.json and builds the lookup table.
 * @param {object} json parsed hosts.json
 * @param {string} sitesDir absolute path of demo/sites/
 * @returns {{defaultPort: number, portal: {site: string, dir: string, hosts: string[]},
 *   sites: object[], lookup: Map<string, {site: string, dir: string, entry: object | null}>}}
 */
export function buildHostMap(json, sitesDir = DEFAULT_SITES_DIR) {
  if (json === null || typeof json !== 'object') fail('not an object');
  const defaultPort = json.defaultPort;
  if (!Number.isInteger(defaultPort) || defaultPort < 1 || defaultPort > 65535) fail('defaultPort must be a port number');
  const lookup = new Map();
  const add = (host, value, where) => {
    if (typeof host !== 'string' || normalizeHostHeader(host) !== host) fail(`${where}: invalid host "${host}"`);
    if (lookup.has(host)) fail(`${where}: duplicate host "${host}"`);
    lookup.set(host, value);
  };

  const portal = json.portal ?? {};
  const portalDir = checkSiteDir(sitesDir, portal.site, 'portal');
  if (!Array.isArray(portal.hosts) || portal.hosts.length === 0) fail('portal.hosts must list at least one host');
  for (const host of portal.hosts) {
    if (!(host === 'localhost' || host === '127.0.0.1' || host.endsWith('.localhost'))) fail(`portal host "${host}" must be local`);
    add(host, { site: portal.site, dir: portalDir, entry: null }, 'portal');
  }

  if (!Array.isArray(json.sites) || json.sites.length === 0) fail('sites must be a non-empty array');
  const codes = new Set();
  const sites = json.sites.map((raw, index) => {
    const where = `sites[${index}]`;
    if (raw === null || typeof raw !== 'object') fail(`${where}: not an object`);
    const { code, host, site, kind, scenario, analysedAs } = raw;
    if (typeof code !== 'string' || !/^[A-Z]$/.test(code) || codes.has(code)) fail(`${where}: code must be a unique capital letter`);
    codes.add(code);
    if (typeof host !== 'string' || !host.endsWith('.localhost')) fail(`${where}: demo hosts must end with ".localhost"`);
    if (analysedAs !== host.slice(0, -'.localhost'.length)) fail(`${where}: analysedAs must be the host without ".localhost"`);
    if (!KINDS.includes(kind)) fail(`${where}: kind must be one of ${KINDS.join(', ')}`);
    if (typeof scenario !== 'string' || scenario.trim() === '') fail(`${where}: scenario is required`);
    const dir = checkSiteDir(sitesDir, site, where);
    const allowedLevels = checkLevels(raw.allowedLevels, `${where}.allowedLevels`);
    if (!allowedLevels.includes(raw.expectedLevel)) fail(`${where}: expectedLevel must be one of allowedLevels`);
    if (kind === 'benign' && allowedLevels.some((level) => level === 'medium' || level === 'high')) {
      fail(`${where}: a benign control may only allow safe or low`);
    }
    const findings = raw.expectedFindings ?? [];
    if (!Array.isArray(findings) || !findings.every((id) => typeof id === 'string' && FINDING_ID_PATTERN.test(id))) {
      fail(`${where}: expectedFindings must be finding ids`);
    }
    const blocklisted = raw.blocklisted === true;
    if (blocklisted && kind !== 'scam') fail(`${where}: only a scam page can be on the blocklist`);
    // Level from the page content alone, i.e. before the 165 blocklist is synced.
    const heuristicLevels = raw.heuristicLevels === undefined ? null : checkLevels(raw.heuristicLevels, `${where}.heuristicLevels`);
    if (heuristicLevels && !blocklisted) fail(`${where}: heuristicLevels is only meaningful for a blocklisted page`);
    const hoverLinks = checkHoverLinks(raw.hoverLinks, `${where}.hoverLinks`);
    const entry = Object.freeze({ ...raw, allowedLevels, expectedFindings: Object.freeze([...findings]), blocklisted, heuristicLevels, hoverLinks, dir });
    add(host, { site, dir, entry }, where);
    return entry;
  });

  return Object.freeze({
    defaultPort,
    portal: Object.freeze({ site: portal.site, dir: portalDir, hosts: Object.freeze([...portal.hosts]) }),
    sites: Object.freeze(sites),
    lookup,
    sharedDir: path.join(sitesDir, SHARED_DIR),
  });
}

/**
 * Reads and validates demo/sites/hosts.json.
 * @param {string} [sitesDir] absolute path of the sites directory
 */
export function loadHostMap(sitesDir = DEFAULT_SITES_DIR) {
  const json = JSON.parse(readFileSync(path.join(sitesDir, HOSTS_FILE), 'utf8'));
  return buildHostMap(json, sitesDir);
}
