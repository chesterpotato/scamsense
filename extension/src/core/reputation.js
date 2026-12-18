/**
 * Reputation layer (design spec §3.3, §6.1).
 *
 * The backend response crosses a trust boundary (network, possibly a custom
 * backend URL), so sanitizeReputation() rebuilds it from scratch: only known
 * keys, enum values, bounded strings, parseable dates and numeric ranges survive.
 *
 * Decisions beyond the spec, all on the safe side:
 * - The local 165 list is a 32-bit hash-prefix match, so a hit can be a
 *   collision. When the backend checked its list (`blocklist.status == "ok"`) its
 *   answer prevails; a local hit on an official brand domain is ignored because
 *   the backend never lists protected domains (spec §6.1).
 * - RDAP age and status are ignored for shared hosts: hosts under a PRIVATE public
 *   suffix (e.g. foo.github.io), user-content hosts and platform domains (spec
 *   §4.1). The registration belongs to the platform, not to whoever made the page.
 */
import { DEFAULT_CONFIG } from './config.js';
import { createFinding } from './messages.js';

const RDAP_STATUSES = new Set(['ok', 'not_found', 'unsupported', 'error']);
const SAFE_BROWSING_STATUSES = new Set(['ok', 'disabled', 'error']);
const BLOCKLIST_STATUSES = new Set(['ok', 'unavailable']);
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const THREAT_TYPE = /^[A-Z][A-Z_]{0,49}$/;
const SOURCE_KEY = /^[a-z0-9][a-z0-9_]{0,63}$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})?)?$/;
const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\u2028\u2029]/gu;
const FIRST_DOMAIN_YEAR = 1985;
const DAY_MS = 86_400_000;
const MAX_AGE_DAYS = 36_600;
const DAYS_PER_YEAR = 365.25;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function objectOf(value) {
  return isPlainObject(value) ? value : {};
}

function cleanText(value, max) {
  return typeof value === 'string' ? value.replace(UNSAFE_CHARS, '').trim().slice(0, max) : '';
}

function cleanDomain(value) {
  if (typeof value !== 'string') return null;
  let domain = value.trim().toLowerCase();
  if (domain.endsWith('.')) domain = domain.slice(0, -1);
  if (domain.length === 0 || domain.length > 253) return null;
  const labels = domain.split('.');
  if (labels.length < 2 || !labels.every((label) => DOMAIN_LABEL.test(label))) return null;
  if (labels.every((label) => /^\d+$/.test(label))) return null; // IP literal
  return domain;
}

function cleanDate(value) {
  if (typeof value !== 'string' || value.length > 40 || !ISO_DATE.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const date = new Date(ms);
  const year = date.getUTCFullYear();
  return year >= FIRST_DOMAIN_YEAR && year <= 9999 ? date.toISOString() : null;
}

function cleanHttpsUrl(value) {
  if (typeof value !== 'string' || value.length > 300) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.username === '' && url.password === '' ? url.href : null;
  } catch {
    return null;
  }
}

function cleanList(value, pattern, max) {
  const out = [];
  for (const item of Array.isArray(value) ? value.slice(0, max * 4) : []) {
    if (typeof item === 'string' && pattern.test(item) && !out.includes(item)) out.push(item);
    if (out.length >= max) break;
  }
  return out;
}

function sanitizeRdap(raw) {
  const rdap = objectOf(raw);
  const ageDays = typeof rdap.age_days === 'number' && Number.isFinite(rdap.age_days) && rdap.age_days >= 0 && rdap.age_days <= MAX_AGE_DAYS ? Math.floor(rdap.age_days) : null;
  const statuses = [];
  for (const status of Array.isArray(rdap.statuses) ? rdap.statuses.slice(0, 50) : []) {
    const text = cleanText(status, 100).toLowerCase();
    if (text !== '' && !statuses.includes(text) && statuses.length < 30) statuses.push(text);
  }
  return {
    status: RDAP_STATUSES.has(rdap.status) ? rdap.status : 'error',
    created: cleanDate(rdap.created),
    age_days: ageDays,
    registrar: cleanText(rdap.registrar, 200) || null,
    statuses,
    source: cleanHttpsUrl(rdap.source),
  };
}

function sanitizeSafeBrowsing(raw) {
  const sb = objectOf(raw);
  const status = SAFE_BROWSING_STATUSES.has(sb.status) ? sb.status : 'error';
  return { status, threats: status === 'ok' ? cleanList(sb.threats, THREAT_TYPE, 10) : [] };
}

function sanitizeBlocklist(raw) {
  const list = objectOf(raw);
  const status = BLOCKLIST_STATUSES.has(list.status) ? list.status : 'unavailable';
  return {
    status,
    listed: status === 'ok' && list.listed === true,
    sources: cleanList(list.sources, SOURCE_KEY, 10),
    updated_at: cleanDate(list.updated_at),
  };
}

/**
 * Validates a backend reputation response (spec §6.1) and returns a clean copy,
 * or null when it is not an object or carries no valid domain. Values that are
 * missing or malformed fall back to "unknown" (status 'error' / 'unavailable').
 * Idempotent: sanitizing a sanitized object returns an equal object.
 *
 * @param {unknown} json
 * @returns {{domain: string,
 *   rdap: {status: string, created: string|null, age_days: number|null, registrar: string|null, statuses: string[], source: string|null},
 *   safe_browsing: {status: string, threats: string[]},
 *   blocklist: {status: string, listed: boolean, sources: string[], updated_at: string|null},
 *   cached: boolean, checked_at: string|null}|null}
 */
export function sanitizeReputation(json) {
  if (!isPlainObject(json)) return null;
  const domain = cleanDomain(json.domain);
  if (domain === null) return null;
  return {
    domain,
    rdap: sanitizeRdap(json.rdap),
    safe_browsing: sanitizeSafeBrowsing(json.safe_browsing),
    blocklist: sanitizeBlocklist(json.blocklist),
    cached: json.cached === true,
    checked_at: cleanDate(json.checked_at),
  };
}

/**
 * True when a reputation answer is about this host: its registrable domain, the
 * hostname itself, or a parent domain of it. Anything else (a stale cache entry,
 * a confused backend) must not influence the verdict.
 * @param {{domain: string}|null} reputation
 * @param {import('./domain.js').HostInfo} hostInfo
 * @returns {boolean}
 */
export function reputationMatchesHost(reputation, hostInfo) {
  if (!isPlainObject(reputation) || typeof reputation.domain !== 'string' || !isPlainObject(hostInfo)) return false;
  const { domain } = reputation;
  const host = String(hostInfo.hostname ?? '');
  return domain === hostInfo.registrableDomain || domain === host || host.endsWith(`.${domain}`);
}

function ageInDays(rdap, now) {
  if (rdap.created !== null) {
    const days = (now - Date.parse(rdap.created)) / DAY_MS;
    if (days >= -1) return Math.max(0, Math.floor(days)); // tolerate a day of clock skew
    return null;
  }
  return rdap.age_days;
}

function sanitizeLocalBlocklist(value) {
  const local = objectOf(value);
  return { listed: local.listed === true, sources: cleanList(local.sources, SOURCE_KEY, 10) };
}

/**
 * Runs the reputation rules (spec §3.3).
 *
 * @param {object|null} reputation  sanitized backend response (re-sanitized here), or null
 * @param {object} [ctx]
 * @param {object} [ctx.config]
 * @param {number} [ctx.now]         clock in ms (for domain age)
 * @param {{listed: boolean, sources?: string[]}|null} [ctx.localBlocklist]  synced 165 list hit
 * @param {object} [ctx.hostInfo]    HostInfo of the analysed URL
 * @param {object|null} [ctx.officialBrand]  brand owning the registrable domain (local hits on it are ignored)
 * @param {boolean} [ctx.sharedHost]  user-content host or platform domain: RDAP rules are skipped
 * @returns {Array<object>} findings
 */
export function analyzeReputation(reputation, ctx = {}) {
  const config = ctx.config ?? DEFAULT_CONFIG;
  const rules = config.rules;
  const now = typeof ctx.now === 'number' && Number.isFinite(ctx.now) ? ctx.now : Date.now();
  const hostInfo = isPlainObject(ctx.hostInfo) ? ctx.hostInfo : null;
  const rep = reputation === null || reputation === undefined ? null : sanitizeReputation(reputation);
  const domain = hostInfo?.unicodeRegistrableDomain ?? hostInfo?.hostname ?? rep?.domain ?? '';
  const findings = [];
  const add = (id, rule, params, evidence) => findings.push(createFinding(id, 'reputation', rule, params, evidence));

  const local = sanitizeLocalBlocklist(ctx.localBlocklist);
  const backendChecked = rep !== null && rep.blocklist.status === 'ok';
  const listed = backendChecked ? rep.blocklist.listed : local.listed && !ctx.officialBrand;
  if (listed) {
    const sources = backendChecked ? rep.blocklist.sources : local.sources;
    add('blocklist_165', rules.blocklist_165, { domain, sources }, { source: backendChecked ? 'backend' : 'local', sources });
  }

  if (rep !== null && rep.safe_browsing.threats.length > 0) {
    add('safe_browsing', rules.safe_browsing, { domain, threats: rep.safe_browsing.threats }, { threats: rep.safe_browsing.threats });
  }

  const sharedHost = ctx.sharedHost === true || hostInfo?.publicSuffixIsPrivate === true;
  if (rep !== null && rep.rdap.status === 'ok' && !sharedHost) {
    const age = ageInDays(rep.rdap, now);
    if (age !== null) {
      const young = [...rules.young_domain.tiers].sort((a, b) => a.maxAgeDays - b.maxAgeDays).find((tier) => age < tier.maxAgeDays);
      const old = [...rules.old_domain.tiers].sort((a, b) => b.minAgeDays - a.minAgeDays).find((tier) => age >= tier.minAgeDays);
      const evidence = { ageDays: age, created: rep.rdap.created };
      if (young !== undefined) {
        add('young_domain', { points: young.points, severity: young.severity }, { domain, days: age, created: rep.rdap.created?.slice(0, 10) }, evidence);
      } else if (old !== undefined) {
        add('old_domain', { points: old.points, severity: old.severity }, { domain, years: Math.floor(age / DAYS_PER_YEAR) }, evidence);
      }
    }
    const onHold = rep.rdap.statuses.filter((status) => config.reputation.onHoldStatuses.includes(status.replace(/[^a-z]/g, '')));
    if (onHold.length > 0) add('domain_on_hold', rules.domain_on_hold, { domain }, { statuses: onHold });
  }
  return findings;
}
