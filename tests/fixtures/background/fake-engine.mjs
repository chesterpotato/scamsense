/**
 * Deterministic stand-in for core/engine.js#createEngine, so the service-worker tests
 * exercise the worker's own logic (routing, caching, warnings, reputation, stats)
 * independently of the detection rules. It follows the engine contract of design spec
 * §2.2-§2.5: parseHost() skip reasons, analyze() Verdict shape, needsReputation, the
 * local 165 hit being overridden by the backend's answer and ignored on official domains,
 * and user-content hosts (sites.google.com) not counting as official (spec §4.1).
 */
import { domainToUnicode } from 'node:url';

const TWO_LEVEL_SUFFIXES = new Set(['com.tw', 'gov.tw', 'org.tw', 'net.tw', 'edu.tw']);

/** Base findings per registrable domain. */
export const DOMAIN_RULES = Object.freeze({
  'cathaybk-login.com': [{ id: 'lookalike_typo', layer: 'url', points: 85, severity: 'critical', title: '網域與知名品牌官網極為相似', detail: '「cathaybk-login.com」與國泰世華銀行官網只差幾個字。' }],
  'suspicious-shop.top': [{ id: 'suspicious_tld', layer: 'url', points: 45, severity: 'medium', title: '使用常被濫用的頂級網域', detail: '.top 網域常被用於詐騙網站。' }],
  'mild.example': [{ id: 'many_hyphens', layer: 'url', points: 22, severity: 'low', title: '網域包含多個連字號', detail: '可疑但不一定是詐騙。' }],
  'xn--cthaybk-2fg.com': [{ id: 'confusable_brand', layer: 'url', points: 90, severity: 'critical', title: '網域使用相似字元假冒品牌', detail: '<img src=x onerror=alert(1)>' }],
});

export const OFFICIAL_DOMAINS = Object.freeze({
  'cathaybk.com.tw': Object.freeze({ id: 'cathay', name: '國泰世華銀行' }),
  'google.com': Object.freeze({ id: 'google', name: 'Google' }),
});

/** Page text that the fake engine scores as a brand-impersonation page (+70). */
export const PHISHING_TEXT = 'PHISHING_FORM';
const USER_CONTENT_HOSTS = Object.freeze(['sites.google.com', 'docs.google.com', 'page.line.me']);
const PLATFORM_DOMAINS = Object.freeze(['amazonaws.com']);

/** The part of the BrandIndex API (engine.brandIndex) the service worker uses. */
const brandIndex = Object.freeze({
  isUserContentHost: (hostname) => USER_CONTENT_HOSTS.some((host) => hostname === host || hostname.endsWith(`.${host}`)),
  isPlatformDomain: (registrableDomain) => PLATFORM_DOMAINS.includes(registrableDomain),
});

const levelOf = (score) => (score >= 70 ? 'high' : score >= 40 ? 'medium' : score >= 20 ? 'low' : 'safe');

/**
 * @param {string} url
 * @param {{demoMode?: boolean}} [options]
 */
export function fakeParseHost(url, { demoMode = false } = {}) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { skip: true, reason: 'invalid_url' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return { skip: true, reason: 'not_http' };
  let hostname = parsed.hostname.toLowerCase();
  let isDemo = false;
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    if (!demoMode) return { skip: true, reason: 'local_or_private' };
    hostname = hostname.slice(0, -'.localhost'.length);
    if (!hostname.includes('.')) return { skip: true, reason: 'local_or_private' };
    isDemo = true;
  }
  if (/^[\d.]+$/.test(hostname) || hostname.startsWith('[') || !hostname.includes('.')) {
    return { skip: true, reason: 'local_or_private' };
  }
  const labels = hostname.split('.');
  const suffixLength = TWO_LEVEL_SUFFIXES.has(labels.slice(-2).join('.')) ? 2 : 1;
  if (labels.length <= suffixLength) return { skip: true, reason: 'no_registrable_domain' };
  const registrableDomain = labels.slice(-(suffixLength + 1)).join('.');
  const normalized = new URL(parsed.href);
  normalized.hostname = hostname;
  return {
    url: normalized.href,
    hostname,
    unicodeHostname: domainToUnicode(hostname),
    registrableDomain,
    unicodeRegistrableDomain: domainToUnicode(registrableDomain),
    isDemo,
  };
}

/**
 * Creates the fake engine plus a factory that records how often it was built.
 * @returns {{factory: (data: object) => object, engine: object, calls: object[], factoryCalls: object[]}}
 */
export function createFakeEngine() {
  const calls = [];
  const factoryCalls = [];

  const engine = {
    parseHost: fakeParseHost,
    brandIndex,
    analyze({ url, signals = null, reputation = null, context = {} }) {
      calls.push({ url, signals, reputation, context });
      const host = fakeParseHost(url, { demoMode: context.demoMode });
      if (host.skip) {
        const error = new Error(`not analysed (${host.reason})`);
        error.code = 'SCAMSENSE_SKIP';
        throw error;
      }
      if (signals && signals.text === 'THROW') throw new Error('engine failure on hostile signals');
      const siteBrand = OFFICIAL_DOMAINS[host.registrableDomain] ?? null;
      const official = brandIndex.isUserContentHost(host.hostname) ? null : siteBrand;
      const findings = (DOMAIN_RULES[host.registrableDomain] ?? []).map((finding) => ({ ...finding, evidence: { url } }));
      if (signals && Array.isArray(signals.inputs) && signals.inputs.some((input) => input.type === 'password')) {
        findings.push({ id: 'password_field', layer: 'page', points: 15, severity: 'medium', title: '頁面要求輸入密碼', detail: '', evidence: {} });
      }
      if (signals && signals.text === PHISHING_TEXT) {
        findings.push({ id: 'brand_impersonation', layer: 'page', points: 70, severity: 'high', title: '頁面假冒知名品牌', detail: '', evidence: {} });
      }
      const rep = reputation && reputation.domain === host.registrableDomain ? reputation : null;
      if (rep && rep.rdap && typeof rep.rdap.age_days === 'number' && rep.rdap.age_days < 30) {
        findings.push({ id: 'new_domain', layer: 'reputation', points: 30, severity: 'high', title: '網域註冊未滿 30 天', detail: '', evidence: {} });
      }
      const backendChecked = rep !== null && rep.blocklist && rep.blocklist.status === 'ok';
      const listed = backendChecked ? rep.blocklist.listed === true : Boolean(context.localBlocklist && context.localBlocklist.listed) && !siteBrand;
      if (listed) {
        findings.push({ id: 'blocklist_165', layer: 'reputation', points: 100, severity: 'critical', title: '列於 165 詐騙網站清單', detail: '', evidence: {} });
      }
      const critical = findings.some((finding) => finding.severity === 'critical');
      const trusted = !critical && (official !== null || context.userAllowlisted === true);
      const score = trusted ? 0 : Math.min(100, findings.reduce((sum, finding) => sum + finding.points, 0));
      const verdict = {
        engineVersion: 'fake-1',
        url: host.url,
        hostname: host.hostname,
        unicodeHostname: host.unicodeHostname,
        registrableDomain: host.registrableDomain,
        unicodeRegistrableDomain: host.unicodeRegistrableDomain,
        score,
        level: levelOf(score),
        officialBrand: official && !critical ? { ...official } : null,
        findings: trusted ? [] : findings,
        positives: [],
        facts: { sensitive: { password: 0 }, pageUrl: url },
        needsReputation: false,
        usedSignals: signals !== null,
        usedReputation: rep !== null,
        analyzedAt: new Date(context.now ?? 0).toISOString(),
        elapsedMs: 1.5,
        sensitivity: context.sensitivity,
        isDemo: host.isDemo,
        userAllowlisted: context.userAllowlisted === true,
      };
      verdict.needsReputation = score >= 25 && !verdict.officialBrand && !verdict.userAllowlisted && !host.isDemo;
      return verdict;
    },
  };

  return {
    engine,
    calls,
    factoryCalls,
    factory(data) {
      factoryCalls.push(data);
      return engine;
    },
  };
}
