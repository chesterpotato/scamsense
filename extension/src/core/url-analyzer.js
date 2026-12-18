/**
 * URL layer (design spec §3.1): rules that need nothing but the address.
 *
 * Deviations from spec §3.1 (minimal, data/correctness driven):
 * - `suspicious_tld`: extension/data/tlds.json stores `suspiciousTlds` as a map
 *   TLD -> {ratio, ...} together with `suspiciousTldTiers` [{minRatio, points}];
 *   the points then come from the first tier the TLD's ratio reaches. The flat
 *   weight in config.js applies when the file uses the array form of the spec.
 * - `many_hyphens` and `digit_heavy` count characters of the Unicode label, so the
 *   "xn--" prefix and the digits of a punycode encoding do not count.
 * - `free_hosting` requires a strict subdomain of the hosting suffix, so the
 *   hosting provider's own site (e.g. wordpress.com) is not reported.
 */
import { DEFAULT_CONFIG } from './config.js';
import { displayFeature } from './domain-model.js';
import { createFinding } from './messages.js';
import { capGroupPoints } from './scorer.js';
import { hasMixedScripts, scriptsOf } from './similarity.js';

const CONFUSABLE_ALPHABETS = ['latin', 'cyrillic', 'greek', 'armenian'];
const LETTER = /\p{L}/u;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Prepares tlds.json (spec §4.3) for lookups.
 * @param {object|null} tldsJson
 * @returns {{suspicious: Map<string, number|null>, tiers: Array<{minRatio: number, points: number}>, freeHosting: Set<string>}}
 */
export function prepareTlds(tldsJson) {
  const source = isPlainObject(tldsJson) ? tldsJson : {};
  const suspicious = new Map();
  if (Array.isArray(source.suspiciousTlds)) {
    for (const tld of source.suspiciousTlds) if (typeof tld === 'string' && tld !== '') suspicious.set(tld.toLowerCase(), null);
  } else if (isPlainObject(source.suspiciousTlds)) {
    for (const [tld, info] of Object.entries(source.suspiciousTlds)) {
      const ratio = isPlainObject(info) && typeof info.ratio === 'number' && Number.isFinite(info.ratio) ? info.ratio : null;
      suspicious.set(tld.toLowerCase(), ratio);
    }
  }
  const tiers = (Array.isArray(source.suspiciousTldTiers) ? source.suspiciousTldTiers : [])
    .filter((tier) => isPlainObject(tier) && Number.isFinite(tier.minRatio) && Number.isFinite(tier.points) && tier.points > 0)
    .map((tier) => ({ minRatio: tier.minRatio, points: tier.points }))
    .sort((a, b) => b.minRatio - a.minRatio);
  const freeHosting = new Set(
    (Array.isArray(source.freeHostingSuffixes) ? source.freeHostingSuffixes : [])
      .filter((suffix) => typeof suffix === 'string' && suffix.includes('.'))
      .map((suffix) => suffix.toLowerCase().replace(/^\.+|\.+$/g, '')),
  );
  return Object.freeze({ suspicious, tiers, freeHosting });
}

function suspiciousTldPoints(tld, tlds, rule) {
  if (!tlds.suspicious.has(tld)) return null;
  const ratio = tlds.suspicious.get(tld);
  if (ratio === null || tlds.tiers.length === 0) return { points: rule.points, ratio: null };
  const tier = tlds.tiers.find((t) => ratio >= t.minRatio);
  return tier ? { points: tier.points, ratio } : null;
}

function freeHostingSuffix(hostname, freeHosting) {
  const labels = hostname.split('.');
  for (let i = 1; i < labels.length; i++) {
    const suffix = labels.slice(i).join('.');
    if (freeHosting.has(suffix)) return suffix;
  }
  return null;
}

function count(text, predicate) {
  let total = 0;
  for (const ch of text) if (predicate(ch)) total++;
  return total;
}

/**
 * Runs the URL-layer rules on a parsed host.
 *
 * @param {import('./domain.js').HostInfo} hostInfo
 * @param {object} ctx
 * @param {object} [ctx.config]         engine config (DEFAULT_CONFIG)
 * @param {object} [ctx.brandIndex]     from createBrandIndex(); brand rules are skipped without it
 * @param {object} [ctx.tlds]           from prepareTlds()
 * @param {object|null} [ctx.domainModel] from createDomainModel()
 * @param {object|null} [ctx.officialBrand] brand this site officially belongs to (skips impersonation rules)
 * @param {object|null} [ctx.siteBrand]  brand owning the registrable domain; differs from officialBrand
 *   only on user-content hosts (spec §4.1), where look-alike and domain-model rules stay off
 *   because the registrable domain is genuine. Defaults to officialBrand.
 * @param {Array} [ctx.lookalikes]      precomputed brandIndex.findLookalikes(hostInfo)
 * @returns {Array<object>} findings
 */
export function analyzeUrl(hostInfo, ctx = {}) {
  if (!isPlainObject(hostInfo) || hostInfo.skip === true || typeof hostInfo.hostname !== 'string') {
    throw new TypeError('analyzeUrl: hostInfo must come from parseHostInfo()');
  }
  const config = ctx.config ?? DEFAULT_CONFIG;
  const { brandIndex = null, tlds = null, domainModel = null, officialBrand = null } = ctx;
  const siteBrand = ctx.siteBrand ?? officialBrand;
  const rules = config.rules;
  const findings = [];
  const add = (id, rule, params, evidence) => findings.push(createFinding(id, 'url', rule, params, evidence));
  const domain = hostInfo.unicodeRegistrableDomain ?? hostInfo.unicodeHostname;

  if (siteBrand === null && brandIndex !== null) {
    const lookalikes = Array.isArray(ctx.lookalikes) ? ctx.lookalikes : brandIndex.findLookalikes(hostInfo);
    const group = lookalikes.map((m) =>
      createFinding(
        m.type,
        'url',
        rules[m.type],
        { domain, asciiDomain: hostInfo.registrableDomain, brand: m.brandName, official: m.official, token: m.token, matched: m.matched, distance: m.distance },
        { brandId: m.brandId, brandName: m.brandName, official: m.official, token: m.token, matched: m.matched, distance: m.distance },
      ),
    );
    findings.push(...capGroupPoints(group, config.scoring.lookalikeGroupCap));
  }
  if (officialBrand === null && brandIndex !== null) {
    const pathBrands = brandIndex.findPathBrands(hostInfo.pathname).filter((b) => b.brandId !== siteBrand?.id);
    if (pathBrands.length > 0) {
      const [first] = pathBrands;
      add('brand_in_path', rules.brand_in_path, { brand: first.brandName, token: first.token, official: first.official }, {
        brandId: first.brandId,
        token: first.token,
        official: first.official,
        brandIds: pathBrands.map((b) => b.brandId),
      });
    }
  }

  const mixedLabel = String(hostInfo.unicodeHostname ?? '').split('.').find(hasMixedScripts);
  if (mixedLabel !== undefined) {
    const scripts = CONFUSABLE_ALPHABETS.filter((script) => scriptsOf(mixedLabel).has(script));
    add('idn_mixed_script', rules.idn_mixed_script, { label: mixedLabel, scripts }, { label: mixedLabel, scripts });
  }
  if (hostInfo.hasPunycode) {
    add('punycode_domain', rules.punycode_domain, { host: hostInfo.unicodeHostname, asciiHost: hostInfo.hostname }, { hostname: hostInfo.hostname });
  }
  if (typeof hostInfo.username === 'string' && hostInfo.username !== '') {
    add('userinfo_in_url', rules.userinfo_in_url, { username: hostInfo.username, host: hostInfo.unicodeHostname }, { username: hostInfo.username.slice(0, 100) });
  }
  if (hostInfo.port && !config.url.standardPorts.includes(hostInfo.port) && !hostInfo.isDemo) {
    add('nonstandard_port', rules.nonstandard_port, { port: hostInfo.port }, { port: hostInfo.port });
  }
  if (hostInfo.isIp) {
    add('ip_host', rules.ip_host, { host: hostInfo.hostname }, { ipVersion: hostInfo.ipVersion });
    return findings;
  }

  const labels = hostInfo.hostname.split('.');
  const tld = labels[labels.length - 1];
  const tldHit = tlds ? suspiciousTldPoints(tld, tlds, rules.suspicious_tld) : null;
  if (tldHit !== null) {
    const ratio = tldHit.ratio === null ? null : Math.round(tldHit.ratio);
    add('suspicious_tld', { points: tldHit.points, severity: rules.suspicious_tld.severity }, { tld, ratio }, { tld, ratio: tldHit.ratio });
  }
  const hosting = tlds ? freeHostingSuffix(hostInfo.hostname, tlds.freeHosting) : null;
  if (hosting !== null) add('free_hosting', rules.free_hosting, { suffix: hosting }, { suffix: hosting });

  const subdomains = hostInfo.subdomainLabels.length;
  if (subdomains >= config.url.deepSubdomainMinLabels) {
    add('deep_subdomain', rules.deep_subdomain, { domain, count: subdomains }, { count: subdomains });
  }
  if (hostInfo.hostname.length > config.url.longHostnameMaxLength) {
    add('long_hostname', rules.long_hostname, { length: hostInfo.hostname.length }, { length: hostInfo.hostname.length });
  }
  const label = hostInfo.unicodeSld;
  const hyphens = count(label, (ch) => ch === '-');
  if (hyphens >= config.url.manyHyphensMin) add('many_hyphens', rules.many_hyphens, { domain, count: hyphens }, { count: hyphens });
  const digits = count(label, (ch) => ch >= '0' && ch <= '9');
  const letters = count(label, (ch) => LETTER.test(ch));
  if (digits >= config.url.digitHeavyMinDigits && letters >= config.url.digitHeavyMinLetters) {
    add('digit_heavy', rules.digit_heavy, { domain, count: digits }, { digits, letters });
  }

  if (domainModel !== null && siteBrand === null) {
    const result = domainModel.score(hostInfo);
    const tiers = [...rules.domain_pattern_model.tiers].sort((a, b) => domainModel.thresholds[b.threshold] - domainModel.thresholds[a.threshold]);
    const tier = result === null ? undefined : tiers.find((t) => result.p >= domainModel.thresholds[t.threshold]);
    if (tier !== undefined) {
      add(
        'domain_pattern_model',
        { points: tier.points, severity: tier.severity },
        { domain, features: result.topFeatures.map((f) => displayFeature(f.feature)), percent: Math.round(result.p * 100) },
        { p: Math.round(result.p * 10000) / 10000, tier: tier.threshold, topFeatures: result.topFeatures, modelVersion: domainModel.version },
      );
    }
  }
  return findings;
}
