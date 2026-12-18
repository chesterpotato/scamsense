/**
 * Brand index: official domains, brand tokens and brand keywords (design spec
 * §4.1), plus the look-alike matcher of §3.1.
 *
 * Let L be an official label (official registrable domain minus its public
 * suffix), S the visited host's `sld` and U its `unicodeSld`. The matcher checks
 * every brand except when the visited registrable domain is official for ANY
 * brand, and returns at most one match per brand: the strongest by rule points.
 *
 * Interpretation notes (spec §3.1 / §4.1 leave these open):
 * - `lookalike_subdomain` also matches the full official domain appearing as
 *   consecutive subdomain labels ("line.me.verify.top"), which keeps generic
 *   labels such as "line" usable without matching every "line.<anything>"; and it
 *   also applies the homoglyph skeleton test to subdomain labels.
 * - A brand without a `tokens` array gets tokens derived from its official labels
 *   (same length/generic rules); an explicit empty array means "no tokens".
 * - Official labels that are generic tokens are no `lookalike_typo` targets, and
 *   the hyphen-free comparison needs a hyphen-free label of at least
 *   `typoDistance1MinLength` characters.
 * - A `lookalikeStopWords` entry that is the whole `sld` also silences
 *   `lookalike_combo_typo` (not only a whole part), and a stop-word subdomain
 *   label is skipped by every per-label subdomain test.
 */
import { DEFAULT_CONFIG } from './config.js';
import { getPublicSuffix, getRegistrableDomain } from './psl.js';
import { toASCII, toUnicode } from './punycode.js';
import { damerauLevenshtein } from './similarity.js';
import { createKeywordMatcher } from './text.js';

/** Look-alike types, strongest first (used to break ties between equal points). */
export const LOOKALIKE_TYPES = Object.freeze([
  'lookalike_homoglyph',
  'lookalike_typo',
  'lookalike_combo',
  'lookalike_subdomain',
  'lookalike_combo_typo',
  'lookalike_tld_swap',
]);

const BRAND_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const TOKEN = /^[a-z0-9][a-z0-9-]*$/;
const HOSTNAME = /^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$/;
const PART_SEPARATORS = /[-0-9]+/;
const MAX_KEYWORD_LENGTH = 100;
const MAX_LIST_ITEMS = 20_000;
/** Official domains have at most this many labels (e.g. "post.gov.tw" has 3). */
const MAX_OFFICIAL_DOMAIN_LABELS = 4;

/**
 * @typedef {object} Brand
 * @property {string} id
 * @property {string} name
 * @property {string} nameEn
 * @property {string} category
 * @property {string[]} domains       official registrable domains (ASCII), look-alike targets
 * @property {string[]} infraDomains  official too, but never look-alike targets
 * @property {string[]} keywords
 * @property {string[]} tokens
 * @property {string[]} noTypo        official labels excluded from lookalike_typo
 * @property {boolean} tldSwap        false disables lookalike_tld_swap
 * @property {boolean} ubiquitousEmbeds
 *
 * @typedef {object} LookalikeMatch
 * @property {string} type       one of LOOKALIKE_TYPES
 * @property {string} brandId
 * @property {string} brandName
 * @property {string} official   the official domain that was imitated
 * @property {string} token      brand token or official label that matched
 * @property {string} matched    the part of the visited host that matched
 * @property {number} distance   edit distance (0 when not applicable)
 */

function cleanString(value, max = 200) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

function listOf(value) {
  return Array.isArray(value) ? value.slice(0, MAX_LIST_ITEMS) : [];
}

function lowerStrings(value) {
  return listOf(value)
    .filter((item) => typeof item === 'string')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function partsOf(label) {
  return label.split(PART_SEPARATORS).filter((part) => part !== '');
}

function cleanHostname(raw) {
  if (typeof raw !== 'string') return null;
  let host = raw.trim().toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  host = toASCII(host);
  return host.length <= 253 && HOSTNAME.test(host) ? host : null;
}

function normalizeDomain(raw, psl) {
  const host = cleanHostname(raw);
  return host === null ? null : getRegistrableDomain(host, psl);
}

/**
 * Creates the brand index from brands.json (spec §4.1). Malformed brands,
 * domains and tokens are skipped rather than rejected, so a partially broken
 * data file degrades detection instead of disabling it; data-integrity tests
 * enforce the strict rules. A domain listed twice keeps its first owner.
 *
 * @param {object|null} brandsJson
 * @param {{psl: import('./psl.js').PslRules, skeleton: (s: string) => string, config?: object}} options
 * @returns {BrandIndex}
 */
export function createBrandIndex(brandsJson, { psl, skeleton, config = DEFAULT_CONFIG } = {}) {
  if (!psl) throw new TypeError('createBrandIndex: options.psl is required');
  if (typeof skeleton !== 'function') throw new TypeError('createBrandIndex: options.skeleton is required');
  const guards = config.lookalike;
  const source = brandsJson !== null && typeof brandsJson === 'object' ? brandsJson : {};
  const genericTokens = new Set(lowerStrings(source.genericTokens));
  const stopWords = new Set(lowerStrings(source.lookalikeStopWords));
  const platformDomains = new Set(listOf(source.platformDomains).map(cleanHostname).filter(Boolean));
  const userContentHosts = new Set(listOf(source.userContentHosts).map(cleanHostname).filter(Boolean));
  const isUsableToken = (token) => TOKEN.test(token) && token.length >= guards.wholePartTokenLength && !genericTokens.has(token);

  const brands = [];
  const brandById = new Map();
  const brandByDomain = new Map(); // domains and infraDomains
  const officialEntries = []; // one per look-alike target (brand.domains)
  const entryByDomain = new Map();
  const entriesByLabel = new Map();
  const skeletonIndex = new Map(); // skeleton(official unicode label) -> entries
  const tokenEntries = []; // { brand, brandLabels, token, official }
  const keywordOwners = []; // keyword list index -> brand
  const keywordList = [];
  const addTo = (map, key, value) => {
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(value);
  };

  for (const raw of listOf(source.brands)) {
    if (raw === null || typeof raw !== 'object') continue;
    const id = cleanString(raw.id, 64);
    if (!BRAND_ID.test(id) || brandById.has(id)) continue;
    const taken = new Set();
    const takeDomains = (list) => {
      const out = [];
      for (const value of listOf(list)) {
        const domain = normalizeDomain(value, psl);
        // Platform domains are never official (spec §4.1).
        if (domain === null || platformDomains.has(domain) || brandByDomain.has(domain) || taken.has(domain)) continue;
        taken.add(domain);
        out.push(domain);
      }
      return out;
    };
    const domains = takeDomains(raw.domains);
    if (domains.length === 0) continue;
    const infraDomains = takeDomains(raw.infraDomains);

    const splitDomain = (domain) => {
      const { suffix } = getPublicSuffix(domain, psl);
      return { domain, suffix, label: domain.slice(0, domain.length - suffix.length - 1) };
    };
    const labels = domains.map(splitDomain);
    const explicitTokens = Array.isArray(raw.tokens) ? raw.tokens : null;
    const tokens = [...new Set(lowerStrings(explicitTokens ?? labels.map((entry) => entry.label)))].filter(isUsableToken);
    const keywords = [...new Set(listOf(raw.keywords).map((k) => cleanString(k, MAX_KEYWORD_LENGTH)).filter(Boolean))];
    const noTypo = [...new Set(lowerStrings(raw.noTypo))];

    const brand = Object.freeze({
      id,
      name: cleanString(raw.name) || id,
      nameEn: cleanString(raw.nameEn),
      category: cleanString(raw.category, 40).toLowerCase(),
      domains: Object.freeze(domains),
      infraDomains: Object.freeze(infraDomains),
      keywords: Object.freeze(keywords),
      tokens: Object.freeze(tokens),
      noTypo: Object.freeze(noTypo),
      tldSwap: raw.tldSwap !== false,
      ubiquitousEmbeds: raw.ubiquitousEmbeds === true,
    });
    brands.push(brand);
    brandById.set(id, brand);
    for (const domain of [...domains, ...infraDomains]) brandByDomain.set(domain, brand);
    // S equal to any official label of the brand (infra included) is not a combo.
    const brandLabels = new Set([...labels, ...infraDomains.map(splitDomain)].map((entry) => entry.label));
    for (const { domain, suffix, label } of labels) {
      const unicodeLabel = toUnicode(label);
      const entry = {
        brand,
        brandLabels,
        domain,
        suffix,
        label,
        labelNoHyphen: label.replaceAll('-', ''),
        unicodeLabel,
        unicodeLength: [...unicodeLabel].length,
        // Generic labels ("books", "family", "cloud") have crowded edit-distance
        // neighbourhoods full of legitimate sites, so they are no typo targets.
        typoTarget: !noTypo.includes(label) && !genericTokens.has(label),
      };
      officialEntries.push(entry);
      entryByDomain.set(domain, entry);
      addTo(entriesByLabel, label, entry);
      addTo(skeletonIndex, skeleton(unicodeLabel), entry);
    }
    for (const token of tokens) tokenEntries.push({ brand, brandLabels, token, official: domains[0] });
    for (const keyword of keywords) {
      keywordList.push(keyword);
      keywordOwners.push(brand);
    }
  }

  const keywordMatcher = createKeywordMatcher(keywordList);
  const points = (type) => config.rules[type].points;
  const rankOf = (match) => [points(match.type), -LOOKALIKE_TYPES.indexOf(match.type)];
  const stronger = (a, b) => {
    const [pa, ta] = rankOf(a);
    const [pb, tb] = rankOf(b);
    return pa !== pb ? pa > pb : ta > tb;
  };
  const tokenMatches = (label, labelParts, token) =>
    token.length >= guards.tokenMinLength ? label.includes(token) : token.length === guards.wholePartTokenLength && labelParts.includes(token);

  function typoDistance(s, l) {
    if (Math.abs(s.length - l.length) > 2) return Infinity;
    const d = damerauLevenshtein(s, l, 2);
    if ((d === 1 && l.length >= guards.typoDistance1MinLength) || (d === 2 && l.length >= guards.typoDistance2MinLength)) return d;
    return Infinity;
  }

  /** Homoglyph, typo, TLD-swap, combo and combo-typo tests on the registrable label. */
  function matchRegistrableLabel(hostInfo, consider) {
    const s = hostInfo.sld;
    const u = hostInfo.unicodeSld;
    const stop = stopWords.has(s);

    for (const entry of skeletonIndex.get(skeleton(u)) ?? []) {
      if (u !== entry.unicodeLabel && entry.unicodeLength >= guards.homoglyphMinLength) {
        consider('lookalike_homoglyph', entry, entry.label, u);
      }
    }

    const sNoHyphen = s.replaceAll('-', '');
    for (const entry of officialEntries) {
      if (s === entry.label) {
        if (entry.brand.tldSwap && hostInfo.publicSuffix !== entry.suffix && entry.label.length >= guards.tldSwapMinLength && !genericTokens.has(entry.label)) {
          consider('lookalike_tld_swap', entry, entry.label, s);
        }
        continue;
      }
      if (stop || !entry.typoTarget) continue;
      let distance = typoDistance(s, entry.label);
      if (distance === Infinity && (sNoHyphen !== s || entry.labelNoHyphen !== entry.label)) {
        // Hyphen tricks ("ca-thay-bk"): compare without hyphens, report the true distance.
        // The hyphen-free label must still be long enough for a distance-1 typo ("7-11" vs "711" is not).
        const longEnough = entry.labelNoHyphen.length >= guards.typoDistance1MinLength;
        if ((sNoHyphen === entry.labelNoHyphen && longEnough) || typoDistance(sNoHyphen, entry.labelNoHyphen) !== Infinity) {
          distance = damerauLevenshtein(s, entry.label);
        }
      }
      if (distance !== Infinity) consider('lookalike_typo', entry, entry.label, s, distance);
    }
    if (stop) return;

    const parts = partsOf(s);
    for (const entry of tokenEntries) {
      const { token } = entry;
      if (!entry.brandLabels.has(s) && tokenMatches(s, parts, token)) consider('lookalike_combo', entry, token, s);
      if (token.length < guards.comboTypoMinLength) continue;
      for (const part of parts) {
        if (part !== token && !stopWords.has(part) && Math.abs(part.length - token.length) <= 1 && damerauLevenshtein(part, token, 1) === 1) {
          consider('lookalike_combo_typo', entry, token, part, 1);
        }
      }
    }
  }

  /** Brand tokens, official labels or official domains placed in the subdomain labels. */
  function matchSubdomainLabels(hostInfo, consider) {
    const subdomainLabels = Array.isArray(hostInfo.subdomainLabels) ? hostInfo.subdomainLabels : [];
    const unicodeLabels = String(hostInfo.unicodeHostname ?? '').split('.');
    subdomainLabels.forEach((label, i) => {
      if (!stopWords.has(label)) {
        const labelParts = partsOf(label);
        for (const entry of tokenEntries) {
          if (tokenMatches(label, labelParts, entry.token)) consider('lookalike_subdomain', entry, entry.token, label);
        }
        if (label.length >= guards.subdomainLabelMinLength && !genericTokens.has(label)) {
          for (const entry of entriesByLabel.get(label) ?? []) consider('lookalike_subdomain', entry, entry.label, label);
        }
        const unicodeLabel = unicodeLabels.length > i ? unicodeLabels[i] : label;
        for (const entry of skeletonIndex.get(skeleton(unicodeLabel)) ?? []) {
          if (unicodeLabel !== entry.unicodeLabel && entry.unicodeLength >= guards.homoglyphMinLength) {
            consider('lookalike_subdomain', entry, entry.label, unicodeLabel);
          }
        }
      }
      for (let n = 2; n <= MAX_OFFICIAL_DOMAIN_LABELS && i + n <= subdomainLabels.length; n++) {
        const sequence = subdomainLabels.slice(i, i + n).join('.');
        const entry = entryByDomain.get(sequence);
        if (entry !== undefined) consider('lookalike_subdomain', entry, entry.label, sequence);
      }
    });
  }

  /**
   * Returns the strongest look-alike match per brand for a visited host, sorted by
   * strength. Empty for IP hosts and for registrable domains that are official
   * for any brand. On platform domains (spec §4.1) only the subdomain test runs.
   * @param {import('./domain.js').HostInfo} hostInfo
   * @returns {LookalikeMatch[]}
   */
  function findLookalikes(hostInfo) {
    if (!hostInfo || hostInfo.isIp || typeof hostInfo.registrableDomain !== 'string') return [];
    if (brandByDomain.has(hostInfo.registrableDomain)) return [];
    const best = new Map();
    const consider = (type, entry, token, matched, distance = 0) => {
      const match = { type, brandId: entry.brand.id, brandName: entry.brand.name, official: entry.official ?? entry.domain, token, matched, distance };
      const current = best.get(match.brandId);
      if (current === undefined || stronger(match, current)) best.set(match.brandId, match);
    };
    if (!platformDomains.has(hostInfo.registrableDomain)) matchRegistrableLabel(hostInfo, consider);
    matchSubdomainLabels(hostInfo, consider);
    return [...best.values()].sort((a, b) => (stronger(a, b) ? -1 : stronger(b, a) ? 1 : 0));
  }

  /**
   * Brands whose tokens (long enough for `brand_in_path`) occur in a URL path.
   * @param {string} pathname
   * @returns {Array<{brandId: string, brandName: string, token: string, official: string}>}
   */
  function findPathBrands(pathname) {
    if (typeof pathname !== 'string' || pathname.length <= 1) return [];
    const path = pathname.slice(0, config.url.maxPathChars).toLowerCase();
    const seen = new Map();
    for (const entry of tokenEntries) {
      if (entry.token.length >= guards.pathTokenMinLength && !seen.has(entry.brand.id) && path.includes(entry.token)) {
        seen.set(entry.brand.id, { brandId: entry.brand.id, brandName: entry.brand.name, token: entry.token, official: entry.official });
      }
    }
    return [...seen.values()];
  }

  /**
   * Ids of brands whose keywords occur in a text (normalised + compact form).
   * @param {string} norm
   * @param {string} compact
   * @returns {string[]}
   */
  function matchKeywords(norm, compact) {
    const ids = [];
    for (const index of keywordMatcher.findAll(norm, compact)) {
      const { id } = keywordOwners[index];
      if (!ids.includes(id)) ids.push(id);
    }
    return ids;
  }

  /**
   * True for hosts where anyone can publish pages (spec §4.1 `userContentHosts`):
   * the listed hostname itself or any subdomain of it.
   * @param {string} hostname  ASCII, lower-case
   * @returns {boolean}
   */
  function isUserContentHost(hostname) {
    if (typeof hostname !== 'string' || userContentHosts.size === 0) return false;
    const labels = hostname.split('.');
    for (let i = 0; i < labels.length - 1; i++) {
      if (userContentHosts.has(labels.slice(i).join('.'))) return true;
    }
    return false;
  }

  /**
   * @typedef {object} BrandIndex
   * @property {ReadonlyArray<Brand>} brands
   * @property {number} size
   * @property {(id: string) => Brand|null} getBrand
   * @property {(registrableDomain: string) => Brand|null} officialBrandOf  domains and infraDomains
   * @property {(token: string) => boolean} isGenericToken
   * @property {(registrableDomain: string) => boolean} isPlatformDomain
   * @property {typeof isUserContentHost} isUserContentHost
   * @property {typeof findLookalikes} findLookalikes
   * @property {typeof findPathBrands} findPathBrands
   * @property {typeof matchKeywords} matchKeywords
   */
  return Object.freeze({
    brands: Object.freeze(brands),
    size: brands.length,
    getBrand: (id) => brandById.get(id) ?? null,
    officialBrandOf: (registrableDomain) => (typeof registrableDomain === 'string' ? brandByDomain.get(registrableDomain) ?? null : null),
    isGenericToken: (token) => genericTokens.has(String(token).toLowerCase()),
    isPlatformDomain: (registrableDomain) => platformDomains.has(registrableDomain),
    isUserContentHost,
    findLookalikes,
    findPathBrands,
    matchKeywords,
  });
}
