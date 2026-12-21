/**
 * ScamSense detection engine (design spec §2.1, §2.2, §2.5–§2.8).
 *
 * Pure and synchronous: all data is injected, nothing touches chrome.*, the DOM
 * or the network, so the same engine runs in the MV3 service worker, in Node
 * tests and in the evaluation scripts.
 *
 * Additive Verdict fields beyond spec §2.5: `sensitivity`, `isDemo` and
 * `userAllowlisted` (shouldQueryReputation() needs the last two, and the UI can
 * show them).
 *
 * When the official-brand or allow-list override of spec §2.7 applies (score 0,
 * level safe), the verdict lists no risk findings: none of them counts, and
 * showing "risks" next to "official site" would only confuse users. Positives
 * and page facts are kept.
 *
 * On a user-content host (spec §4.1, e.g. docs.google.com) `officialBrand` is
 * null, so the page rules run, while the brand owning the registrable domain
 * (the "site brand") keeps the URL look-alike rules off and is not counted as
 * impersonated by its own pages.
 */
import { DEFAULT_CONFIG, mergeConfig } from './config.js';
import { createBrandIndex } from './brand-index.js';
import { parseHostInfo } from './domain.js';
import { createDomainModel } from './domain-model.js';
import { createFinding } from './messages.js';
import { analyzePage, createLexicon, SENSITIVE_FORM_FIELDS } from './page-analyzer.js';
import { parsePsl } from './psl.js';
import { analyzeReputation, reputationMatchesHost, sanitizeReputation } from './reputation.js';
import { scoreFindings } from './scorer.js';
import { createSkeletonizer } from './similarity.js';
import { analyzeUrl, prepareTlds } from './url-analyzer.js';

/** Version of the detection rules, reported in every Verdict. */
export const ENGINE_VERSION = '1.1.0';

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function nowMs() {
  return typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now();
}

/** Largest time value a Date can hold (ECMA-262 §21.4.1.1). */
const MAX_TIME_MS = 8.64e15;

function normalizeContext(context, config) {
  const c = isPlainObject(context) ? context : {};
  const presets = config.sensitivityPresets;
  const validClock = typeof c.now === 'number' && Number.isFinite(c.now) && Math.abs(c.now) <= MAX_TIME_MS;
  return {
    demoMode: c.demoMode === true,
    sensitivity: typeof c.sensitivity === 'string' && Object.hasOwn(presets, c.sensitivity) ? c.sensitivity : config.defaultSensitivity,
    userAllowlisted: c.userAllowlisted === true,
    localBlocklist: isPlainObject(c.localBlocklist) ? c.localBlocklist : null,
    now: validClock ? c.now : Date.now(),
  };
}

function versionOf(json) {
  return isPlainObject(json) && typeof json.version === 'string' ? json.version : null;
}

/**
 * Builds an engine from the extension data files.
 *
 * @param {{brands: object|null, lexicon: object|null, tlds: object|null, confusables: object|null,
 *          pslText: string, domainModel?: object|null}} data
 *   parsed JSON files of extension/data/ plus the raw text of public_suffix_list.dat.
 *   Missing brands/lexicon/tlds degrade detection; `domainModel` null disables
 *   rule `domain_pattern_model`, and so does a malformed model (see `domainModelError`).
 * @param {object} [overrides]  partial config merged over DEFAULT_CONFIG (evaluation tuning)
 * @returns {Readonly<{parseHost: Function, analyze: Function, shouldQueryReputation: Function,
 *   brandIndex: object, config: object, domainModelError: string|null, dataVersions: object}>}
 */
export function createEngine(data, overrides) {
  if (!isPlainObject(data)) throw new TypeError('createEngine: data must be an object');
  if (typeof data.pslText !== 'string' || data.pslText === '') throw new TypeError('createEngine: data.pslText must be the text of public_suffix_list.dat');
  const config = mergeConfig(DEFAULT_CONFIG, overrides);
  const psl = parsePsl(data.pslText);
  const skeleton = createSkeletonizer(data.confusables);
  const brandIndex = createBrandIndex(data.brands, { psl, skeleton, config });
  const lexicon = createLexicon(data.lexicon, config);
  const tlds = prepareTlds(data.tlds);
  let domainModel = null;
  let domainModelError = null;
  if (data.domainModel !== null && data.domainModel !== undefined) {
    try {
      domainModel = createDomainModel(data.domainModel);
    } catch (error) {
      domainModelError = error.message;
    }
  }

  /**
   * Parses a URL into HostInfo, or `{skip: true, reason}` when it is not analysed.
   * @param {string} url
   * @param {{demoMode?: boolean}} [options]
   */
  function parseHost(url, { demoMode = false } = {}) {
    return parseHostInfo(url, { psl, demoMode: demoMode === true });
  }

  /**
   * True when the domain should be sent to the reputation backend (spec §2.8, SS-CORE-04):
   * not official, not trusted by the user, not a demo host, has a registrable domain,
   * and either already looks suspicious (`score >= minScore`), asks for financial/identity
   * fields (`card`, `otp`, `nationalId`, `bankAccount`), or asks for a password alongside
   * at least one other risk signal (`score >= minScoreWithPassword`).
   * @param {object} verdict
   * @returns {boolean}
   */
  function shouldQueryReputation(verdict) {
    if (!isPlainObject(verdict)) return false;
    if (verdict.officialBrand || verdict.userAllowlisted === true || verdict.isDemo === true) return false;
    if (typeof verdict.registrableDomain !== 'string' || verdict.registrableDomain === '') return false;
    const rq = config.reputationQuery;
    const score = typeof verdict.score === 'number' ? verdict.score : 0;
    if (score >= rq.minScore) return true;
    const sensitive = isPlainObject(verdict.facts) && isPlainObject(verdict.facts.sensitive) ? verdict.facts.sensitive : {};
    const directFields = rq.directSensitiveFields ?? SENSITIVE_FORM_FIELDS;
    if (directFields.some((kind) => typeof sensitive[kind] === 'number' && sensitive[kind] > 0)) return true;
    if (typeof sensitive.password === 'number' && sensitive.password > 0 && score >= (rq.minScoreWithPassword ?? rq.minScore)) {
      return true;
    }
    return false;
  }

  /**
   * Analyses a URL with optional page signals and reputation (spec §2.2).
   * Callers check parseHost() first; a URL that would be skipped throws.
   *
   * @param {{url: string, signals?: object|null, reputation?: object|null, context?: object}} input
   * @returns {object} Verdict (spec §2.5)
   * @throws {Error} with `code === 'SCAMSENSE_SKIP'` and `reason` for URLs that are not analysed
   */
  function analyze({ url, signals = null, reputation = null, context = {} } = {}) {
    const started = nowMs();
    const ctx = normalizeContext(context, config);
    const host = parseHost(url, { demoMode: ctx.demoMode });
    if (host.skip) {
      const error = new Error(`ScamSense: URL is not analysed (${host.reason})`);
      error.code = 'SCAMSENSE_SKIP';
      error.reason = host.reason;
      throw error;
    }

    const siteBrand = host.registrableDomain === null ? null : brandIndex.officialBrandOf(host.registrableDomain);
    const userContent = brandIndex.isUserContentHost(host.hostname);
    const officialBrand = userContent ? null : siteBrand;
    const lookalikes = siteBrand === null ? brandIndex.findLookalikes(host) : [];
    const findings = analyzeUrl(host, { config, brandIndex, tlds, domainModel, officialBrand, siteBrand, lookalikes });

    const usedSignals = isPlainObject(signals);
    let facts = null;
    if (usedSignals) {
      const page = analyzePage(host, signals, { config, brandIndex, lexicon, psl, officialBrand, siteBrand, lookalikes });
      findings.push(...page.findings);
      facts = page.facts;
    }

    const rep = sanitizeReputation(reputation);
    const usedReputation = rep !== null && reputationMatchesHost(rep, host);
    findings.push(
      ...analyzeReputation(usedReputation ? rep : null, {
        config,
        now: ctx.now,
        localBlocklist: ctx.localBlocklist,
        hostInfo: host,
        officialBrand: siteBrand,
        sharedHost: userContent || brandIndex.isPlatformDomain(host.registrableDomain),
      }),
    );

    const critical = findings.some((finding) => finding.severity === 'critical');
    const domain = host.unicodeRegistrableDomain ?? host.unicodeHostname;
    const overrides = [];
    if (!critical && officialBrand !== null) {
      overrides.push(createFinding('official_domain', 'url', config.rules.official_domain, { domain, brand: officialBrand.name }, { brandId: officialBrand.id }));
    }
    if (!critical && ctx.userAllowlisted) {
      overrides.push(createFinding('user_allowlisted', 'url', config.rules.user_allowlisted, { domain }, {}));
    }

    let { score, level } = scoreFindings(findings, config.sensitivityPresets[ctx.sensitivity], { criticalFloor: config.scoring.criticalFloor });
    const overridden = overrides.length > 0;
    if (overridden) {
      score = 0;
      level = 'safe';
    }

    const verdict = {
      engineVersion: ENGINE_VERSION,
      url: host.url,
      hostname: host.hostname,
      unicodeHostname: host.unicodeHostname,
      registrableDomain: host.registrableDomain,
      unicodeRegistrableDomain: host.unicodeRegistrableDomain,
      score,
      level,
      officialBrand: officialBrand === null ? null : { id: officialBrand.id, name: officialBrand.name },
      findings: overridden ? [] : findings.filter((f) => f.points > 0).sort((a, b) => b.points - a.points),
      positives: [...overrides, ...findings.filter((f) => f.points <= 0).sort((a, b) => a.points - b.points)],
      facts,
      needsReputation: false,
      usedSignals,
      usedReputation,
      analyzedAt: new Date(ctx.now).toISOString(),
      elapsedMs: 0,
      sensitivity: ctx.sensitivity,
      isDemo: host.isDemo,
      userAllowlisted: ctx.userAllowlisted,
    };
    verdict.needsReputation = shouldQueryReputation(verdict);
    verdict.elapsedMs = Math.round((nowMs() - started) * 1000) / 1000;
    return verdict;
  }

  return Object.freeze({
    parseHost,
    analyze,
    shouldQueryReputation,
    brandIndex,
    psl,
    config,
    domainModelError,
    dataVersions: Object.freeze({
      brands: versionOf(data.brands),
      lexicon: versionOf(data.lexicon),
      tlds: versionOf(data.tlds),
      domainModel: domainModel === null ? null : domainModel.version || null,
    }),
  });
}
