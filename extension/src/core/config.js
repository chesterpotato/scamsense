/**
 * Detection configuration of the ScamSense core engine.
 *
 * Every weight, threshold and limit used by the detection rules lives here
 * (design spec §2.6–§2.9 and §3) so that evaluation can tune them in one place
 * through `createEngine(data, overrides)`. The values are the initial weights of
 * the spec; any change made during evaluation must be recorded in
 * docs/evaluation-report.md.
 */

/** Verdict levels in increasing order of risk. */
export const LEVELS = Object.freeze(['safe', 'low', 'medium', 'high']);

/** Severities a finding can carry, most severe first. */
export const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

/** Score thresholds per sensitivity (spec §2.6). A score below `low` is `safe`. */
export const SENSITIVITY_PRESETS = deepFreeze({
  strict: { high: 60, medium: 35, low: 15 },
  balanced: { high: 70, medium: 40, low: 20 },
  relaxed: { high: 80, medium: 50, low: 25 },
});

const rule = (points, severity) => ({ points, severity });

/** Default engine configuration. Deep-frozen; use `mergeConfig` to derive variants. */
export const DEFAULT_CONFIG = deepFreeze({
  defaultSensitivity: 'balanced',
  sensitivityPresets: SENSITIVITY_PRESETS,

  scoring: {
    /** Any critical finding (165 list, Safe Browsing) lifts the score to at least this. */
    criticalFloor: 95,
    /** Total points of all look-alike findings (one per brand) are capped here. */
    lookalikeGroupCap: 60,
    /** Total points of the `scam_phrases_*` findings are capped here ... */
    lexiconGroupCap: 45,
    /** ... or here when the page asks for sensitive data. */
    lexiconGroupCapWithSensitiveFields: 60,
  },

  /**
   * shouldQueryReputation(): local score threshold before a domain is sent to the
   * backend (spec §2.8, SS-CORE-04). High-risk financial/identity fields (`card`, `otp`,
   * `nationalId`, `bankAccount`) always qualify; a bare `password` field (3 pts) cannot
   * reach even the strict medium threshold (35) via RDAP age (+30 max), so password-only
   * pages require at least one additional signal (`minScoreWithPassword`: 10).
   */
  reputationQuery: {
    minScore: 15,
    minScoreWithPassword: 10,
    directSensitiveFields: ['card', 'otp', 'nationalId', 'bankAccount'],
  },

  rules: {
    // URL layer (spec §3.1)
    lookalike_homoglyph: rule(55, 'high'),
    lookalike_typo: rule(45, 'high'),
    lookalike_tld_swap: rule(30, 'medium'),
    lookalike_combo: rule(35, 'medium'),
    lookalike_combo_typo: rule(30, 'medium'),
    lookalike_subdomain: rule(35, 'medium'),
    brand_in_path: rule(8, 'low'),
    idn_mixed_script: rule(20, 'medium'),
    punycode_domain: rule(3, 'info'),
    ip_host: rule(25, 'medium'),
    userinfo_in_url: rule(15, 'medium'),
    /** Flat weight, used when tlds.json carries no ratio tiers (`suspiciousTldTiers`). */
    suspicious_tld: rule(10, 'low'),
    free_hosting: rule(10, 'low'),
    deep_subdomain: rule(8, 'low'),
    long_hostname: rule(5, 'low'),
    many_hyphens: rule(6, 'low'),
    digit_heavy: rule(4, 'low'),
    nonstandard_port: rule(5, 'low'),
    /** Tiers refer to the probability thresholds stored in domain-model.json (spec §2.9). */
    domain_pattern_model: {
      tiers: [
        { threshold: 'high', points: 30, severity: 'high' },
        { threshold: 'medium', points: 20, severity: 'medium' },
        { threshold: 'low', points: 10, severity: 'low' },
      ],
    },

    // Page layer (spec §3.2)
    brand_impersonation_form: rule(45, 'high'),
    brand_claim_unofficial: rule(15, 'medium'),
    brand_mention_sensitive: rule(10, 'low'),
    lookalike_and_claim: rule(15, 'high'),
    brand_resource_hotlink: rule(20, 'medium'),
    sensitive_card: rule(12, 'medium'),
    sensitive_card_full: rule(8, 'medium'),
    sensitive_otp: rule(10, 'medium'),
    sensitive_id: rule(6, 'low'),
    sensitive_password: rule(3, 'info'),
    sensitive_combo: rule(15, 'high'),
    cross_domain_form: rule(15, 'medium'),
    insecure_sensitive_form: rule(15, 'medium'),
    /** Points of each `scam_phrases_<category>` come from lexicon.json; this is the severity. */
    scam_phrases: { severity: 'medium' },
    scam_phrases_multi: rule(10, 'medium'),
    contact_push: rule(15, 'medium'),
    apk_download: rule(15, 'medium'),
    null_links: rule(8, 'low'),
    meta_refresh_external: rule(5, 'low'),
    taiwan_action: rule(70, 'high'),
    awareness_context: rule(-15, 'info'),

    // Reputation layer (spec §3.3)
    blocklist_165: rule(100, 'critical'),
    safe_browsing: rule(100, 'critical'),
    /** First tier whose `maxAgeDays` exceeds the domain age applies. */
    young_domain: {
      tiers: [
        { maxAgeDays: 30, points: 30, severity: 'high' },
        { maxAgeDays: 90, points: 20, severity: 'medium' },
        { maxAgeDays: 180, points: 12, severity: 'low' },
        { maxAgeDays: 365, points: 6, severity: 'low' },
      ],
    },
    domain_on_hold: rule(20, 'medium'),
    /** First tier whose `minAgeDays` the domain age reaches applies (5 y, 2 y). */
    old_domain: {
      tiers: [
        { minAgeDays: 1826, points: -15, severity: 'info' },
        { minAgeDays: 730, points: -8, severity: 'info' },
      ],
    },

    // Overrides (spec §2.7): the score is forced to 0, so these carry no points.
    official_domain: rule(0, 'info'),
    user_allowlisted: rule(0, 'info'),
  },

  /** Length guards of the brand look-alike rules (spec §3.1). */
  lookalike: {
    homoglyphMinLength: 4,
    typoDistance1MinLength: 5,
    typoDistance2MinLength: 10,
    tldSwapMinLength: 5,
    /** Brand tokens at least this long match as substrings. */
    tokenMinLength: 5,
    /** Brand tokens of exactly this length only match a whole hyphen/digit-delimited part. */
    wholePartTokenLength: 4,
    comboTypoMinLength: 6,
    pathTokenMinLength: 5,
    /** An official label equal to a subdomain label must be at least this long. */
    subdomainLabelMinLength: 4,
  },

  url: {
    deepSubdomainMinLabels: 4,
    /** `long_hostname` fires when the hostname is longer than this. */
    longHostnameMaxLength: 50,
    manyHyphensMin: 3,
    digitHeavyMinDigits: 4,
    digitHeavyMinLetters: 3,
    standardPorts: ['80', '443'],
    /** Only this many characters of the path are searched for brand tokens. */
    maxPathChars: 2048,
  },

  page: {
    maxClaimedBrands: 2,
    maxMentionedBrands: 2,
    hotlinkMinImages: 2,
    sensitiveComboMin: 3,
    nullLinksMinTotal: 10,
    nullLinksMinRatio: 0.5,
    awarenessMinTerms: 3,
    multiCategoryMin: 3,
    multiExcludedCategories: ['urgency'],
    contactPushCategories: ['investment', 'gambling_crypto', 'job_task'],
    contactPushMinPhrases: 2,
    /**
     * Brands that legitimately show up on many sites: those with `ubiquitousEmbeds`
     * (social login buttons, app-store badges) and those in these categories
     * (payment providers, and the convenience stores and couriers listed as
     * shipping options on Taiwanese checkout pages). They are only "claimed" in
     * `embeddedBrandClaimZones`, never count as a mere mention, and their
     * favicons/images are no hotlink evidence.
     */
    embeddedBrandCategories: ['payment', 'convenience', 'logistics'],
    embeddedBrandClaimZones: ['title', 'og'],
    /** Forms may post to official domains of brands in these categories. */
    formTargetExemptCategories: ['payment', 'bank'],
    /** Used for lexicon categories that carry no valid `weight`. */
    defaultLexiconWeight: { first: 10, each: 5, cap: 25 },
    /** Distinct phrases kept per category in PageFacts and evidence. */
    maxPhrasesPerCategory: 10,
  },

  reputation: {
    /** RDAP statuses (lower-case, letters only) that mean the domain is suspended. */
    onHoldStatuses: ['clienthold', 'serverhold'],
  },
});

/**
 * Returns a deep-frozen copy of `base` with `overrides` merged in. Plain objects
 * merge recursively; arrays and scalars replace. Unknown keys and type changes
 * throw, so that a typo in an evaluation config cannot silently do nothing.
 *
 * @param {object} base
 * @param {object} [overrides]
 * @returns {object}
 */
export function mergeConfig(base, overrides) {
  if (overrides === undefined || overrides === null) return base;
  return deepFreeze(mergeInto(base, overrides, 'config'));
}

function mergeInto(base, overrides, path) {
  if (!isPlainObject(overrides)) throw new TypeError(`${path}: expected an object`);
  const out = {};
  for (const key of Object.keys(base)) out[key] = base[key];
  for (const key of Object.keys(overrides)) {
    const keyPath = `${path}.${key}`;
    if (!Object.hasOwn(base, key)) throw new TypeError(`${keyPath}: unknown configuration key`);
    const value = overrides[key];
    if (value === undefined) continue;
    const current = base[key];
    if (isPlainObject(current)) {
      out[key] = mergeInto(current, value, keyPath);
    } else if (Array.isArray(current)) {
      if (!Array.isArray(value)) throw new TypeError(`${keyPath}: expected an array`);
      out[key] = structuredCloneJson(value);
    } else if (typeof current === 'number') {
      if (typeof value !== 'number' || !Number.isFinite(value)) throw new TypeError(`${keyPath}: expected a finite number`);
      out[key] = value;
    } else if (typeof value !== typeof current) {
      throw new TypeError(`${keyPath}: expected a ${typeof current}`);
    } else {
      out[key] = value;
    }
  }
  return out;
}

function structuredCloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Freezes an object graph in place and returns it.
 * @template T
 * @param {T} value
 * @returns {T}
 */
export function deepFreeze(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) deepFreeze(value[key]);
  }
  return value;
}
