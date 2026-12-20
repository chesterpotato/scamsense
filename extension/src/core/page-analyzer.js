import { normalize as normalizePassage, localSignals } from './taiwan.js';
/**
 * Page layer (design spec §2.4, §3.2): judges the PageSignals extracted by the
 * content-script collector. The page is hostile input, so every signal is
 * re-validated here: wrong types count as absent, strings are truncated and
 * lists capped exactly like the collector is supposed to do.
 *
 * Deviations from spec §3.2 (minimal, to avoid false positives on benign pages):
 * - "Embedded" brands (ubiquitousEmbeds, or a category in
 *   config.page.embeddedBrandCategories such as payment providers) are only
 *   claimed in the title / og zones, never count as a mention, and are no hotlink
 *   evidence: social-login buttons, app-store badges and "powered by" payment
 *   logos appear on countless legitimate pages.
 * - `brand_impersonation_form` also requires <= maxClaimedBrands distinct claimed
 *   brands, like `brand_claim_unofficial`: checkout pages list many bank logos
 *   next to card fields.
 * - `cross_domain_form` exempts official domains of brands in
 *   config.page.formTargetExemptCategories (payment and bank): data posted to a
 *   real bank or payment gateway does not reach a scammer.
 */
import { DEFAULT_CONFIG } from './config.js';
import { isIPv4 } from './domain.js';
import { CATEGORY_LABELS, createFinding } from './messages.js';
import { getRegistrableDomain } from './psl.js';
import { capGroupPoints } from './scorer.js';
import { compactNormalized, compactText, createKeywordMatcher, normalizeText } from './text.js';

/** Field kinds counted in PageFacts.sensitive. */
export const FIELD_KINDS = Object.freeze(['password', 'card', 'cvv', 'expiry', 'otp', 'nationalId', 'bankAccount']);
/** Fields that make a page "ask for sensitive data" (spec §2.8, §3.2). */
export const SENSITIVE_FORM_FIELDS = Object.freeze(['password', 'card', 'otp', 'nationalId', 'bankAccount']);

const FIELD_PATTERNS = {
  card: /card.?(no|num)|cc.?num|cardnumber|卡號|信用卡號/,
  cvv: /cvv|cvc|csc|安全碼|末三碼|檢查碼/,
  expiry: /exp(iry|iration)?.?(date|month|year)?|有效期限|到期/,
  // Not plain 驗證碼: Taiwanese logins use 圖形驗證碼 captchas.
  otp: /otp|one.?time|簡訊驗證碼|動態密碼|一次性密碼|sms.?code|驗證簡訊/,
  nationalId: /身分證|身份證|national.?id|id.?no|idno|證號/,
  bankAccount: /銀行帳號|帳戶號碼|存款帳號|account.?(no|number)|iban/,
};
const NON_TEXT_INPUT_TYPES = new Set(['hidden', 'submit', 'button', 'reset', 'image', 'checkbox', 'radio', 'file', 'range', 'color']);
const IDENTITY_ZONES = ['title', 'og', 'heading', 'logo'];
const ZONES = [...IDENTITY_ZONES, 'text'];
const CONTACT_APPS = ['line', 'telegram', 'whatsapp'];
const CATEGORY_ID = /^[a-z][a-z0-9_]{0,39}$/;
const HOSTNAME = /^[a-z0-9_.-]{1,253}$/;
const AWARENESS = -1;

/** Spec §2.4 limits, re-applied to untrusted signals. */
const LIMITS = {
  title: 300,
  meta: 300,
  headings: 20,
  heading: 150,
  logos: 10,
  logo: 150,
  text: 20000,
  forms: 50,
  inputs: 200,
  inputField: 200,
  label: 80,
  url: 2048,
  favicons: 5,
  imageHosts: 20,
  maxCount: 1_000_000,
};

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function objectOf(value) {
  return isPlainObject(value) ? value : {};
}

function str(value, max) {
  if (typeof value !== 'string') return '';
  return value.length > max ? value.slice(0, max) : value;
}

function countOf(value) {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.min(Math.floor(value), LIMITS.maxCount) : 0;
}

function listOf(value, max) {
  return Array.isArray(value) ? value.slice(0, max) : [];
}

function hostCounts(value, max) {
  const out = [];
  let inspected = 0;
  for (const key in objectOf(value)) {
    if (out.length >= max || ++inspected > max * 4) break;
    if (!Object.hasOwn(value, key)) continue;
    const host = key.toLowerCase();
    if (HOSTNAME.test(host)) out.push([host, countOf(value[key])]);
  }
  return out;
}

function sanitizeInput(raw) {
  const input = objectOf(raw);
  const field = (value) => str(value, LIMITS.inputField);
  const parts = [field(input.name), field(input.id), field(input.placeholder), field(input.autocomplete), field(input.ariaLabel), str(input.label, LIMITS.label)];
  return {
    form: Number.isInteger(input.form) && input.form >= 0 && input.form < LIMITS.forms ? input.form : -1,
    type: str(input.type, 30).toLowerCase(),
    autocomplete: field(input.autocomplete).toLowerCase(),
    // Joined by newlines so that `.` in the field patterns cannot bridge two attributes.
    text: parts.map(normalizeText).filter(Boolean).join('\n'),
    visible: input.visible === true,
  };
}

function capInputs(rawInputs, max) {
  if (!Array.isArray(rawInputs)) return [];
  const bounded = rawInputs.slice(0, max * 4).map(sanitizeInput);
  if (bounded.length <= max) return bounded;
  // EXT-16: drop excess hidden inputs before visible/non-hidden controls when over the cap.
  let excess = bounded.length - max;
  const kept = [];
  for (const item of bounded) {
    if (excess > 0 && item.type === 'hidden') {
      excess -= 1;
      continue;
    }
    kept.push(item);
    if (kept.length >= max) break;
  }
  return kept;
}

/** Coerces untrusted PageSignals into a clean structure (unknown/wrong-typed parts become empty). */
function sanitizeSignals(raw) {
  const signals = objectOf(raw);
  const meta = objectOf(signals.meta);
  const links = objectOf(signals.links);
  const contact = objectOf(links.contact);
  const resources = objectOf(signals.resources);
  const total = countOf(links.total);
  return {
    title: str(signals.title, LIMITS.title),
    ogSiteName: str(meta.ogSiteName, LIMITS.meta),
    ogTitle: str(meta.ogTitle, LIMITS.meta),
    applicationName: str(meta.applicationName, LIMITS.meta),
    description: str(meta.description, LIMITS.meta),
    refresh: str(meta.refresh, LIMITS.meta),
    headings: listOf(signals.headings, LIMITS.headings).map((h) => str(h, LIMITS.heading)),
    logos: listOf(signals.logos, LIMITS.logos).map((l) => str(l, LIMITS.logo)),
    text: str(signals.text, LIMITS.text),
    forms: listOf(signals.forms, LIMITS.forms).map((f) => ({ action: str(objectOf(f).action, LIMITS.url) })),
    inputs: capInputs(signals.inputs, LIMITS.inputs),
    links: {
      total,
      nullCount: Math.min(countOf(links.nullCount), total),
      apk: countOf(links.apk),
      contact: Object.fromEntries(CONTACT_APPS.map((app) => [app, countOf(contact[app])])),
    },
    favicons: listOf(resources.favicons, LIMITS.favicons).map((u) => str(u, LIMITS.url)).filter(Boolean),
    imageHosts: hostCounts(resources.imageHosts, LIMITS.imageHosts),
  };
}

function classifyInput(input, hasCardField) {
  const kinds = [];
  if (!input.visible || NON_TEXT_INPUT_TYPES.has(input.type)) return kinds;
  const tokens = input.autocomplete.split(/\s+/);
  const text = input.text;
  if (input.type === 'password') kinds.push('password');
  if (tokens.includes('cc-number') || FIELD_PATTERNS.card.test(text)) kinds.push('card');
  if (tokens.includes('cc-csc') || FIELD_PATTERNS.cvv.test(text)) kinds.push('cvv');
  if (tokens.some((t) => t.startsWith('cc-exp')) || (hasCardField && FIELD_PATTERNS.expiry.test(text))) kinds.push('expiry');
  if (tokens.includes('one-time-code') || FIELD_PATTERNS.otp.test(text)) kinds.push('otp');
  if (FIELD_PATTERNS.nationalId.test(text)) kinds.push('nationalId');
  if (FIELD_PATTERNS.bankAccount.test(text)) kinds.push('bankAccount');
  return kinds;
}

/** Counts visible sensitive fields per kind and remembers which forms hold them. */
function classifyFields(inputs) {
  // Expiry wording is only trusted next to a card number field (spec §3.2).
  const hasCardField = inputs.some((input) => classifyInput(input, false).includes('card'));
  const counts = Object.fromEntries(FIELD_KINDS.map((kind) => [kind, 0]));
  const formFields = new Map(); // form index -> Set of sensitive form-field kinds
  for (const input of inputs) {
    for (const kind of classifyInput(input, hasCardField)) {
      counts[kind]++;
      if (input.form >= 0 && SENSITIVE_FORM_FIELDS.includes(kind)) {
        if (!formFields.has(input.form)) formFields.set(input.form, new Set());
        formFields.get(input.form).add(kind);
      }
    }
  }
  return { counts, formFields };
}

function textPair(value) {
  const norm = normalizeText(value);
  return { norm, compact: compactNormalized(norm) };
}

function joinPairs(pairs) {
  const kept = pairs.filter((pair) => pair.norm !== '');
  // Newlines keep phrases from matching across two separate texts.
  return { norm: kept.map((p) => p.norm).join('\n'), compact: kept.map((p) => p.compact).join('\n') };
}

function prepareTexts(signals) {
  const title = textPair(signals.title);
  const og = [signals.ogSiteName, signals.ogTitle, signals.applicationName].map(textPair);
  const headings = signals.headings.map(textPair);
  const text = textPair(signals.text);
  return {
    zones: {
      title,
      og: joinPairs(og),
      heading: joinPairs(headings.slice(0, 3)),
      logo: joinPairs(signals.logos.map(textPair)),
      text,
    },
    visible: joinPairs([title, ...headings, text]),
    all: joinPairs([title, ...og, textPair(signals.description), ...headings, text]),
  };
}

function validWeight(weight) {
  if (!isPlainObject(weight)) return null;
  const { first, each, cap } = weight;
  const ok = [first, each, cap].every((x) => typeof x === 'number' && Number.isFinite(x) && x >= 0);
  return ok ? Object.freeze({ first, each, cap }) : null;
}

/**
 * Prepares lexicon.json (spec §4.2): validates categories and weights and compiles
 * one matcher for all phrases and awareness terms.
 * @param {object|null} lexiconJson
 * @param {object} [config]
 * @returns {{categories: Array<{id: string, label: string, weight: {first: number, each: number, cap: number}}>,
 *            matcher: import('./text.js').KeywordMatcher, phrases: string[], owners: number[]}}
 */
export function createLexicon(lexiconJson, config = DEFAULT_CONFIG) {
  const source = objectOf(lexiconJson);
  const categories = [];
  const phrases = [];
  const owners = []; // phrase index -> category index, or AWARENESS
  const seen = new Set();
  const addPhrase = (phrase, owner) => {
    if (typeof phrase !== 'string') return;
    const text = phrase.trim().slice(0, 100);
    const key = `${owner}\u0000${compactText(text)}`;
    if (text === '' || seen.has(key)) return;
    seen.add(key);
    phrases.push(text);
    owners.push(owner);
  };
  for (const [id, raw] of Object.entries(objectOf(source.categories))) {
    if (!CATEGORY_ID.test(id) || !isPlainObject(raw)) continue;
    const label = typeof raw.label === 'string' && raw.label.trim() !== '' ? raw.label.trim().slice(0, 20) : CATEGORY_LABELS[id] ?? id;
    const index = categories.length;
    categories.push(Object.freeze({ id, label, weight: validWeight(raw.weight) ?? config.page.defaultLexiconWeight }));
    for (const phrase of listOf(raw.phrases, 5000)) addPhrase(phrase, index);
  }
  for (const term of listOf(source.awarenessTerms, 1000)) addPhrase(term, AWARENESS);
  return Object.freeze({ categories: Object.freeze(categories), matcher: createKeywordMatcher(phrases), phrases, owners });
}

function matchLexicon(text, lexicon) {
  const byCategory = new Map(); // category index -> phrases
  const awareness = [];
  for (const index of lexicon.matcher.findAll(text.norm, text.compact)) {
    const owner = lexicon.owners[index];
    if (owner === AWARENESS) {
      awareness.push(lexicon.phrases[index]);
    } else {
      if (!byCategory.has(owner)) byCategory.set(owner, []);
      byCategory.get(owner).push(lexicon.phrases[index]);
    }
  }
  const hits = [...byCategory.keys()].sort((a, b) => a - b).map((index) => ({ ...lexicon.categories[index], phrases: byCategory.get(index) }));
  return { hits, awareness };
}

function phrasePoints(weight, hits) {
  return Math.min(weight.cap, weight.first + weight.each * (hits - 1));
}

/** Registrable domain (or IP) a URL points to; demo hosts drop their ".localhost". */
function targetDomainOf(urlText, hostInfo, psl) {
  if (urlText === '') return null;
  let url;
  try {
    url = new URL(urlText, hostInfo.url);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  let host = url.hostname;
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (hostInfo.isDemo && host.endsWith('.localhost')) host = host.slice(0, -'.localhost'.length);
  if (host === '' || host.startsWith('[') || isIPv4(host)) return host || null;
  return getRegistrableDomain(host, psl) ?? host;
}

function refreshTarget(content) {
  const match = /url\s*=\s*(.+)$/i.exec(content);
  return match ? match[1].trim().replace(/^['"]|['"]$/g, '').trim() : '';
}

/**
 * Runs the page-layer rules.
 *
 * @param {import('./domain.js').HostInfo} hostInfo
 * @param {object} signals  PageSignals (spec §2.4); untrusted, any shape tolerated
 * @param {object} ctx
 * @param {object} [ctx.config]
 * @param {object} ctx.brandIndex  from createBrandIndex()
 * @param {object} ctx.lexicon     from createLexicon()
 * @param {object} ctx.psl         from parsePsl()
 * @param {object|null} [ctx.officialBrand]  brand this site officially belongs to (no impersonation rules)
 * @param {object|null} [ctx.siteBrand]  brand owning the registrable domain; on user-content hosts
 *   (spec §4.1) officialBrand is null but claims and resources of this brand are genuine.
 *   Defaults to officialBrand.
 * @param {Array} [ctx.lookalikes] URL look-alike matches (brandIndex.findLookalikes)
 * @returns {{findings: Array<object>, facts: object}}
 */
export function analyzePage(hostInfo, signals, ctx = {}) {
  if (!isPlainObject(hostInfo) || hostInfo.skip === true || typeof hostInfo.hostname !== 'string') {
    throw new TypeError('analyzePage: hostInfo must come from parseHostInfo()');
  }
  const { brandIndex, lexicon, psl, officialBrand = null } = ctx;
  if (!brandIndex || !lexicon || !psl) throw new TypeError('analyzePage: ctx.brandIndex, ctx.lexicon and ctx.psl are required');
  const siteBrandId = (ctx.siteBrand ?? officialBrand)?.id ?? null;
  const config = ctx.config ?? DEFAULT_CONFIG;
  const lookalikes = Array.isArray(ctx.lookalikes) ? ctx.lookalikes : [];
  const { rules, page } = config;
  const findings = [];
  const add = (id, rule, params, evidence) => findings.push(createFinding(id, 'page', rule, params, evidence));

  const s = sanitizeSignals(signals);
  const texts = prepareTexts(s);
  const { counts, formFields } = classifyFields(s.inputs);
  const sensitiveFields = SENSITIVE_FORM_FIELDS.filter((kind) => counts[kind] > 0);
  const hasSensitive = sensitiveFields.length > 0;
  const domain = hostInfo.unicodeRegistrableDomain ?? hostInfo.unicodeHostname;
  const pageDomain = hostInfo.registrableDomain ?? hostInfo.hostname;

  // Brand claims and mentions (only on sites that are not official for any brand).
  const brandHits = new Map(); // brand id -> Set of zones
  const claimed = [];
  let activeClaims = [];
  const mentioned = [];
  if (officialBrand === null) {
    for (const zone of ZONES) {
      const { norm, compact } = texts.zones[zone];
      if (norm === '') continue;
      for (const id of brandIndex.matchKeywords(norm, compact)) {
        if (id === siteBrandId) continue;
        if (!brandHits.has(id)) brandHits.set(id, new Set());
        brandHits.get(id).add(zone);
      }
    }
    for (const [id, zones] of brandHits) {
      const brand = brandIndex.getBrand(id);
      const embedded = brand.ubiquitousEmbeds || page.embeddedBrandCategories.includes(brand.category);
      const claimZones = embedded ? page.embeddedBrandClaimZones : IDENTITY_ZONES;
      if (claimZones.some((zone) => zones.has(zone))) {
        claimed.push({ brand, zones: ZONES.filter((zone) => zones.has(zone)) });
      } else if (zones.has('text') && !embedded) {
        mentioned.push(brand);
      }
    }
    const identityRank = (entry) => entry.zones.filter((zone) => zone !== 'text').length;
    claimed.sort((a, b) => identityRank(b) - identityRank(a) || IDENTITY_ZONES.indexOf(a.zones[0]) - IDENTITY_ZONES.indexOf(b.zones[0]));

    // EXT-18: extra brands stuffed only into invisible <meta> (og) must not silence a visible brand claim.
    const visibleClaimed = claimed.filter((entry) => entry.zones.some((zone) => zone !== 'og' && zone !== 'text'));
    activeClaims = claimed.length <= page.maxClaimedBrands
      ? claimed
      : (visibleClaimed.length > 0 && visibleClaimed.length <= page.maxClaimedBrands ? visibleClaimed : []);

    if (activeClaims.length > 0) {
      const { brand, zones } = activeClaims[0];
      const evidence = { brandId: brand.id, brandName: brand.name, zones, otherBrandIds: activeClaims.slice(1).map((c) => c.brand.id) };
      if (hasSensitive) {
        add('brand_impersonation_form', rules.brand_impersonation_form, { brand: brand.name, fields: sensitiveFields }, { ...evidence, fields: sensitiveFields });
      } else {
        add('brand_claim_unofficial', rules.brand_claim_unofficial, { brand: brand.name, domain }, evidence);
      }
    } else if (claimed.length === 0 && mentioned.length > 0 && mentioned.length <= page.maxMentionedBrands && hasSensitive) {
      const [brand] = mentioned;
      add('brand_mention_sensitive', rules.brand_mention_sensitive, { brand: brand.name, fields: sensitiveFields }, {
        brandId: brand.id,
        brandName: brand.name,
        fields: sensitiveFields,
        otherBrandIds: mentioned.slice(1).map((b) => b.id),
      });
    }

    const echoed = lookalikes.find((match) => brandHits.has(match.brandId));
    if (echoed !== undefined) {
      add('lookalike_and_claim', rules.lookalike_and_claim, { brand: echoed.brandName }, {
        brandId: echoed.brandId,
        lookalikeType: echoed.type,
        zones: ZONES.filter((zone) => brandHits.get(echoed.brandId).has(zone)),
      });
    }

    const hotlink = findHotlink(s, hostInfo, { psl, brandIndex, page, siteBrandId });
    if (hotlink !== null) add('brand_resource_hotlink', rules.brand_resource_hotlink, hotlink.params, hotlink.evidence);
  }

  // Sensitive fields.
  if (counts.card > 0) add('sensitive_card', rules.sensitive_card, {}, { count: counts.card });
  const cardExtras = ['cvv', 'expiry'].filter((kind) => counts[kind] > 0);
  if (counts.card > 0 && cardExtras.length > 0) add('sensitive_card_full', rules.sensitive_card_full, { fields: cardExtras }, { fields: cardExtras });
  if (counts.otp > 0) add('sensitive_otp', rules.sensitive_otp, {}, { count: counts.otp });
  if (counts.nationalId > 0) add('sensitive_id', rules.sensitive_id, {}, { count: counts.nationalId });
  if (counts.password > 0) add('sensitive_password', rules.sensitive_password, {}, { count: counts.password });
  const comboFields = ['card', 'otp', 'nationalId', 'bankAccount', 'password'].filter((kind) => counts[kind] > 0);
  if (comboFields.length >= page.sensitiveComboMin) add('sensitive_combo', rules.sensitive_combo, { fields: comboFields }, { fields: comboFields });

  // Where the sensitive data goes.
  for (const formIndex of [...formFields.keys()].sort((a, b) => a - b)) {
    const form = s.forms[formIndex];
    const target = form === undefined ? null : targetDomainOf(form.action, hostInfo, psl);
    if (target === null || target === pageDomain) continue;
    const targetBrand = brandIndex.officialBrandOf(target);
    if (targetBrand !== null && page.formTargetExemptCategories.includes(targetBrand.category)) continue;
    const fields = [...formFields.get(formIndex)];
    add('cross_domain_form', rules.cross_domain_form, { fields, target }, { target, fields, formIndex });
    break;
  }
  if (hostInfo.protocol === 'http:' && hasSensitive && !hostInfo.isDemo) {
    add('insecure_sensitive_form', rules.insecure_sensitive_form, { fields: sensitiveFields }, { fields: sensitiveFields });
  }

  // Scam vocabulary (checked across all text; EXT-18 / SS-EVA-04: awareness discount counts visible text only).
  const lex = matchLexicon(texts.all, lexicon);
  const visibleAwareness = matchLexicon(texts.visible, lexicon).awareness;
  const phraseFindings = lex.hits
    .map((category) =>
      createFinding(
        `scam_phrases_${category.id}`,
        'page',
        { points: phrasePoints(category.weight, category.phrases.length), severity: rules.scam_phrases.severity },
        { categoryLabel: category.label, count: category.phrases.length, examples: category.phrases.slice(0, 3) },
        { category: category.id, count: category.phrases.length, phrases: category.phrases.slice(0, page.maxPhrasesPerCategory) },
      ),
    )
    .filter((finding) => finding.points > 0);
  const multi = lex.hits.filter((category) => !page.multiExcludedCategories.includes(category.id));
  if (multi.length >= page.multiCategoryMin) {
    phraseFindings.push(
      createFinding('scam_phrases_multi', 'page', rules.scam_phrases_multi, { categories: multi.map((c) => c.label), count: multi.length }, { categories: multi.map((c) => c.id) }),
    );
  }
  findings.push(...capGroupPoints(phraseFindings, hasSensitive ? config.scoring.lexiconGroupCapWithSensitiveFields : config.scoring.lexiconGroupCap));

  const apps = CONTACT_APPS.filter((app) => s.links.contact[app] > 0);
  const pushHits = lex.hits.filter((c) => page.contactPushCategories.includes(c.id));
  const pushCategories = pushHits.map((c) => c.id);
  const pushPhraseCount = pushHits.reduce((sum, c) => sum + c.phrases.length, 0);
  const minPushPhrases = page.contactPushMinPhrases ?? 1;
  if (apps.length > 0 && pushPhraseCount >= minPushPhrases) add('contact_push', rules.contact_push, { apps }, { apps, categories: pushCategories });
  if (s.links.apk > 0 && lex.hits.length > 0) add('apk_download', rules.apk_download, {}, { apkLinks: s.links.apk, categories: lex.hits.map((c) => c.id) });
  const { total, nullCount } = s.links;
  if (total >= page.nullLinksMinTotal && nullCount / total >= page.nullLinksMinRatio && hasSensitive) {
    add('null_links', rules.null_links, { total, nullCount }, { total, nullCount });
  }
  const refreshDomain = s.refresh === '' ? null : targetDomainOf(refreshTarget(s.refresh), hostInfo, psl);
  if (refreshDomain !== null && refreshDomain !== pageDomain) {
    add('meta_refresh_external', rules.meta_refresh_external, { target: refreshDomain }, { target: refreshDomain });
  }
  // Paired requests in short messages only. Never pool unrelated passages,
  // and never add another 70 points on top of existing form/phrase findings.
  if (!officialBrand && s.text.length <= 600 && visibleAwareness.length === 0 &&
      !/防詐|防範詐騙|詐騙案例|反詐|識詐|提醒民眾/.test(s.title + ' ' + s.text)) {
    const flags = { card: counts.card > 0, password: counts.password > 0, otp: counts.otp > 0,
      brandMismatch: activeClaims.length === 1, link: false };
    for (const part of s.text.split(/[。！？!?；;\n]/u)) {
      if (!part || part.length > 180 || /切勿|請勿|不要|無須|不需|不必|不會要求|拒絕/.test(part)) continue;
      let weight = 0, reason = '', scenario = '';
      localSignals(normalizePassage(part), flags, (id, points, label) => {
        weight += points;
        if (!reason) { reason = label; scenario = id; }
      });
      if (weight < 70 && !(hasSensitive && ['parcelData','points','benefit','toll'].includes(scenario))) continue;
      const gap = rules.taiwan_action.points - findings.reduce((n, f) => n + f.points, 0);
      if (gap > 0) add('taiwan_action', { ...rules.taiwan_action, points: gap }, { reason }, { scenario });
      break;
    }
  }
  if (visibleAwareness.length >= page.awarenessMinTerms) {
    add('awareness_context', rules.awareness_context, { examples: visibleAwareness.slice(0, 3) }, { terms: visibleAwareness.slice(0, page.maxPhrasesPerCategory) });
  }

  return {
    findings,
    facts: {
      sensitive: counts,
      claimedBrands: claimed.map(({ brand, zones }) => ({ id: brand.id, name: brand.name, zones })),
      mentionedBrands: mentioned.map((brand) => ({ id: brand.id, name: brand.name })),
      lexicon: Object.fromEntries(lex.hits.map((c) => [c.id, c.phrases.slice(0, page.maxPhrasesPerCategory)])),
      awarenessTerms: visibleAwareness.length,
    },
  };
}

/** A favicon, or enough images, loaded from another brand's official domain. */
function findHotlink(signals, hostInfo, { psl, brandIndex, page, siteBrandId }) {
  const brandOf = (urlOrHost) => {
    const target = targetDomainOf(urlOrHost, hostInfo, psl);
    const brand = target === null ? null : brandIndex.officialBrandOf(target);
    if (brand === null || brand.id === siteBrandId || brand.ubiquitousEmbeds || page.embeddedBrandCategories.includes(brand.category)) return null;
    return { brand, official: target };
  };
  for (const favicon of signals.favicons) {
    const hit = brandOf(favicon);
    if (hit !== null) {
      return {
        params: { kind: 'favicon', brand: hit.brand.name, official: hit.official },
        evidence: { kind: 'favicon', brandId: hit.brand.id, official: hit.official },
      };
    }
  }
  const images = new Map(); // brand id -> { hit, count }
  for (const [host, count] of signals.imageHosts) {
    const hit = brandOf(`https://${host}/`);
    if (hit === null) continue;
    const entry = images.get(hit.brand.id) ?? { hit, count: 0 };
    entry.count += count;
    images.set(hit.brand.id, entry);
  }
  for (const { hit, count } of images.values()) {
    if (count >= page.hotlinkMinImages) {
      return {
        params: { kind: 'image', brand: hit.brand.name, official: hit.official, count },
        evidence: { kind: 'image', brandId: hit.brand.id, official: hit.official, count },
      };
    }
  }
  return null;
}
