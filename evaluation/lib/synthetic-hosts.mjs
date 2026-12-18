/**
 * Host names for the synthetic "unlisted look-alike" test set.
 *
 * For a brand of extension/data/brands.json this produces the six look-alike
 * variants of the task description (typo, homoglyph, combo, subdomain, TLD swap,
 * free-hosting subdomain) plus an "unbranded" control host with no brand string at
 * all, and benign host names for the controls. The URL words below were written
 * for this generator; they are deliberately ordinary (login, secure, tw, ...) and
 * were not derived from the engine's rules or lexicon.
 *
 * All names are strings only: nothing is ever resolved or fetched.
 */
import { getPublicSuffix, getRegistrableDomain } from '../../extension/src/core/psl.js';
import { toUnicode } from '../../extension/src/core/punycode.js';

/** Registrable-domain suffixes for scam hosts, weighted roughly like the 176455 + MODA listings (rounded, hard-coded). */
export const SCAM_SUFFIXES = Object.freeze([
  ['com', 26], ['shop', 14], ['top', 14], ['xyz', 7], ['net', 4], ['asia', 4], ['store', 4], ['icu', 3], ['online', 3],
  ['cyou', 3], ['cc', 3], ['site', 2], ['vip', 2], ['info', 2], ['tw', 2], ['com.tw', 2], ['co', 1], ['me', 1], ['app', 1], ['cn', 1],
]);

/** Suffixes small legitimate Taiwanese sites use. */
export const BENIGN_SUFFIXES = Object.freeze([['com.tw', 34], ['com', 30], ['tw', 16], ['shop', 8], ['store', 4], ['net', 4], ['org.tw', 2], ['co', 2]]);

/** Free hosting / site-builder suffixes used by phishing kits (subset of tlds.json#freeHostingSuffixes). */
export const FREE_HOSTS = Object.freeze([
  'github.io', 'pages.dev', 'netlify.app', 'vercel.app', 'web.app', 'firebaseapp.com', 'weebly.com', 'wixsite.com',
  'glitch.me', 'herokuapp.com', 'square.site', 'webflow.io', 'workers.dev', 'mystrikingly.com', 'blogspot.com',
]);

/** Ordinary words scam operators put next to a brand name, per page template. */
export const URL_WORDS = Object.freeze({
  bank_login_otp: ['login', 'secure', 'verify', 'ebank', 'online', 'service', 'tw', 'member', 'auth', 'update', 'safe', 'check', 'web', 'net'],
  installment_cancel: ['service', 'order', 'cs', 'help', 'tw', 'member', 'refund', 'support', 'center', 'care'],
  fake_investment_line: ['vip', 'invest', 'stock', 'fund', 'wealth', 'club', 'tw', 'pro', 'ai', 'gold'],
  etc_fine_payment: ['pay', 'etc', 'fee', 'tw', 'bill', 'gov', 'online', 'service', 'notice', 'fine'],
  parcel_fee: ['track', 'delivery', 'parcel', 'tw', 'express', 'ship', 'logistics', 'pay', 'post', 'notice'],
  crypto_wallet_connect: ['wallet', 'claim', 'airdrop', 'dapp', 'connect', 'sync', 'reward', 'defi', 'app', 'web3'],
});

/** Brand-free host words for the unbranded control variant, per template. */
const UNBRANDED_WORDS = Object.freeze({
  bank_login_otp: ['secure-verify', 'tw-account', 'e-service', 'acct-check', 'safe-login'],
  installment_cancel: ['order-service', 'cs-center', 'refund-tw', 'member-care', 'shop-help'],
  fake_investment_line: ['wealth', 'fortune', 'stockvip', 'goldclub', 'aitrade'],
  etc_fine_payment: ['etc-pay', 'tolls', 'tw-fine', 'bill-notice', 'fee-pay'],
  parcel_fee: ['tw-delivery', 'parcel-track', 'ship-notice', 'express-tw', 'pkg-fee'],
  crypto_wallet_connect: ['dapp-claim', 'airdrop', 'defi-sync', 'wallet-reward', 'web3-connect'],
});

/** QWERTY neighbours for keyboard typos. */
const KEY_NEIGHBOURS = Object.freeze({
  q: 'wa', w: 'qes', e: 'wrd', r: 'etf', t: 'ryg', y: 'tuh', u: 'yij', i: 'uok', o: 'ipl', p: 'ol', a: 'qsz', s: 'awdxz',
  d: 'serfcx', f: 'drtgvc', g: 'ftyhbv', h: 'gyujnb', j: 'huikmn', k: 'jiolm', l: 'kop', z: 'asx', x: 'zsdc', c: 'xdfv',
  v: 'cfgb', b: 'vghn', n: 'bhjm', m: 'njk',
});

const CONSONANTS = 'bcdfghjklmnprstvwxz';
const VOWELS = 'aeiou';
const DIGITS = '0123456789';
const LETTER_SCRIPTS = /^(?:\p{Script=Cyrillic}|\p{Script=Greek})$/u;

/** Pronounceable random label ("kozari"), optionally with digits ("kozari37"). */
export function randomLabel(rng, { syllables = rng.between(2, 3), digits = rng.chance(0.4) ? rng.between(1, 3) : 0 } = {}) {
  let out = '';
  for (let i = 0; i < syllables; i++) out += rng.pick(CONSONANTS) + rng.pick(VOWELS);
  return out + rng.chars(DIGITS, digits);
}

/** ASCII (punycode) form of a host as Chrome would show it, or null when invalid. */
export function asciiHost(host) {
  try {
    const { hostname } = new URL(`https://${host}/`);
    return hostname === '' ? null : hostname;
  } catch {
    return null;
  }
}

/**
 * Reverse confusables: ASCII letter -> lower-case Cyrillic/Greek letters whose
 * skeleton is that letter (from extension/data/confusables.json).
 * @param {{map?: Record<string, string>}} confusables
 */
export function homoglyphTable(confusables) {
  const table = new Map();
  for (const [char, target] of Object.entries(confusables?.map ?? {})) {
    if (!/^[a-z]$/.test(target) || [...char].length !== 1 || !LETTER_SCRIPTS.test(char) || char !== char.toLowerCase()) continue;
    // Keep only characters that survive IDNA unchanged (otherwise Chrome would show another label).
    const ascii = asciiHost(`${char}a.com`);
    if (ascii === null || toUnicode(ascii) !== `${char}a.com`) continue;
    if (!table.has(target)) table.set(target, []);
    table.get(target).push(char);
  }
  for (const list of table.values()) list.sort();
  return table;
}

/** Suffixes the public cannot register (a look-alike there is not realistic). */
const RESTRICTED_SUFFIX = /(?:^|\.)(?:gov|edu|mil)(?:\.tw)?$/;

function splitDomain(domain, psl) {
  const { suffix } = getPublicSuffix(domain, psl);
  return { domain, suffix, label: domain.slice(0, domain.length - suffix.length - 1) };
}

/** One keyboard / spelling slip in a label (deletion, doubling, neighbour key, swap, insertion). */
export function typoOnce(label, rng) {
  const positions = [...label].map((ch, i) => i).filter((i) => /[a-z]/.test(label[i]));
  if (positions.length < 2) return null;
  for (let attempt = 0; attempt < 10; attempt++) {
    const i = rng.pick(positions.slice(1)); // keep the first letter: real typo-squats rarely change it
    const ch = label[i];
    const kind = rng.pick(['delete', 'double', 'neighbour', 'swap', 'insert']);
    let out = null;
    if (kind === 'delete') out = label.slice(0, i) + label.slice(i + 1);
    else if (kind === 'double') out = label.slice(0, i) + ch + label.slice(i);
    else if (kind === 'neighbour' && KEY_NEIGHBOURS[ch]) out = label.slice(0, i) + rng.pick(KEY_NEIGHBOURS[ch]) + label.slice(i + 1);
    else if (kind === 'swap' && i + 1 < label.length && label[i + 1] !== ch && /[a-z]/.test(label[i + 1])) out = label.slice(0, i) + label[i + 1] + ch + label.slice(i + 2);
    else if (kind === 'insert') out = label.slice(0, i) + rng.pick(KEY_NEIGHBOURS[ch] ?? VOWELS) + label.slice(i);
    if (out !== null && out !== label && !out.startsWith('-') && !out.endsWith('-')) return out;
  }
  return null;
}

/**
 * Creates the host factory for one brand index.
 * @param {{brandIndex: object, psl: object, confusables: object}} deps
 */
export function createHostFactory({ brandIndex, psl, confusables }) {
  const homoglyphs = homoglyphTable(confusables);
  const asciiSequences = Object.entries(confusables?.asciiSequences ?? {}).map(([from, to]) => [to, from]); // m -> rn, ...

  const isOfficial = (host) => {
    const registrable = getRegistrableDomain(host, psl);
    return registrable !== null && brandIndex.officialBrandOf(registrable) !== null;
  };
  const scamSuffix = (rng) => rng.weighted(SCAM_SUFFIXES);
  /** The official suffix with probability p (if registrable by anyone), else a scam suffix. */
  const maybeOwnSuffix = (suffix, rng, p) => (!RESTRICTED_SUFFIX.test(suffix) && rng.chance(p) ? suffix : scamSuffix(rng));

  /** Official look-alike targets of a brand: [{domain, suffix, label}]. */
  const targetsOf = (brand) => brand.domains.map((domain) => splitDomain(domain, psl));
  /** The brand string a scammer would reuse: a token, else the first official label. */
  const brandString = (brand, rng) => (brand.tokens.length > 0 && rng.chance(0.7) ? rng.pick(brand.tokens) : targetsOf(brand)[0].label);

  const variants = {
    typo(brand, rng) {
      const target = targetsOf(brand)[0];
      let label = typoOnce(target.label, rng);
      if (label !== null && target.label.length >= 10 && rng.chance(0.25)) label = typoOnce(label, rng) ?? label;
      if (label === null) return null;
      return { host: `${label}.${maybeOwnSuffix(target.suffix, rng, 0.4)}`, imitates: target.domain };
    },

    homoglyph(brand, rng) {
      const target = targetsOf(brand)[0];
      const chars = [...target.label];
      const unicodeSpots = chars.map((ch, i) => i).filter((i) => homoglyphs.has(chars[i]));
      const asciiSpots = asciiSequences.filter(([to]) => target.label.includes(to));
      let label = null;
      if (unicodeSpots.length > 0 && (asciiSpots.length === 0 || rng.chance(0.6))) {
        const out = [...chars];
        for (const i of rng.sample(unicodeSpots, rng.chance(0.3) && unicodeSpots.length > 1 ? 2 : 1)) out[i] = rng.pick(homoglyphs.get(chars[i]));
        label = out.join('');
      } else if (asciiSpots.length > 0) {
        const [to, from] = rng.pick(asciiSpots);
        const at = target.label.indexOf(to);
        label = target.label.slice(0, at) + from + target.label.slice(at + to.length);
      }
      if (label === null) return null;
      const host = asciiHost(`${label}.${maybeOwnSuffix(target.suffix, rng, 0.5)}`);
      return host === null ? null : { host, imitates: target.domain };
    },

    combo(brand, rng, template) {
      const token = brandString(brand, rng);
      const words = URL_WORDS[template];
      const w = rng.pick(words);
      const pattern = rng.int(7);
      const label = [
        `${token}-${w}`,
        `${w}-${token}`,
        `${token}${w}`,
        `${w}${token}`,
        `${token}-${w}-${rng.pick(words.filter((x) => x !== w))}`,
        `${token}${rng.chars(DIGITS, rng.between(2, 3))}`,
        `${token}-tw`,
      ][pattern];
      return { host: `${label}.${scamSuffix(rng)}`, imitates: brand.domains[0] };
    },

    subdomain(brand, rng, template) {
      const target = targetsOf(brand)[0];
      const token = brandString(brand, rng);
      const words = URL_WORDS[template];
      const base = `${rng.chance(0.4) ? `${rng.pick(words)}-` : ''}${randomLabel(rng)}.${scamSuffix(rng)}`;
      const prefix = [target.domain, token, `${token}-${rng.pick(words)}`, `www.${token}`, `${target.label}.${rng.pick(words)}`][rng.int(5)];
      return { host: `${prefix}.${base}`, imitates: target.domain };
    },

    tld_swap(brand, rng) {
      const targets = targetsOf(brand);
      const target = targets[0];
      const own = new Set(targets.filter((t) => t.label === target.label).map((t) => t.suffix));
      const choices = [...SCAM_SUFFIXES, ['com', 10], ['net', 6], ['tw', 6], ['com.tw', 6], ['org', 3]].filter(([s]) => !own.has(s));
      for (let attempt = 0; attempt < 20; attempt++) {
        const host = `${target.label}.${rng.weighted(choices)}`;
        if (!isOfficial(host)) return { host, imitates: target.domain };
      }
      return null;
    },

    free_hosting(brand, rng, template) {
      const token = brandString(brand, rng);
      const w = rng.pick(URL_WORDS[template]);
      const label = [`${token}-${w}`, `${token}${rng.chars(DIGITS, rng.between(2, 4))}`, `${w}-${token}`, `${token}-${randomLabel(rng, { digits: 0 })}`][rng.int(4)];
      return { host: `${label}.${rng.pick(FREE_HOSTS)}`, imitates: brand.domains[0] };
    },

    unbranded(brand, rng, template) {
      const w = rng.pick(UNBRANDED_WORDS[template]);
      const label = [`${w}`, `${w}${rng.chars(DIGITS, rng.between(1, 3))}`, `${randomLabel(rng)}`, `${w}-${randomLabel(rng, { syllables: 1, digits: 0 })}`][rng.int(4)];
      return { host: `${label}.${scamSuffix(rng)}`, imitates: null };
    },
  };

  /**
   * One scam host of a variant, never an official domain of any brand.
   * @returns {{host: string, imitates: string|null}|null}
   */
  function scamHost(variant, brand, rng, template) {
    for (let attempt = 0; attempt < 10; attempt++) {
      const result = variants[variant](brand, rng, template);
      if (result === null) return null;
      const host = asciiHost(result.host);
      if (host !== null && !isOfficial(host) && getRegistrableDomain(host, psl) !== null) return { ...result, host };
    }
    return null;
  }

  /** True when a benign name contains no brand token or official label (>= 4 chars). */
  function isBrandFree(host) {
    const lower = host.toLowerCase();
    for (const brand of brandIndex.brands) {
      for (const text of [...brand.tokens, ...targetsOf(brand).map((t) => t.label)]) {
        if (text.length >= 4 && lower.includes(text)) return false;
      }
    }
    return !isOfficial(host);
  }

  return { scamHost, isBrandFree, isOfficial, targetsOf, VARIANTS: Object.freeze(Object.keys(variants)) };
}
