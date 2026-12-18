/**
 * Domain-pattern model (design spec §2.9): a logistic-regression model over
 * binary features of the registrable label, trained offline by
 * evaluation/train_domain_model.py. Inference is pure and deterministic.
 *
 * extractFeatures() MUST stay identical to the Python trainer:
 *
 *   s = '^' + sld + '$'
 *   for n in (3, 4, 5): for i in range(0, len(s) - n + 1): add('g:' + s[i:i+n])
 *   add('tld:' + publicSuffix)
 *   add('len:' + bucket(len(sld), [4, 8, 12, 16, 24]))
 *   add('dig:' + bucket(count_digits(sld), [0, 2, 4]))
 *   add('hyp:' + str(min(sld.count('-'), 3)))
 *
 * Strings are handled as code points (like Python); `sld` is ASCII in practice.
 */

const LENGTH_EDGES = [4, 8, 12, 16, 24];
const DIGIT_EDGES = [0, 2, 4];
const NGRAM_SIZES = [3, 4, 5];
const MODEL_KIND = 'logreg-binary-features';
const TOP_FEATURES = 3;

/**
 * Bucket label for `value` with inclusive upper `edges`:
 * [4, 8] -> '0-4', '5-8', '9+';  [0, 2] -> '0', '1-2', '3+'.
 * @param {number} value
 * @param {number[]} edges  ascending
 * @returns {string}
 */
export function bucket(value, edges) {
  let lower = 0;
  for (const upper of edges) {
    if (value <= upper) return lower === upper ? String(upper) : `${lower}-${upper}`;
    lower = upper + 1;
  }
  return `${lower}+`;
}

/**
 * Feature set of a registrable label, sorted (spec §2.9).
 * @param {string} sld          HostInfo.sld (ASCII; punycode kept as "xn--...")
 * @param {string} publicSuffix HostInfo.publicSuffix (e.g. "com.tw")
 * @returns {string[]}
 */
export function extractFeatures(sld, publicSuffix) {
  const name = typeof sld === 'string' ? sld : '';
  const chars = Array.from(`^${name}$`);
  const features = new Set();
  for (const size of NGRAM_SIZES) {
    for (let i = 0; i + size <= chars.length; i++) features.add(`g:${chars.slice(i, i + size).join('')}`);
  }
  let digits = 0;
  let hyphens = 0;
  for (const ch of name) {
    if (ch >= '0' && ch <= '9') digits++;
    else if (ch === '-') hyphens++;
  }
  features.add(`tld:${publicSuffix}`);
  features.add(`len:${bucket(Array.from(name).length, LENGTH_EDGES)}`);
  features.add(`dig:${bucket(digits, DIGIT_EDGES)}`);
  features.add(`hyp:${Math.min(hyphens, 3)}`);
  return [...features].sort();
}

/**
 * Display form of a feature for explanations: "g:^on" -> "on".
 * @param {string} feature
 * @returns {string}
 */
export function displayFeature(feature) {
  return String(feature).replace(/^g:/, '').replace(/^\^/, '').replace(/\$$/, '');
}

function sigmoid(z) {
  if (z >= 0) return 1 / (1 + Math.exp(-z));
  const e = Math.exp(z);
  return e / (1 + e);
}

function isFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value);
}

/**
 * Validates domain-model.json and returns the scorer.
 * @param {object} modelJson
 * @returns {{version: string, thresholds: {high: number, medium: number, low: number},
 *            score: (hostInfo: object) => ({p: number, topFeatures: Array<{feature: string, weight: number}>}|null)}}
 * @throws {TypeError} when the model file is malformed
 */
export function createDomainModel(modelJson) {
  if (modelJson === null || typeof modelJson !== 'object') throw new TypeError('domain model: expected an object');
  if (modelJson.kind !== MODEL_KIND) throw new TypeError(`domain model: kind must be "${MODEL_KIND}"`);
  if (!isFiniteNumber(modelJson.intercept)) throw new TypeError('domain model: intercept must be a finite number');
  if (modelJson.weights === null || typeof modelJson.weights !== 'object') throw new TypeError('domain model: weights must be an object');
  const weights = new Map();
  for (const [feature, weight] of Object.entries(modelJson.weights)) {
    if (!isFiniteNumber(weight)) throw new TypeError(`domain model: weight of "${feature}" is not a finite number`);
    weights.set(feature, weight);
  }
  const t = modelJson.thresholds;
  const valid = (x) => isFiniteNumber(x) && x > 0 && x < 1;
  if (t === null || typeof t !== 'object' || !valid(t.high) || !valid(t.medium) || !valid(t.low) || !(t.low <= t.medium && t.medium <= t.high)) {
    throw new TypeError('domain model: thresholds must satisfy 0 < low <= medium <= high < 1');
  }
  const intercept = modelJson.intercept;
  const thresholds = Object.freeze({ high: t.high, medium: t.medium, low: t.low });

  return Object.freeze({
    version: typeof modelJson.version === 'string' ? modelJson.version : '',
    thresholds,
    /**
     * Probability that the host's naming pattern belongs to a scam operator, and
     * the three n-grams that pushed it up most. Null for IP hosts.
     */
    score(hostInfo) {
      if (!hostInfo || hostInfo.isIp || typeof hostInfo.sld !== 'string' || hostInfo.sld === '' || typeof hostInfo.publicSuffix !== 'string') {
        return null;
      }
      let z = intercept;
      const grams = [];
      for (const feature of extractFeatures(hostInfo.sld, hostInfo.publicSuffix)) {
        const weight = weights.get(feature);
        if (weight === undefined) continue;
        z += weight;
        if (weight > 0 && feature.startsWith('g:')) grams.push({ feature, weight });
      }
      grams.sort((a, b) => b.weight - a.weight || (a.feature < b.feature ? -1 : a.feature > b.feature ? 1 : 0));
      return { p: sigmoid(z), topFeatures: grams.slice(0, TOP_FEATURES) };
    },
  });
}
