/**
 * Loads the detection data bundled with the extension (extension/data/) in the shape
 * createEngine expects (design spec §2.1). domain-model.json is optional: when it is
 * missing or unreadable the engine runs without the domain_pattern_model rule.
 */

const JSON_FILES = Object.freeze({
  brands: 'data/brands.json',
  lexicon: 'data/lexicon.json',
  tlds: 'data/tlds.json',
  confusables: 'data/confusables.json',
});
const PSL_FILE = 'data/public_suffix_list.dat';
const DOMAIN_MODEL_FILE = 'data/domain-model.json';

/**
 * @param {object} deps
 * @param {typeof fetch} deps.fetch
 * @param {(path: string) => string} deps.getURL chrome.runtime.getURL
 * @returns {Promise<{brands: object, lexicon: object, tlds: object, confusables: object, pslText: string, domainModel: object | null}>}
 * @throws {Error} when a required file cannot be loaded or parsed
 */
export async function loadEngineData({ fetch: fetchFn, getURL }) {
  async function load(path, asText) {
    const response = await fetchFn(getURL(path));
    if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
    return asText ? response.text() : response.json();
  }
  const keys = Object.keys(JSON_FILES);
  const [pslText, domainModel, ...values] = await Promise.all([
    load(PSL_FILE, true),
    load(DOMAIN_MODEL_FILE, false).catch(() => null),
    ...keys.map((key) => load(JSON_FILES[key], false)),
  ]);
  return { ...Object.fromEntries(keys.map((key, i) => [key, values[i]])), pslText, domainModel };
}
