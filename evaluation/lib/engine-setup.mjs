/**
 * Builds the REAL detection engine (extension/src/core/engine.js) from the data
 * files shipped with the extension, and describes the evaluation configurations
 * C0–C3. Configurations are variants of the engine's injected data and per-call
 * context only: no product code is changed.
 *
 *   C0 rules          URL heuristics only: domainModel = null, no list, no reputation
 *   C1 rules+model    + the domain-pattern model (extension/data/domain-model.json)
 *   C2 +165 list      + context.localBlocklist from a 165/MODA list frozen at the
 *                       model's training cutoff (no test-period knowledge)
 *   C3 +domain age    + a reputation object whose RDAP creation date comes from the
 *                       MODA dataset (simulated, never a live RDAP query)
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { createEngine, ENGINE_VERSION } from '../../extension/src/core/engine.js';
import { EXTENSION_DATA_DIR, MODEL_METRICS_PATH } from './paths.mjs';

export { createEngine, ENGINE_VERSION };

/**
 * @typedef {object} EvalConfig
 * @property {'C0'|'C1'|'C2'|'C3'} id
 * @property {string} key      name used in the task description
 * @property {string} file     result file in evaluation/results/
 * @property {string} label    zh-TW short label
 * @property {string} description zh-TW one-line description
 * @property {boolean} model   uses the domain-pattern model
 * @property {boolean} blocklist uses the 165 list frozen at the cutoff
 * @property {boolean} age     uses the simulated RDAP age (MODA rows only)
 */

/** @type {ReadonlyArray<EvalConfig>} */
export const CONFIGS = Object.freeze([
  { id: 'C0', key: 'rules', file: 'eval-C0-rules.json', label: 'C0 規則', description: '只用網址啟發式規則（不含網域模型、清單、信譽）', model: false, blocklist: false, age: false },
  { id: 'C1', key: 'rules+model', file: 'eval-C1-rules-model.json', label: 'C1 規則＋模型', description: 'C0 加上網域模式模型', model: true, blocklist: false, age: false },
  {
    id: 'C2',
    key: '+165 list as of cutoff',
    file: 'eval-C2-list-cutoff.json',
    label: 'C2 ＋截止日前 165 清單',
    description: 'C1 加上只含模型訓練截止日前列管網域的本機 165／數位部清單',
    model: true,
    blocklist: true,
    age: false,
  },
  {
    id: 'C3',
    key: '+domain age',
    file: 'eval-C3-domain-age.json',
    label: 'C3 ＋網域年齡（模擬）',
    description: 'C2 加上網域年齡：僅 MODA 列，年齡 = 接獲通報日 − 創建日（由資料集模擬，非即時 RDAP）',
    model: true,
    blocklist: true,
    age: true,
  },
]);

function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

/**
 * Loads the extension data files in the shape createEngine expects (spec §2.1).
 * @param {{dataDir?: string}} [options]
 */
export function loadEngineData({ dataDir = EXTENSION_DATA_DIR } = {}) {
  const modelPath = path.join(dataDir, 'domain-model.json');
  return {
    brands: readJson(path.join(dataDir, 'brands.json')),
    lexicon: readJson(path.join(dataDir, 'lexicon.json')),
    tlds: readJson(path.join(dataDir, 'tlds.json')),
    confusables: readJson(path.join(dataDir, 'confusables.json')),
    pslText: readFileSync(path.join(dataDir, 'public_suffix_list.dat'), 'utf8'),
    domainModel: existsSync(modelPath) ? readJson(modelPath) : null,
  };
}

/**
 * The two engines the configurations need: without (C0) and with (C1–C3) the model.
 * @param {ReturnType<typeof loadEngineData>} data
 * @returns {{withoutModel: object, withModel: object}}
 */
export function createEngines(data) {
  if (data.domainModel === null) throw new Error('extension/data/domain-model.json is missing: C1–C3 need the domain model');
  const withModel = createEngine(data);
  if (withModel.domainModelError) throw new Error(`domain model rejected by the engine: ${withModel.domainModelError}`);
  return { withoutModel: createEngine({ ...data, domainModel: null }), withModel };
}

/** Engine for a configuration. */
export function engineFor(config, engines) {
  return config.model ? engines.withModel : engines.withoutModel;
}

function monthEnd(month) {
  const [year, m] = month.split('-').map(Number);
  const last = new Date(Date.UTC(year, m, 0)).getUTCDate();
  return `${month}-${String(last).padStart(2, '0')}`;
}

function nextMonthStart(month) {
  const [year, m] = month.split('-').map(Number);
  const date = new Date(Date.UTC(year, m, 1));
  return date.toISOString().slice(0, 10);
}

/**
 * Temporal split of the domain model (evaluation/results/domain-model-metrics.json,
 * `periods` = {train: 'YYYY-MM..YYYY-MM', val: ..., test: ...}).
 * @param {string} [metricsPath]
 * @returns {{trainEnd: string, cutoff: string, valStart: string, valEnd: string, testStart: string, testEnd: string, periods: object}}
 *   `cutoff` is the first day after the training period (entries listed before it were
 *   known when the model was trained).
 */
export function loadTemporalSplit(metricsPath = MODEL_METRICS_PATH) {
  const metrics = readJson(metricsPath);
  const periods = metrics.periods ?? {};
  const range = (key) => {
    const match = /^(\d{4}-\d{2})\.\.(\d{4}-\d{2})$/.exec(String(periods[key] ?? ''));
    if (!match) throw new Error(`${metricsPath}: periods.${key} must look like "YYYY-MM..YYYY-MM"`);
    return [match[1], match[2]];
  };
  const [, trainLast] = range('train');
  const [valFirst, valLast] = range('val');
  const [testFirst, testLast] = range('test');
  return {
    trainEnd: monthEnd(trainLast),
    cutoff: nextMonthStart(trainLast),
    valStart: `${valFirst}-01`,
    valEnd: monthEnd(valLast),
    testStart: `${testFirst}-01`,
    testEnd: monthEnd(testLast),
    periods: { ...periods },
    thresholds: metrics.thresholds ?? null,
  };
}
