/**
 * Registry and loader of the normalised evaluation datasets
 * (evaluation/data/datasets/*.csv, see evaluation/README.md for the columns).
 *
 * SAFETY: scam / phishing rows are only ever turned into URL *strings* for the
 * engine; nothing here resolves or fetches them. `isScamListFileName()` is the
 * guard the crawler uses to refuse such files.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { parseCsvObjects } from './csv.mjs';
import { DATASETS_DIR } from './paths.mjs';

/** Columns written by evaluation/lib/csvio.py. */
export const DATASET_COLUMNS = Object.freeze([
  'domain', 'host', 'url', 'source', 'category', 'listed_date', 'created_date', 'rank', 'ml_split', 'eval_split',
]);

/** The Taiwanese lists that make up the 165 blocklist of the backend (design spec §6.1). */
export const BLOCKLIST_SOURCES = Object.freeze(['165_dns_suspended', '165_fake_investment', 'moda_fraud_urls']);

/**
 * @typedef {object} DatasetDef
 * @property {string} name       stable key used in result files
 * @property {string} file       CSV file name in the datasets directory
 * @property {'scam'|'benign'} kind
 * @property {'taiwan'|'global'|'benign'} group
 * @property {string} label      zh-TW name for reports
 * @property {boolean} [optional] may be absent (git-ignored or not downloaded)
 * @property {string} [missingHint] zh-TW hint printed when an optional file is absent
 * @property {(row: Record<string, string>) => boolean} [filter] row filter applied after loading
 * @property {string} [note]     zh-TW caveat for reports
 */

/** @type {ReadonlyArray<DatasetDef>} */
export const DATASETS = Object.freeze([
  { name: '165_dns_suspended', file: '165_dns_suspended.csv', kind: 'scam', group: 'taiwan', label: '165 遭停止解析涉詐網站（176455）' },
  { name: '165_fake_investment', file: '165_fake_investment.csv', kind: 'scam', group: 'taiwan', label: '165 假投資（博弈）網站（160055）' },
  { name: 'moda_fraud_urls', file: 'moda_fraud_urls.csv', kind: 'scam', group: 'taiwan', label: '數位產業署詐騙網址（165027）' },
  {
    name: 'openphish',
    file: 'openphish.csv',
    kind: 'scam',
    group: 'global',
    label: 'OpenPhish 社群版',
    optional: true,
    missingHint: 'OpenPhish 條款禁止散布，openphish.csv 已列入 .gitignore；需要時以 `evaluation/.venv/bin/python -I evaluation/prepare_datasets.py` 在本機重建。',
  },
  {
    name: 'phishtank',
    file: 'phishtank.csv',
    kind: 'scam',
    group: 'global',
    label: 'PhishTank 已驗證',
    optional: true,
    missingHint: '以 `evaluation/.venv/bin/python -I evaluation/prepare_datasets.py` 重建。',
  },
  { name: 'tranco_top1000', file: 'tranco_top1000.csv', kind: 'benign', group: 'benign', label: 'Tranco 前 1,000' },
  {
    name: 'tw_sites',
    file: 'tw_sites.csv',
    kind: 'benign',
    group: 'benign',
    label: '台灣網站（Tranco .tw 前 300、金管會金融機構、政府機關）',
    note: '網域模型在看過第一次 tw_sites 結果後加入台灣長尾 Tranco 負例（見 evaluation/README.md），此集合的模型相關數字並非完全獨立。',
  },
  {
    name: 'tranco_longtail_test',
    file: 'tranco_train_negatives.csv',
    kind: 'benign',
    group: 'benign',
    label: 'Tranco 1,001–200,000 測試切分（另含排名 200,001 以後的 .tw；模型未訓練）',
    optional: true,
    filter: (row) => row.ml_split === 'test',
    note: '模型門檻以同分布的驗證切分決定；仿冒停用字取自 Tranco 1,001–100,000（約占此切分一半），所以仿冒規則在此集合的誤報已被刻意壓低。',
  },
]);

/** Taiwanese tw_sites sub-lists (column `source`, possibly joined with `;`). */
export const TW_SITE_SOURCES = Object.freeze({
  tranco: 'Tranco .tw 熱門網站',
  fsc_financial_institutions: '金管會金融機構',
  gov_tw_agencies: '政府機關',
});

const SCAM_LIST_PATTERN = /165|moda|openphish|phishtank/i;

/**
 * True when a file name belongs to a scam / phishing list (never to be crawled).
 * @param {string} fileName
 */
export function isScamListFileName(fileName) {
  return SCAM_LIST_PATTERN.test(path.basename(String(fileName)));
}

/**
 * @param {string} name
 * @returns {DatasetDef|undefined}
 */
export function datasetByName(name) {
  return DATASETS.find((def) => def.name === name);
}

/**
 * Loads one dataset. Optional files that are absent return `{missing: true}`; a
 * missing required file throws.
 * @param {DatasetDef} def
 * @param {{datasetsDir?: string}} [options]
 * @returns {{def: DatasetDef, path: string, missing: boolean, rows: Array<Record<string, string>>, sha256: string|null}}
 */
export function loadDataset(def, { datasetsDir = DATASETS_DIR } = {}) {
  const file = path.join(datasetsDir, def.file);
  if (!existsSync(file)) {
    if (def.optional) return { def, path: file, missing: true, rows: [], sha256: null };
    throw new Error(`dataset ${def.name}: ${file} not found (run evaluation/prepare_datasets.py)`);
  }
  const buffer = readFileSync(file);
  const { rows } = parseCsvObjects(buffer.toString('utf8'), { expectedColumns: DATASET_COLUMNS });
  return {
    def,
    path: file,
    missing: false,
    rows: def.filter ? rows.filter(def.filter) : rows,
    sha256: createHash('sha256').update(buffer).digest('hex'),
  };
}

/**
 * The URL string the engine analyses for a dataset row: the original URL when the
 * list kept one (scheme, path, query, port or userinfo), else `https://<host>/`.
 * Returns null when the row has neither.
 * @param {Record<string, string>} row
 * @returns {string|null}
 */
export function urlForRow(row) {
  const raw = String(row.url ?? '').trim();
  if (raw !== '') {
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return raw;
    } catch {
      // fall through to the host
    }
  }
  const host = String(row.host ?? '').trim() || String(row.domain ?? '').trim();
  return host === '' ? null : `https://${host}/`;
}

/** Sources of a row (`tw_sites.csv` joins several with `;`). */
export function sourcesOf(row) {
  return String(row.source ?? '').split(';').map((s) => s.trim()).filter(Boolean);
}
