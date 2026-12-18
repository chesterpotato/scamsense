// Shared loaders for the core-engine unit tests.
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, '../../..');
export const DATA_DIR = path.join(ROOT, 'extension', 'data');
export const CORE_DIR = path.join(ROOT, 'extension', 'src', 'core');

/** Fixed clock for deterministic verdicts: 2026-12-18T00:00:00Z. */
export const NOW = Date.UTC(2026, 11, 18);

export function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

export function readJsonIfExists(file) {
  return existsSync(file) ? readJson(file) : null;
}

export function fixture(name) {
  return readJson(path.join(HERE, name));
}

export function signals(name) {
  return fixture(path.join('signals', `${name}.json`));
}

export const pslText = readFileSync(path.join(DATA_DIR, 'public_suffix_list.dat'), 'utf8');
export const tlds = readJson(path.join(DATA_DIR, 'tlds.json'));
export const confusables = readJson(path.join(DATA_DIR, 'confusables.json'));

/**
 * Engine data: the real PSL, tlds.json and confusables.json from extension/data,
 * plus fixture brands/lexicon (the production files are written separately).
 */
export function engineData({ brands = fixture('brands.json'), lexicon = fixture('lexicon.json'), domainModel = null } = {}) {
  return { brands, lexicon, tlds, confusables, pslText, domainModel };
}
