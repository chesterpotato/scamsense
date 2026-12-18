/**
 * Repository locations used by the JavaScript evaluation scripts, all derived from
 * this file's location (mirrors evaluation/lib/paths.py).
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const EVALUATION_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const REPO_ROOT = path.dirname(EVALUATION_DIR);

export const DATA_DIR = path.join(EVALUATION_DIR, 'data');
export const DATASETS_DIR = path.join(DATA_DIR, 'datasets');
export const SYNTHETIC_DIR = path.join(DATA_DIR, 'synthetic');
export const CRAWL_DIR = path.join(DATA_DIR, 'cache', 'crawl');
export const RESULTS_DIR = path.join(EVALUATION_DIR, 'results');
export const USER_STUDY_DIR = path.join(EVALUATION_DIR, 'user-study');
export const MODEL_METRICS_PATH = path.join(RESULTS_DIR, 'domain-model-metrics.json');

export const EXTENSION_DATA_DIR = path.join(REPO_ROOT, 'extension', 'data');
export const CORE_DIR = path.join(REPO_ROOT, 'extension', 'src', 'core');
export const COLLECTOR_PATH = path.join(REPO_ROOT, 'extension', 'src', 'content', 'collector.js');

/**
 * Path relative to the repository root, with forward slashes (for reports and logs).
 * Paths outside the repository are returned absolute.
 */
export function repoRelative(file) {
  const relative = path.relative(REPO_ROOT, path.resolve(file));
  if (relative === '' || relative.startsWith('..') || path.isAbsolute(relative)) return path.resolve(file);
  return relative.split(path.sep).join('/');
}
