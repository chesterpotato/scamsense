/**
 * Browser-free verdicts for the demo pages: each page is loaded into jsdom (its own
 * scripts are not run), the extension's real content-script collector extracts the
 * PageSignals, the service worker's signal sanitizer cleans them and the real core
 * engine analyses them in demo mode, exactly as in the extension.
 *
 * Used by tests/e2e/demo-pages.test.mjs (fast check that every page demonstrates what
 * hosts.json claims) and by run-e2e.mjs (to compare with what Chrome really shows).
 * jsdom has no layout, so a field hidden only by CSS would count as visible here; the
 * demo pages therefore never hide inputs with CSS.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { JSDOM } from 'jsdom';

import { sanitizeSignals } from '../../../extension/src/background/signals.js';
import { createEngine } from '../../../extension/src/core/engine.js';

export const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const DATA_DIR = path.join(ROOT, 'extension', 'data');
const COLLECTOR = new vm.Script(readFileSync(path.join(ROOT, 'extension/src/content/collector.js'), 'utf8'), { filename: 'collector.js' });

/** Fixed clock so verdict timestamps are reproducible. */
export const FIXED_NOW = Date.UTC(2026, 11, 18, 4, 0, 0);

const readJson = (name) => JSON.parse(readFileSync(path.join(DATA_DIR, name), 'utf8'));

let engine = null;

/** The real engine with the data files bundled in extension/data/. */
export function loadEngine() {
  engine ??= createEngine({
    brands: readJson('brands.json'),
    lexicon: readJson('lexicon.json'),
    tlds: readJson('tlds.json'),
    confusables: readJson('confusables.json'),
    pslText: readFileSync(path.join(DATA_DIR, 'public_suffix_list.dat'), 'utf8'),
    domainModel: readJson('domain-model.json'),
  });
  return engine;
}

/**
 * PageSignals of an HTML document, collected by extension/src/content/collector.js.
 * @param {string} html
 * @param {string} url the URL the page is served at (sets location and the base URL)
 * @returns {object}
 */
export function collectSignals(html, url) {
  const dom = new JSDOM(html, { url, runScripts: 'outside-only', pretendToBeVisual: true });
  try {
    COLLECTOR.runInContext(dom.getInternalVMContext());
    const { window } = dom;
    // Copied into this realm: jsdom objects carry the jsdom window's prototypes.
    return JSON.parse(JSON.stringify(window.ScamSenseCollector.collectPageSignals(window.document, window)));
  } finally {
    dom.window.close();
  }
}

/**
 * Engine verdict for a demo page as the extension computes it in demo mode.
 * @param {{host: string, dir: string}} site entry of demo/sites/hosts.json (with `dir`)
 * @param {object} [options]
 * @param {number} [options.port] port in the visited URL (ignored by demo mode)
 * @param {object | null} [options.localBlocklist] e.g. {listed: true, sources: ['165_local']}
 * @param {boolean} [options.withSignals] false for a URL-only verdict
 * @returns {object} engine Verdict
 */
export function demoVerdict(site, { port = 8787, localBlocklist = null, withSignals = true } = {}) {
  const url = `http://${site.host}:${port}/`;
  const signals = withSignals ? sanitizeSignals(collectSignals(readFileSync(path.join(site.dir, 'index.html'), 'utf8'), url)) : null;
  return loadEngine().analyze({ url, signals, context: { demoMode: true, sensitivity: 'balanced', localBlocklist, now: FIXED_NOW } });
}

/** "lookalike_combo:35 brand_impersonation_form:45 …" for logs and assertion messages. */
export function describeFindings(verdict) {
  return [...verdict.findings, ...verdict.positives].map((finding) => `${finding.id}:${finding.points}`).join(' ');
}
