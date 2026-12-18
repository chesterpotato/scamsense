#!/usr/bin/env node
/**
 * Builds the synthetic "self-made, unlisted fake page" test set (design spec §7):
 *
 *   evaluation/data/synthetic/scam.jsonl    look-alike hosts × scam page templates
 *   evaluation/data/synthetic/benign.jsonl  official domains with the same templates,
 *                                           brand-free shops, news / awareness articles,
 *                                           personal finance blogs (hard negatives)
 *   evaluation/data/synthetic/manifest.json counts, seed and SHA-256 of the generator
 *
 * Every line is {id, url, signals, template, variant, brand, label, group, imitates}
 * where `signals` are PageSignals produced by the extension's real collector on a
 * jsdom page built from the template (see lib/synthetic-render.mjs). The output is
 * deterministic: the same seed and generator files give byte-identical files.
 *
 * Hold-out rule: the templates in lib/synthetic-pages.mjs were written without
 * reading extension/data/lexicon.json (see evaluation/data/synthetic/README.md).
 * Do not tune the templates after looking at evaluation results.
 *
 * Usage:
 *   node evaluation/build-synthetic.mjs [--out DIR] [--seed TEXT]
 *        [--brands-per-template N] [--pages-per-variant N] [--check]
 *   --check  rebuild in memory and exit 1 if the files on disk differ
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { getRegistrableDomain, parsePsl } from '../extension/src/core/psl.js';
import { createEngine, loadEngineData } from './lib/engine-setup.mjs';
import { repoRelative, SYNTHETIC_DIR } from './lib/paths.mjs';
import { createRng } from './lib/prng.mjs';
import { BENIGN_SUFFIXES, createHostFactory } from './lib/synthetic-hosts.mjs';
import { BENIGN_BUILDERS, blogHost, fillers, newsHost, SCAM_TEMPLATES, shopHost, TEMPLATE_PATHS } from './lib/synthetic-pages.mjs';
import { decorate, renderSignals } from './lib/synthetic-render.mjs';

export const DEFAULT_SEED = 'scamsense-synthetic-v1';
export const SCAM_VARIANTS = Object.freeze(['typo', 'homoglyph', 'combo', 'subdomain', 'tld_swap', 'free_hosting', 'unbranded']);
/** Look-alike variants of the headline number (unbranded is reported separately). */
export const LOOKALIKE_VARIANTS = Object.freeze(SCAM_VARIANTS.filter((v) => v !== 'unbranded'));
export const BENIGN_COUNTS = Object.freeze({ official: 2, generic_shop: 200, news_awareness: 120, finance_blog: 100 });

const GENERATOR_FILES = ['build-synthetic.mjs', 'lib/synthetic-pages.mjs', 'lib/synthetic-hosts.mjs', 'lib/synthetic-render.mjs', 'lib/prng.mjs'];
const HERE = path.dirname(fileURLToPath(import.meta.url));

function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

/** SHA-256 of the generator sources (recorded so that template edits are visible). */
export function generatorHashes() {
  return Object.fromEntries(GENERATOR_FILES.map((file) => [file, sha256(readFileSync(path.join(HERE, file)))]));
}

function pageUrl(host, rng, paths) {
  return `https://${host}${rng.pick(paths)}`;
}

/**
 * Generates the whole set in memory.
 * @param {object} [options]
 * @param {string} [options.seed]
 * @param {number} [options.brandsPerTemplate]  brands sampled per scam template
 * @param {number} [options.pagesPerVariant]    pages per (brand, host variant)
 * @param {object} [options.benignCounts]       see BENIGN_COUNTS
 * @param {object} [options.data]               engine data (loadEngineData())
 * @returns {{scam: object[], benign: object[], manifest: object}}
 */
export function buildSyntheticSet({ seed = DEFAULT_SEED, brandsPerTemplate = 9, pagesPerVariant = 3, benignCounts = BENIGN_COUNTS, data = loadEngineData() } = {}) {
  const engine = createEngine({ ...data, domainModel: null });
  const psl = parsePsl(data.pslText);
  const { brandIndex } = engine;
  const factory = createHostFactory({ brandIndex, psl, confusables: data.confusables });
  const skipped = [];
  const scam = [];
  const benign = [];
  const chosenByTemplate = {};

  // --- scam pages: template × sampled brand × host variant × page
  for (const [template, def] of Object.entries(SCAM_TEMPLATES)) {
    const pool = brandIndex.brands.filter(def.pool).sort((a, b) => a.id.localeCompare(b.id));
    const chosen = createRng(`${seed}:brands:${template}`).sample(pool, brandsPerTemplate).sort((a, b) => a.id.localeCompare(b.id));
    chosenByTemplate[template] = chosen.map((b) => b.id);
    for (const brand of chosen) {
      for (const variant of SCAM_VARIANTS) {
        for (let k = 0; k < pagesPerVariant; k++) {
          const id = `s-${template}-${brand.id}-${variant}-${k}`;
          const rng = createRng(`${seed}:${id}`);
          const host = factory.scamHost(variant, brand, rng, template);
          if (host === null) {
            skipped.push({ id, reason: 'no host for this variant' });
            continue;
          }
          const spec = def.build({ brand, rng, values: fillers(rng) });
          const decorated = decorate(spec, { kind: 'scam', rng, host: host.host, official: host.imitates ?? brand.domains[0], brandName: brand.name });
          const url = pageUrl(host.host, rng, TEMPLATE_PATHS[template]);
          scam.push({ id, url, signals: renderSignals(decorated, url, rng), template, variant, brand: brand.id, label: 'scam', group: 'lookalike', imitates: host.imitates });
        }
      }
    }
  }

  // --- benign: official domains with the same templates
  for (const [template, def] of Object.entries(SCAM_TEMPLATES)) {
    for (const brandId of chosenByTemplate[template]) {
      const brand = brandIndex.getBrand(brandId);
      for (let k = 0; k < benignCounts.official; k++) {
        const id = `b-official-${template}-${brand.id}-${k}`;
        const rng = createRng(`${seed}:${id}`);
        const domain = rng.pick(brand.domains);
        const host = rng.chance(0.7) ? `www.${domain}` : domain;
        const spec = def.build({ brand, rng, values: fillers(rng) });
        const decorated = decorate(spec, { kind: 'official', rng, host, official: domain, brandName: brand.name });
        const url = pageUrl(host, rng, TEMPLATE_PATHS[template]);
        benign.push({ id, url, signals: renderSignals(decorated, url, rng), template, variant: 'official', brand: brand.id, label: 'benign', group: 'official', imitates: null });
      }
    }
  }

  // --- benign: brand-free shops, news / awareness articles, finance blogs
  const allChosen = [...new Set(Object.values(chosenByTemplate).flat())].sort().map((id) => brandIndex.getBrand(id));
  const financePool = allChosen.filter((b) => ['bank', 'securities'].includes(b.category) || ['twse', 'tpex', 'yuanta'].includes(b.id));
  const benignHost = {
    generic_shop: (rng) => shopHost(rng, rng.weighted(BENIGN_SUFFIXES)),
    news_awareness: (rng) => newsHost(rng),
    finance_blog: (rng) => blogHost(rng, rng.weighted(BENIGN_SUFFIXES)),
  };
  const benignPaths = {
    generic_shop: { checkout: ['/checkout', '/cart/checkout', '/order/step2'], login: ['/member/login', '/login', '/account/signin'], contact: ['/contact', '/pages/contact-us', '/about'] },
    news_awareness: ['/news/society/{n}', '/article/{n}', '/news/{n}', '/society/{n}'],
    finance_blog: ['/{n}/', '/posts/{n}', '/blog/{n}.html', '/archives/{n}'],
  };
  for (const [group, build] of Object.entries(BENIGN_BUILDERS)) {
    for (let k = 0; k < benignCounts[group]; k++) {
      const id = `b-${group}-${k}`;
      const rng = createRng(`${seed}:${id}`);
      let host = null;
      for (let attempt = 0; attempt < 10 && host === null; attempt++) {
        const candidate = benignHost[group](rng);
        // News hosts are real sites that mention brands in articles; others must be brand-free.
        if (group === 'news_awareness' || factory.isBrandFree(candidate)) host = candidate;
      }
      if (host === null || getRegistrableDomain(host, psl) === null) {
        skipped.push({ id, reason: 'no brand-free host' });
        continue;
      }
      const spec = build({ rng, values: fillers(rng), brandPool: group === 'finance_blog' ? financePool : allChosen });
      const decorated = decorate(spec, { kind: 'benign', rng, host });
      const paths = group === 'generic_shop' ? benignPaths.generic_shop[spec.subtype] : benignPaths[group];
      const url = pageUrl(host, rng, paths).replace('{n}', String(rng.between(100000, 9999999)));
      benign.push({ id, url, signals: renderSignals(decorated, url, rng), template: group, variant: spec.subtype ?? group, brand: null, label: 'benign', group, imitates: null });
    }
  }

  const countBy = (rows, key) => rows.reduce((acc, row) => ({ ...acc, [row[key]]: (acc[row[key]] ?? 0) + 1 }), {});
  const manifest = {
    format: 'scamsense-synthetic',
    formatVersion: 1,
    seed,
    brandsPerTemplate,
    pagesPerVariant,
    benignCounts,
    engineDataVersions: engine.dataVersions,
    generator: generatorHashes(),
    holdOut:
      '頁面文字、標題與欄位名稱皆為評估者自行撰寫，撰寫時未開啟 extension/data/lexicon.json（僅知道設計規格 §4.2 的類別名稱）；165 案例描述只作為情境參考，未複製段落。範本於第一次評估前凍結，generator 欄位記錄其 SHA-256。',
    brandsByTemplate: chosenByTemplate,
    counts: {
      scam: scam.length,
      benign: benign.length,
      scamByTemplate: countBy(scam, 'template'),
      scamByVariant: countBy(scam, 'variant'),
      benignByGroup: countBy(benign, 'group'),
    },
    skipped,
  };
  return { scam, benign, manifest };
}

function toJsonl(rows) {
  return rows.map((row) => JSON.stringify(row)).join('\n') + '\n';
}

/** File name -> content of a built set. */
export function renderFiles(set) {
  return {
    'scam.jsonl': toJsonl(set.scam),
    'benign.jsonl': toJsonl(set.benign),
    'manifest.json': `${JSON.stringify(set.manifest, null, 2)}\n`,
  };
}

function parsePositiveInt(value, name) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 1000) throw new Error(`--${name} must be an integer between 1 and 1000`);
  return n;
}

async function main(argv) {
  const { values } = parseArgs({
    args: argv,
    options: {
      out: { type: 'string', default: SYNTHETIC_DIR },
      seed: { type: 'string', default: DEFAULT_SEED },
      'brands-per-template': { type: 'string', default: '9' },
      'pages-per-variant': { type: 'string', default: '3' },
      check: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (values.help) {
    console.log('用法：node evaluation/build-synthetic.mjs [--out DIR] [--seed TEXT] [--brands-per-template N] [--pages-per-variant N] [--check]');
    return 0;
  }
  const started = Date.now();
  const set = buildSyntheticSet({
    seed: values.seed,
    brandsPerTemplate: parsePositiveInt(values['brands-per-template'], 'brands-per-template'),
    pagesPerVariant: parsePositiveInt(values['pages-per-variant'], 'pages-per-variant'),
  });
  const files = renderFiles(set);
  const outDir = path.resolve(values.out);
  if (values.check) {
    const stale = Object.entries(files).filter(([name, content]) => !existsSync(path.join(outDir, name)) || readFileSync(path.join(outDir, name), 'utf8') !== content);
    if (stale.length > 0) {
      console.error(`合成測試集與產生器不一致：${stale.map(([name]) => name).join(', ')}`);
      return 1;
    }
    console.log('合成測試集與產生器一致。');
    return 0;
  }
  mkdirSync(outDir, { recursive: true });
  for (const [name, content] of Object.entries(files)) writeFileSync(path.join(outDir, name), content, 'utf8');
  const { counts } = set.manifest;
  console.log(`已產生 ${counts.scam} 個詐騙頁、${counts.benign} 個正常頁（略過 ${set.manifest.skipped.length} 個）→ ${repoRelative(outDir)}（${Date.now() - started} ms）`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error) => {
      console.error(error instanceof Error ? error.message : error);
      process.exit(1);
    },
  );
}
