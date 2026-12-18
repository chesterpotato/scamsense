#!/usr/bin/env node
/**
 * Builds tests/fixtures/eval/lookalike-parity.json: registrable domains on which
 * evaluation/tune_lookalike.py (Python port) must return exactly what the engine's
 * brandIndex.findLookalikes returns (tests/unit/eval-lookalike-parity.test.mjs).
 *
 *   node evaluation/lib/parity-fixture.mjs [--out FILE]
 *
 * The domains are a deterministic (SHA-256 ordered) sample of the normalised
 * datasets — look-alike hits of every type and unflagged domains from the 165 lists,
 * the MODA list and Tranco — plus hand-written edge cases (hyphen tricks, equal
 * hyphenated labels, distance-2 typos, stop words, platform and official domains,
 * generic and noTypo labels, 4-character tokens). Domains for which the engine
 * reports a homoglyph match are left out (the port has no confusables skeleton).
 * Everything is handled as strings; nothing is resolved.
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { createEngine, loadEngineData } from './engine-setup.mjs';
import { datasetByName, loadDataset } from './datasets.mjs';
import { EXTENSION_DATA_DIR, REPO_ROOT } from './paths.mjs';

export const FIXTURE_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'eval', 'lookalike-parity.json');

/** Fields compared between the two implementations. */
export function canonicalMatch(match) {
  return { type: match.type, brandId: match.brandId, official: match.official, token: match.token, matched: match.matched, distance: match.distance };
}

function sha(text) {
  return createHash('sha256').update(text).digest('hex');
}

function bySha(list) {
  return [...list].sort((a, b) => (sha(a) < sha(b) ? -1 : 1));
}

/** Hand-written edge cases derived from brands.json (strings only). */
function edgeCases(brands) {
  const out = new Set([
    // Equal hyphenated label with another suffix: only a TLD-swap candidate in JS.
    'cathay-cube.com', 'cathay-cube.net', 'sf-express.net', 'cathay-ins.com', '7-11.shop',
    // Hyphen tricks and hyphen-free comparisons.
    'ca-thay-bk.com', 'cathay-bk.com', 'cathaybk-tw.com', 's-hopee.com', 'shop-ee.tw', 'sho-pee-tw.com', '711.com.tw', '7-11-tw.com',
    'cathayinx.com', 'cathayins.com', 'sfexpres.com', 'sf-expres.com', 'sfexpress.shop', 's-fexpress.com',
    // Distance-2 typos of long labels, and near misses of short ones.
    'cathayholding.com', 'cathayhodings.net', 'cathayholdinqs.com', 'yahooo.com', 'yahho.com', 'yaho.net', 'gogle.com', 'googel.net',
    // Strings the old exploratory script flagged through hyphen-free distance 2 (now stop words or no match).
    'hkexpress.com', 'vnexpress.net', 'jtexpress.my', 'catharine.com', 'cathayan.net', 'fedpress.com', 'sgexpress.com',
    // Combos, combo typos and 4-character tokens.
    'shopee-login.com', 'login-shopee.top', 'shopeee-tw.com', 'shoppee-pay.com', 'pchome-24h.shop', 'momo-shop.com', 'momoshop-tw.com',
    'line-pay.cc', 'linepay-tw.com', 'esun-bank.com', 'esunbank-tw.top', 'ctbc-bank.xyz', 'ctbcbank-login.com', 'binance-tw.com', 'binanse.com',
    'metamask-wallet.app', 'metamsk.io', 'paypal-secure.com', 'paypa-l.com', 'apple-id-verify.com', 'appleid.com',
    // TLD swaps (brand with and without tldSwap) and short labels.
    'shopee.shop', 'shopee.com.tw', 'pchome.net', 'momo.tw', 'line.shop', 'cht.net', 'kktix.cc', 'binance.tw',
  ]);
  // Official and infra domains (never flagged) and platform domains (registrable tests skipped).
  for (const brand of brands.brands.slice(0, 40)) {
    out.add(brand.domains[0]);
    if (Array.isArray(brand.infraDomains) && brand.infraDomains.length > 0) out.add(brand.infraDomains[0]);
  }
  for (const domain of (brands.platformDomains ?? []).slice(0, 12)) out.add(domain);
  // Stop words as whole labels (silences typo/combo/combo_typo) and as parts.
  for (const word of bySha(brands.lookalikeStopWords ?? []).slice(0, 15)) {
    out.add(`${word}.com`);
    out.add(`${word}-pay.net`);
  }
  // Generic and noTypo labels: one-letter changes must not be typos.
  const generic = new Set(brands.genericTokens ?? []);
  for (const brand of brands.brands) {
    for (const domain of brand.domains) {
      const label = domain.split('.')[0];
      if ((generic.has(label) || (brand.noTypo ?? []).includes(label)) && label.length >= 5) out.add(`${label}s.com`);
    }
  }
  return [...out].map((d) => d.toLowerCase());
}

/**
 * Builds the fixture object.
 * @param {{engine?: object, brandsText?: string}} [options]
 */
export function buildParityFixture({ engine, brandsText } = {}) {
  const data = loadEngineData();
  const text = brandsText ?? readFileSync(path.join(EXTENSION_DATA_DIR, 'brands.json'), 'utf8');
  const eng = engine ?? createEngine({ ...data, domainModel: null });
  const matchesOf = (domain) => {
    const host = eng.parseHost(`https://${domain}/`);
    if (host.skip || host.registrableDomain !== domain) return null;
    return eng.brandIndex.findLookalikes(host).map(canonicalMatch);
  };

  const selected = new Map(); // domain -> origin
  const take = (domains, count, origin) => {
    let taken = 0;
    for (const domain of bySha(domains)) {
      if (taken >= count) break;
      if (selected.has(domain)) continue;
      const matches = matchesOf(domain);
      if (matches === null || matches.some((m) => m.type === 'lookalike_homoglyph')) continue;
      selected.set(domain, origin);
      taken += 1;
    }
  };

  const sources = [
    ['165', ['165_dns_suspended', '165_fake_investment']],
    ['moda', ['moda_fraud_urls']],
    ['tranco', ['tranco_top1000', 'tranco_longtail_test', 'tw_sites']],
  ];
  for (const [origin, names] of sources) {
    const domains = [...new Set(names.flatMap((name) => loadDataset(datasetByName(name)).rows.map((r) => r.domain).filter(Boolean)))];
    const byType = new Map();
    const unflagged = [];
    for (const domain of domains) {
      const matches = matchesOf(domain);
      if (matches === null) continue;
      if (matches.length === 0) unflagged.push(domain);
      for (const type of new Set(matches.map((m) => m.type))) {
        if (!byType.has(type)) byType.set(type, []);
        byType.get(type).push(domain);
      }
    }
    for (const [type, list] of [...byType].sort()) take(list, origin === 'tranco' ? 40 : 30, `${origin}:${type}`);
    take(unflagged, origin === 'tranco' ? 60 : 40, `${origin}:none`);
  }
  const brands = JSON.parse(text);
  take(edgeCases(brands), Infinity, 'edge');

  const domains = [...selected.keys()].sort();
  return {
    format: 'scamsense-lookalike-parity',
    formatVersion: 1,
    note: 'Registrable domains (strings only, never resolved) on which evaluation/tune_lookalike.py must equal engine.brandIndex.findLookalikes. Regenerate with `node evaluation/lib/parity-fixture.mjs`.',
    brandsSha256: sha(text),
    origins: Object.fromEntries(domains.map((d) => [d, selected.get(d)])),
    expected: Object.fromEntries(domains.map((d) => [d, matchesOf(d)])),
  };
}

async function main(argv) {
  const { values } = parseArgs({ args: argv, options: { out: { type: 'string', default: FIXTURE_PATH } } });
  const fixture = buildParityFixture();
  mkdirSync(path.dirname(values.out), { recursive: true });
  writeFileSync(values.out, `${JSON.stringify(fixture, null, 1)}\n`, 'utf8');
  const flagged = Object.values(fixture.expected).filter((m) => m.length > 0).length;
  console.log(`${Object.keys(fixture.expected).length} domains (${flagged} flagged) -> ${values.out}`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((code) => process.exit(code), (error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  });
}
