// Spec §2.2: analyze() is synchronous and must finish in < 20 ms for a typical
// page. The bounds below are loose so that slow CI machines still pass; typical
// numbers on a laptop are ~0.1 ms per URL-only verdict and ~0.5 ms per page.
import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, test } from 'node:test';
import { createEngine } from '../../extension/src/core/engine.js';
import { DATA_DIR, engineData, fixture, NOW, readJsonIfExists, signals } from '../fixtures/core/helpers.mjs';

const PAGES = ['fake-bank-login', 'installment-cancel', 'fake-investment-line', 'benign-shop-checkout', 'news-scam-article', 'official-bank', 'fake-etc-fine', 'parcel-fee'].map(signals);

/** Deterministic mix of benign, look-alike and random hosts. */
function sampleUrls(count) {
  const parts = ['cathaybk', 'esun', 'shopee', 'line', 'apple', 'paypal', 'tea', 'garden', 'news', 'login', 'secure', 'pay', 'tw', '888', 'vip', 'gov'];
  const suffixes = ['com', 'com.tw', 'net', 'top', 'xyz', 'vip', 'cc', 'tw', 'shop', 'github.io'];
  let seed = 7;
  const next = (n) => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed % n;
  };
  const urls = [];
  for (let i = 0; i < count; i += 1) {
    const words = Array.from({ length: 1 + next(3) }, () => parts[next(parts.length)]);
    const sub = next(4) === 0 ? 'www.' : next(5) === 0 ? 'cathaybk.com.tw.' : '';
    urls.push(`https://${sub}${words.join(next(2) ? '-' : '')}${next(10)}.${suffixes[next(suffixes.length)]}/path/${i}?q=${'x'.repeat(next(40))}`);
  }
  return urls;
}

function measure(engine, urls, withPages) {
  const started = performance.now();
  let slowest = 0;
  for (let i = 0; i < urls.length; i += 1) {
    const t0 = performance.now();
    engine.analyze({ url: urls[i], signals: withPages ? PAGES[i % PAGES.length] : null, context: { now: NOW } });
    slowest = Math.max(slowest, performance.now() - t0);
  }
  return { total: performance.now() - started, slowest };
}

describe('engine performance', () => {
  const urls = sampleUrls(1000);

  test('1,000 URL-only verdicts in < 2 s (fixture data)', () => {
    const engine = createEngine(engineData({ domainModel: fixture('domain-model.json') }));
    measure(engine, urls.slice(0, 50), false); // warm-up (JIT)
    const { total } = measure(engine, urls, false);
    assert.ok(total < 2000, `${total.toFixed(0)} ms`);
  });

  test('1,000 verdicts with page signals in < 2 s, none slower than 20 ms', () => {
    const engine = createEngine(engineData({ domainModel: fixture('domain-model.json') }));
    measure(engine, urls.slice(0, 50), true);
    const { total, slowest } = measure(engine, urls, true);
    assert.ok(total < 2000, `${total.toFixed(0)} ms`);
    assert.ok(slowest < 20, `slowest ${slowest.toFixed(1)} ms`);
  });

  const brands = readJsonIfExists(path.join(DATA_DIR, 'brands.json'));
  const lexicon = readJsonIfExists(path.join(DATA_DIR, 'lexicon.json'));
  (brands && lexicon ? test : test.skip)('production data: engine builds in < 1 s and pages stay under 20 ms', () => {
    const t0 = performance.now();
    const engine = createEngine(engineData({ brands, lexicon, domainModel: readJsonIfExists(path.join(DATA_DIR, 'domain-model.json')) }));
    const build = performance.now() - t0;
    assert.ok(build < 1000, `build ${build.toFixed(0)} ms`);
    measure(engine, urls.slice(0, 50), true);
    const { total, slowest } = measure(engine, urls, true);
    assert.ok(total < 2000, `${total.toFixed(0)} ms`);
    assert.ok(slowest < 20, `slowest ${slowest.toFixed(1)} ms`);
  });

  test('a huge page is bounded by the input limits', () => {
    const engine = createEngine(engineData());
    const big = {
      title: '國泰世華'.repeat(10_000),
      text: '保證獲利 穩賺不賠 加LINE '.repeat(100_000),
      headings: Array.from({ length: 10_000 }, () => '登入'),
      links: Array.from({ length: 100_000 }, (_, i) => ({ href: `https://x${i}.example.com/`, text: 'x' })),
      images: Array.from({ length: 100_000 }, () => 'https://www.cathaybk.com.tw/logo.png'),
      inputs: Array.from({ length: 100_000 }, () => ({ form: 0, type: 'password', visible: true })),
      forms: Array.from({ length: 10_000 }, () => ({ action: 'https://evil.example.net/', method: 'post' })),
    };
    const t0 = performance.now();
    const verdict = engine.analyze({ url: 'https://cathaybk-login.top/', signals: big, context: { now: NOW } });
    const elapsed = performance.now() - t0;
    assert.equal(verdict.level, 'high');
    assert.ok(elapsed < 500, `${elapsed.toFixed(0)} ms`);
  });
});
