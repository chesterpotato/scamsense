/**
 * Runs the real engine over evaluation items and accumulates the statistics of
 * design spec §7: flag rates at >= low / >= medium / >= high with Wilson 95 % CIs,
 * level counts, per-rule hit counts, the top false positives with their zh-TW
 * reasons, a deterministic sample of misses, and per-URL engine latency.
 *
 * "Detected" (scam sets) and "false positive" (benign sets) both mean "flagged at
 * the threshold"; the headline threshold is >= medium (banner or full-page warning).
 */
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';

import { proportion, summarizeLatency } from './stats.mjs';

export const THRESHOLDS = Object.freeze(['low', 'medium', 'high']);
const LEVEL_RANK = Object.freeze({ safe: 0, low: 1, medium: 2, high: 3 });

/** Fixed clock for deterministic verdicts (2026-12-18T00:00:00Z, the dataset retrieval date). */
export const EVAL_NOW = Date.UTC(2026, 11, 18);

/**
 * @param {string} level
 * @param {'low'|'medium'|'high'} threshold
 */
export function atLeast(level, threshold) {
  return (LEVEL_RANK[level] ?? 0) >= LEVEL_RANK[threshold];
}

function sortedObject(map) {
  return Object.fromEntries([...map].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)));
}

function hashKey(text) {
  return createHash('sha256').update(String(text)).digest('hex');
}

/** Statistics of one slice (subset) of a dataset under one configuration. */
class SliceStats {
  constructor() {
    this.n = 0;
    this.levels = { safe: 0, low: 0, medium: 0, high: 0 };
    this.ruleHits = new Map();
    this.positiveHits = new Map();
  }

  add(verdict) {
    this.n += 1;
    this.levels[verdict.level] = (this.levels[verdict.level] ?? 0) + 1;
    for (const id of new Set(verdict.findings.map((f) => f.id))) this.ruleHits.set(id, (this.ruleHits.get(id) ?? 0) + 1);
    for (const id of new Set(verdict.positives.map((f) => f.id))) this.positiveHits.set(id, (this.positiveHits.get(id) ?? 0) + 1);
  }

  toJSON() {
    const flagged = (threshold) => Object.entries(this.levels).filter(([level]) => atLeast(level, threshold)).reduce((sum, [, k]) => sum + k, 0);
    return {
      n: this.n,
      flagged: Object.fromEntries(THRESHOLDS.map((t) => [t, proportion(flagged(t), this.n)])),
      levels: { ...this.levels },
      ruleHits: sortedObject(this.ruleHits),
      positiveHits: sortedObject(this.positiveHits),
    };
  }
}

/** Compact zh-TW reasons of a verdict (risk findings, strongest first). */
export function reasonsOf(verdict, max = 6) {
  return verdict.findings.slice(0, max).map((f) => ({ id: f.id, points: f.points, title: f.title, detail: f.detail }));
}

/**
 * Accumulator for one (dataset, configuration) run.
 * @param {{kind: 'scam'|'benign', topN?: number, sampleN?: number, sampleSlice?: string, keepMissedFor?: string}} options
 *   `sampleSlice`: slice whose misses (level < medium) are sampled (scam sets);
 *   false positives (benign sets) are kept for every item with level >= low.
 */
export function createAccumulator({ kind, topN = 20, sampleN = 20, sampleSlice = 'all' }) {
  const slices = new Map();
  const skipped = new Map();
  const latencies = [];
  const top = []; // benign: highest-scoring flagged items
  const missed = []; // scam: deterministic sample of misses in `sampleSlice`
  const sliceOf = (key) => {
    if (!slices.has(key)) slices.set(key, new SliceStats());
    return slices.get(key);
  };

  function keepTop(item) {
    top.push(item);
    top.sort((a, b) => b.score - a.score || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    if (top.length > topN) top.length = topN;
  }

  function keepMissed(item) {
    missed.push(item);
    missed.sort((a, b) => (a.hash < b.hash ? -1 : 1));
    if (missed.length > sampleN) missed.length = sampleN;
  }

  return {
    /**
     * @param {object} verdict  engine Verdict
     * @param {string[]} sliceKeys  slices this item belongs to ('all' is added automatically)
     * @param {number} latencyMs
     * @param {{key: string, label?: object}} info  `key` identifies the item (domain or id)
     */
    add(verdict, sliceKeys, latencyMs, info) {
      for (const key of new Set(['all', ...sliceKeys])) sliceOf(key).add(verdict);
      latencies.push(latencyMs);
      const entry = () => ({
        key: info.key,
        url: verdict.url,
        registrableDomain: verdict.registrableDomain,
        score: verdict.score,
        level: verdict.level,
        reasons: reasonsOf(verdict),
        ...(info.label ?? {}),
      });
      if (kind === 'benign' && atLeast(verdict.level, 'low')) keepTop(entry());
      if (kind === 'scam' && !atLeast(verdict.level, 'medium') && (sampleSlice === 'all' || sliceKeys.includes(sampleSlice))) {
        keepMissed({ ...entry(), hash: hashKey(info.key) });
      }
    },

    /** Counts an item the engine does not analyse (spec §2.3 skip reasons). */
    skip(reason) {
      skipped.set(reason, (skipped.get(reason) ?? 0) + 1);
    },

    toJSON() {
      return {
        slices: Object.fromEntries([...slices].map(([key, stats]) => [key, stats.toJSON()])),
        skipped: sortedObject(skipped),
        latencyMs: summarizeLatency(latencies),
        ...(kind === 'benign' ? { topFalsePositives: top } : { missedSample: missed.map(({ hash, ...rest }) => rest), missedSampleSlice: sampleSlice }),
      };
    },
  };
}

/**
 * Analyses one item with timing. Returns null (and counts the skip) when the engine
 * does not analyse the URL.
 * @param {object} engine
 * @param {{url: string, signals?: object|null, reputation?: object|null, context?: object}} input
 * @param {ReturnType<typeof createAccumulator>} accumulator
 * @returns {{verdict: object, latencyMs: number}|null}
 */
export function analyzeTimed(engine, input, accumulator) {
  const host = engine.parseHost(input.url, { demoMode: false });
  if (host.skip) {
    accumulator.skip(host.reason);
    return null;
  }
  const started = performance.now();
  const verdict = engine.analyze({ url: input.url, signals: input.signals ?? null, reputation: input.reputation ?? null, context: input.context ?? { now: EVAL_NOW } });
  return { verdict, latencyMs: performance.now() - started };
}

/**
 * Runs `count` throw-away analyses so that the JIT has compiled the engine before
 * latencies are recorded.
 * @param {object} engine
 * @param {string[]} urls
 * @param {number} [count]
 */
export function warmUp(engine, urls, count = 2000) {
  for (let i = 0; i < count && urls.length > 0; i++) {
    const url = urls[i % urls.length];
    if (!engine.parseHost(url).skip) engine.analyze({ url, context: { now: EVAL_NOW } });
  }
}
