/**
 * Deterministic pseudo-random numbers for the synthetic test set.
 *
 * Every generated sample gets its own generator seeded from (global seed, sample
 * id), so adding or removing a sample never changes the others and the output is
 * byte-identical across runs and machines.
 */
import { createHash } from 'node:crypto';

/** 32-bit seed from any string (first 4 bytes of SHA-256). */
export function seedFrom(text) {
  return createHash('sha256').update(String(text), 'utf8').digest().readUInt32BE(0);
}

/**
 * mulberry32: small, fast, good enough for test-data generation (not for crypto).
 * @param {string|number} seed
 */
export function createRng(seed) {
  let state = (typeof seed === 'number' ? seed : seedFrom(seed)) >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const rng = {
    /** Float in [0, 1). */
    next,
    /** Integer in [0, n). */
    int: (n) => Math.floor(next() * n),
    /** Integer in [min, max]. */
    between: (min, max) => min + Math.floor(next() * (max - min + 1)),
    /** True with probability p. */
    chance: (p) => next() < p,
    /** One element of a non-empty array. */
    pick: (items) => items[Math.floor(next() * items.length)],
    /** One value of [[value, weight], ...]. */
    weighted: (pairs) => {
      const total = pairs.reduce((sum, [, w]) => sum + w, 0);
      let x = next() * total;
      for (const [value, weight] of pairs) {
        x -= weight;
        if (x < 0) return value;
      }
      return pairs[pairs.length - 1][0];
    },
    /** A shuffled copy (Fisher–Yates). */
    shuffle: (items) => {
      const out = [...items];
      for (let i = out.length - 1; i > 0; i--) {
        const j = Math.floor(next() * (i + 1));
        [out[i], out[j]] = [out[j], out[i]];
      }
      return out;
    },
    /** `count` distinct elements in random order. */
    sample: (items, count) => rng.shuffle(items).slice(0, count),
    /** String of `length` characters from `alphabet`. */
    chars: (alphabet, length) => Array.from({ length }, () => alphabet[Math.floor(next() * alphabet.length)]).join(''),
  };
  return rng;
}
