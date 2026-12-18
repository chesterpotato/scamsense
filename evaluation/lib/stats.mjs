/**
 * Small statistics helpers for the evaluation reports: Wilson score intervals for
 * proportions and percentiles for latency distributions.
 */

/** Two-sided 95 % normal quantile. */
export const Z95 = 1.959963984540054;

/**
 * Wilson score interval for a binomial proportion (better than the normal
 * approximation for rates near 0 or 1 and for small n).
 * @param {number} successes
 * @param {number} n
 * @param {number} [z]
 * @returns {[number, number]|null} null when n is 0
 */
export function wilsonInterval(successes, n, z = Z95) {
  if (!Number.isFinite(n) || n <= 0) return null;
  if (!Number.isFinite(successes) || successes < 0 || successes > n) throw new RangeError('wilsonInterval: 0 <= successes <= n');
  const p = successes / n;
  const z2 = z * z;
  const denominator = 1 + z2 / n;
  const center = (p + z2 / (2 * n)) / denominator;
  const half = (z * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n))) / denominator;
  return [Math.max(0, center - half), Math.min(1, center + half)];
}

/**
 * A proportion with its Wilson 95 % interval, rounded for JSON output.
 * @param {number} k
 * @param {number} n
 * @returns {{k: number, n: number, rate: number|null, ci95: [number, number]|null}}
 */
export function proportion(k, n) {
  const ci = wilsonInterval(k, n);
  return {
    k,
    n,
    rate: n > 0 ? round(k / n, 6) : null,
    ci95: ci === null ? null : [round(ci[0], 6), round(ci[1], 6)],
  };
}

/**
 * Percentile with linear interpolation between closest ranks (NumPy's default).
 * @param {number[]} sorted  ascending
 * @param {number} p  0..100
 * @returns {number|null}
 */
export function percentile(sorted, p) {
  if (!Array.isArray(sorted) || sorted.length === 0) return null;
  if (sorted.length === 1) return sorted[0];
  const rank = (Math.min(100, Math.max(0, p)) / 100) * (sorted.length - 1);
  const low = Math.floor(rank);
  const high = Math.ceil(rank);
  return sorted[low] + (sorted[high] - sorted[low]) * (rank - low);
}

/**
 * Latency summary in milliseconds.
 * @param {number[]} values
 * @returns {{n: number, mean: number|null, p50: number|null, p95: number|null, p99: number|null, max: number|null}}
 */
export function summarizeLatency(values) {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b);
  if (sorted.length === 0) return { n: 0, mean: null, p50: null, p95: null, p99: null, max: null };
  const mean = sorted.reduce((sum, v) => sum + v, 0) / sorted.length;
  return {
    n: sorted.length,
    mean: round(mean, 4),
    p50: round(percentile(sorted, 50), 4),
    p95: round(percentile(sorted, 95), 4),
    p99: round(percentile(sorted, 99), 4),
    max: round(sorted[sorted.length - 1], 4),
  };
}

/**
 * Rounds to a number of decimals (avoids float noise in JSON).
 * @param {number} value
 * @param {number} digits
 */
export function round(value, digits) {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}
