/**
 * Scoring (design spec §2.6, §2.7): sum of finding points, critical floor,
 * level thresholds, and the group caps applied by the analyzers.
 *
 * Group caps are applied where the findings are produced (look-alikes in the URL
 * analyzer, lexicon phrases in the page analyzer) by trimming the weakest
 * findings of the group. That keeps the points shown to the user adding up to
 * the score instead of hiding a cap inside the sum.
 */
import { DEFAULT_CONFIG, SENSITIVITY_PRESETS } from './config.js';

function isThresholds(value) {
  return (
    value !== null &&
    typeof value === 'object' &&
    ['high', 'medium', 'low'].every((key) => typeof value[key] === 'number' && Number.isFinite(value[key]))
  );
}

/**
 * Maps a score to a level with the given thresholds (spec §2.6).
 * @param {number} score
 * @param {{high: number, medium: number, low: number}} thresholds
 * @returns {'safe'|'low'|'medium'|'high'}
 */
export function levelForScore(score, thresholds) {
  const t = isThresholds(thresholds) ? thresholds : SENSITIVITY_PRESETS.balanced;
  if (score >= t.high) return 'high';
  if (score >= t.medium) return 'medium';
  if (score >= t.low) return 'low';
  return 'safe';
}

/**
 * Scores a list of findings: `clamp(round(sum of points), 0, 100)`, raised to the
 * critical floor when any finding is critical, then mapped to a level.
 * Official-brand / allow-list overrides are applied by the engine.
 *
 * @param {Array<{points: number, severity: string}>} findings
 * @param {{high: number, medium: number, low: number}} thresholds  a SENSITIVITY_PRESETS entry
 * @param {{criticalFloor?: number}} [options]
 * @returns {{score: number, level: 'safe'|'low'|'medium'|'high'}}
 */
export function scoreFindings(findings, thresholds, { criticalFloor = DEFAULT_CONFIG.scoring.criticalFloor } = {}) {
  let sum = 0;
  let critical = false;
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (finding === null || typeof finding !== 'object') continue;
    if (typeof finding.points === 'number' && Number.isFinite(finding.points)) sum += finding.points;
    if (finding.severity === 'critical') critical = true;
  }
  let score = Math.min(100, Math.max(0, Math.round(sum)));
  if (critical) score = Math.max(score, criticalFloor);
  return { score, level: levelForScore(score, thresholds) };
}

/**
 * Caps the total points of one group of risk findings (spec §2.7). Findings are
 * kept strongest first; the one that crosses the cap is trimmed (its original
 * points are kept in `evidence.cappedFrom`) and the rest are dropped.
 *
 * @template {{points: number, evidence?: object}} F
 * @param {F[]} findings  findings of one group, all with points > 0
 * @param {number} cap
 * @returns {F[]}
 */
export function capGroupPoints(findings, cap) {
  const sorted = [...findings].sort((a, b) => b.points - a.points);
  const kept = [];
  let budget = cap;
  for (const finding of sorted) {
    if (budget <= 0) break;
    if (finding.points <= budget) {
      kept.push(finding);
      budget -= finding.points;
    } else {
      kept.push({ ...finding, points: budget, evidence: { ...finding.evidence, cappedFrom: finding.points } });
      budget = 0;
    }
  }
  return kept;
}
