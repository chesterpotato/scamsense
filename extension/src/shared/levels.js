/**
 * Risk-level presentation shared by the service worker (badge) and the extension pages.
 * zh-TW level names come from the core engine (core/messages.js#LEVEL_LABELS) so the
 * wording lives in one place; colours and badge texts are UI concerns and live here.
 */
import { LEVEL_LABELS } from '../core/messages.js';

export { LEVEL_LABELS };

/** Levels from least to most severe. */
export const LEVEL_ORDER = Object.freeze(['safe', 'low', 'medium', 'high']);

export const LEVEL_COLORS = Object.freeze({
  high: '#d93025',
  medium: '#f29900',
  low: '#f9ab00',
  safe: '#188038',
});

/**
 * Toolbar badge per state. The text differs per level (not only the colour) so the
 * badge stays readable for colour-blind users; the tooltip carries the full sentence.
 */
export const BADGES = Object.freeze({
  high: Object.freeze({ text: '高', color: LEVEL_COLORS.high, textColor: '#ffffff' }),
  medium: Object.freeze({ text: '中', color: LEVEL_COLORS.medium, textColor: '#202124' }),
  low: Object.freeze({ text: '低', color: LEVEL_COLORS.low, textColor: '#202124' }),
  official: Object.freeze({ text: '✓', color: LEVEL_COLORS.safe, textColor: '#ffffff' }),
});

/**
 * Position of `level` in LEVEL_ORDER (-1 for unknown values).
 * @param {string} level
 * @returns {number}
 */
export function levelRank(level) {
  return LEVEL_ORDER.indexOf(level);
}

/**
 * zh-TW name of a level, e.g. 'high' -> '高風險'.
 * @param {string} level
 * @returns {string}
 */
export function levelLabel(level) {
  return Object.hasOwn(LEVEL_LABELS, level) ? LEVEL_LABELS[level] : '未知';
}
