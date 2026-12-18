/**
 * Per-tab toolbar badge and tooltip (design spec §2.6): high = red, medium = orange,
 * low = yellow, official brand domain = green ✓, safe = no badge.
 */
import { BADGES, levelLabel } from '../shared/levels.js';

const DEFAULT_TITLE = 'ScamSense 防詐偵測';
const RISK_LEVELS = new Set(['high', 'medium', 'low']);

/**
 * @param {typeof chrome.action} action
 */
export function createBadge(action) {
  async function apply(tabId, { text, color, textColor, title }) {
    const calls = [action.setBadgeText({ tabId, text }), action.setTitle({ tabId, title })];
    if (text) {
      calls.push(action.setBadgeBackgroundColor({ tabId, color }));
      if (typeof action.setBadgeTextColor === 'function') calls.push(action.setBadgeTextColor({ tabId, color: textColor }));
    }
    // The tab may close while the verdict is computed; a failed badge update is harmless.
    await Promise.allSettled(calls);
  }

  return {
    /**
     * Shows the badge for a verdict.
     * @param {number} tabId
     * @param {{level: string, score: number, officialBrand?: {name: string} | null}} verdict
     */
    showVerdict(tabId, verdict) {
      if (verdict.level === 'safe' && verdict.officialBrand) {
        return apply(tabId, { ...BADGES.official, title: `ScamSense：${verdict.officialBrand.name} 官方網站` });
      }
      if (!RISK_LEVELS.has(verdict.level)) return apply(tabId, { text: '', title: DEFAULT_TITLE });
      return apply(tabId, {
        ...BADGES[verdict.level],
        title: `ScamSense：${levelLabel(verdict.level)}（風險分數 ${verdict.score}）`,
      });
    },

    /** Badge for the warning page itself. */
    showBlocked(tabId) {
      return apply(tabId, { ...BADGES.high, title: 'ScamSense：已攔截可疑網站' });
    },

    /** @param {number} tabId */
    clear(tabId) {
      return apply(tabId, { text: '', title: DEFAULT_TITLE });
    },
  };
}
