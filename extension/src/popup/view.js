/**
 * Rendering helpers for the popup. Pure DOM code without chrome.* so it can be tested
 * with jsdom; every dynamic value is inserted as text.
 */
import { clear, h } from '../shared/dom.js';
import { hostDisplay, truncate } from '../shared/format.js';
import { levelLabel } from '../shared/levels.js';

const MAX_REASONS = 3;

const SKIP_TEXT = Object.freeze({
  protection_disabled: '即時防護已暫停。打開右上角的「即時防護」即可恢復偵測。',
  not_http: '這個頁面不是一般網站（例如新分頁或瀏覽器設定頁），不需要檢查。',
  warning_page: '這是 ScamSense 的警告頁面。',
  local_or_private: '這是本機或私人網路位址，不在檢查範圍內。',
  invalid_url: '無法辨識這個頁面的網址。',
  no_registrable_domain: '無法辨識這個頁面的網域。',
  unavailable: '目前無法取得這個分頁的資訊，請重新整理頁面後再試。',
});

const levelClass = (level) => (['high', 'medium', 'low'].includes(level) ? `level-${level}` : 'level-safe');

/**
 * A summary card for a verdict: level chip, score, domain, official marker and the
 * top reasons.
 * @param {object} verdict compact verdict from the service worker
 * @param {{partial?: boolean}} [options]
 * @returns {HTMLElement}
 */
export function verdictCard(verdict, { partial = false } = {}) {
  const host = hostDisplay(verdict);
  const findings = Array.isArray(verdict.findings) ? verdict.findings.slice(0, MAX_REASONS) : [];
  const official = verdict.officialBrand && verdict.level === 'safe';
  return h('div', { class: 'verdict' },
    h('div', { class: 'verdict-head' },
      h('span', { class: `chip ${levelClass(verdict.level)}` }, levelLabel(verdict.level)),
      h('span', { class: 'score' }, `風險分數 ${Number.isFinite(verdict.score) ? verdict.score : '—'}／100`)),
    h('p', { class: 'domain', dir: 'ltr' }, host.unicode || '（未知網域）'),
    host.differs ? h('p', { class: 'punycode' }, `Punycode：${host.ascii}`) : null,
    official ? h('p', { class: 'official' }, `✓ 官方網站：${verdict.officialBrand.name}`) : null,
    partial ? h('p', { class: 'muted' }, '目前只根據網址判斷；重新整理頁面即可完整分析。') : null,
    findings.length > 0
      ? h('ol', { class: 'reasons' }, findings.map((finding) => h('li', null,
        h('strong', null, truncate(finding.title, 80)),
        finding.detail ? h('span', { class: 'detail' }, truncate(finding.detail, 160)) : null)))
      : h('p', { class: 'muted' }, official ? '這是已知品牌的官方網域。' : '沒有發現明顯的可疑跡象。'));
}

/**
 * Renders the SS_GET_TAB_VERDICT response into `container`.
 * @param {HTMLElement} container
 * @param {{verdict?: object | null, partial?: boolean, skip?: string, error?: string}} response
 * @param {string} errorMessage zh-TW text for error responses
 */
export function renderTabVerdict(container, response, errorMessage) {
  clear(container);
  if (response.verdict) {
    container.append(verdictCard(response.verdict, { partial: response.partial === true }));
  } else if (response.error) {
    container.append(h('p', { class: 'error' }, errorMessage));
  } else {
    container.append(h('p', { class: 'muted' }, SKIP_TEXT[response.skip] ?? '這個頁面目前沒有檢查結果。'));
  }
}

/**
 * Renders the SS_CHECK_URL response into `container`.
 * @param {HTMLElement} container
 * @param {{verdict?: object, error?: string, message?: string}} response
 * @param {string} errorMessage zh-TW text for error responses
 */
export function renderCheckResult(container, response, errorMessage) {
  clear(container);
  if (response.verdict) container.append(verdictCard(response.verdict, { partial: true }));
  else container.append(h('p', { class: 'error' }, errorMessage));
}
