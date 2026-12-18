/**
 * Rendering of the warning page (warning.html). Pure DOM code without chrome.* so it
 * can be tested with jsdom; every dynamic value is inserted as text.
 */
import { clear, h } from '../shared/dom.js';
import { formatMs, hostDisplay, severityInfo, truncate } from '../shared/format.js';
import { levelLabel } from '../shared/levels.js';

const MAX_REASONS = 10;

/**
 * "偵測耗時 3 毫秒（快取）" for a warning response.
 * @param {{elapsedMs?: number, cached?: boolean, source?: string}} data
 * @returns {string}
 */
export function detectionTimeText({ elapsedMs, cached, source }) {
  let suffix = '';
  if (source === 'blocklist') suffix = '（165 清單）';
  else if (cached) suffix = '（快取）';
  return `偵測耗時 ${formatMs(elapsedMs)}${suffix}`;
}

function visitedHost(url) {
  try {
    return new URL(url).host;
  } catch {
    return '';
  }
}

function reasonItem(finding) {
  const severity = severityInfo(finding.severity);
  return h('li', { class: 'reason' },
    h('span', { class: `sev sev-${severity.key}`, role: 'img', 'aria-label': `嚴重程度：${severity.label}` }, severity.symbol),
    h('div', null,
      h('p', { class: 'reason-title' }, truncate(finding.title, 120)),
      finding.detail ? h('p', { class: 'reason-detail' }, truncate(finding.detail, 400)) : null));
}

/**
 * Fills the warning page with a SS_GET_WARNING response.
 * @param {Document} doc
 * @param {{url: string, verdict: object, cached: boolean, source?: string, elapsedMs: number}} data
 */
export function renderWarning(doc, data) {
  const verdict = data.verdict ?? {};
  const host = hostDisplay(verdict);
  const byId = (id) => doc.getElementById(id);

  byId('ss-domain').textContent = host.unicode || visitedHost(data.url);
  const punycode = byId('ss-punycode');
  punycode.hidden = !host.differs;
  punycode.textContent = host.differs ? `實際網域（Punycode 編碼）：${host.ascii}` : '';

  // Demo hosts (*.localhost) are analysed without the suffix; show what was really visited.
  const visited = visitedHost(data.url);
  const visitedLine = byId('ss-visited');
  visitedLine.hidden = !visited || visited === host.ascii;
  visitedLine.textContent = visitedLine.hidden ? '' : `實際開啟的網址主機：${visited}`;

  const level = byId('ss-level');
  level.textContent = levelLabel(verdict.level);
  level.className = `chip level-${verdict.level === 'high' || verdict.level === 'medium' || verdict.level === 'low' ? verdict.level : 'safe'}`;
  byId('ss-score').textContent = `風險分數 ${Number.isFinite(verdict.score) ? verdict.score : '—'}／100`;
  byId('ss-elapsed').textContent = detectionTimeText(data);

  const reasons = byId('ss-reasons');
  clear(reasons);
  const findings = Array.isArray(verdict.findings) ? verdict.findings.slice(0, MAX_REASONS) : [];
  for (const finding of findings) reasons.append(reasonItem(finding));
  if (findings.length === 0) reasons.append(h('li', { class: 'reason' }, '此網域先前已被判定為高風險。'));

  byId('ss-error').hidden = true;
  byId('ss-site').hidden = false;
  byId('ss-why').hidden = false;
  byId('ss-proceed-box').hidden = false;
}

/**
 * Shows an error instead of the details (unknown, used or expired token).
 * @param {Document} doc
 * @param {string} message zh-TW text
 */
export function renderWarningError(doc, message) {
  const error = doc.getElementById('ss-error');
  error.textContent = message;
  error.hidden = false;
  for (const id of ['ss-site', 'ss-why', 'ss-proceed-box']) doc.getElementById(id).hidden = true;
  doc.getElementById('ss-report').disabled = true;
}
