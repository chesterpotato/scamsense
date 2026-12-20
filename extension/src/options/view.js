/**
 * Rendering helpers for the options page (statistics dashboard, allowlist, blocklist
 * status). Pure DOM code without chrome.* so it can be tested with jsdom; every dynamic
 * value is inserted as text.
 */
import { clear, h } from '../shared/dom.js';
import { formatDateTime, formatMs, formatNumber } from '../shared/format.js';
import { levelLabel } from '../shared/levels.js';

const RECENT_EVENTS = 20;

function tile(label, value, level) {
  return h('div', { class: level ? `tile level-${level}` : 'tile' },
    h('span', { class: 'tile-value' }, formatNumber(value)),
    h('span', { class: 'tile-label' }, label));
}

function histogram(title, buckets) {
  const entries = Object.entries(buckets ?? {});
  const max = Math.max(1, ...entries.map(([, count]) => count));
  return h('figure', { class: 'histogram' },
    h('figcaption', null, title),
    h('table', null, h('tbody', null, entries.map(([label, count]) => h('tr', null,
      h('th', { scope: 'row' }, `${label} 毫秒`),
      h('td', null, h('meter', { min: 0, max, value: count, 'aria-label': `${label} 毫秒：${count} 次` })),
      h('td', { class: 'num' }, formatNumber(count)))))));
}

function recentEvents(events) {
  const recent = events.slice(-RECENT_EVENTS).reverse();
  if (recent.length === 0) return h('p', { class: 'muted' }, '目前沒有低風險以上的網站紀錄。');
  return h('table', { class: 'events' },
    h('caption', null, `最近 ${recent.length} 筆可疑網站紀錄（只記錄網域）`),
    h('thead', null, h('tr', null, ['時間', '網域', '等級', '分數', '耗時'].map((name) => h('th', { scope: 'col' }, name)))),
    h('tbody', null, recent.map((event) => h('tr', null,
      h('td', null, formatDateTime(event.ts)),
      h('td', { dir: 'ltr' }, event.registrableDomain),
      h('td', null, levelLabel(event.level)),
      h('td', { class: 'num' }, formatNumber(event.score)),
      h('td', { class: 'num' }, `${formatMs(event.elapsedMs)}${event.cached ? '（快取）' : ''}`)))));
}

/**
 * Renders the local statistics (SS_GET_STATS response `stats`).
 * @param {HTMLElement} container
 * @param {object} stats
 */
export function renderStats(container, stats) {
  clear(container);
  const { counters } = stats;
  const pages = counters.pages;
  const analysed = pages.safe + pages.low + pages.medium + pages.high;
  container.append(
    h('p', { class: 'muted' }, `統計起始時間：${formatDateTime(stats.since)}`),
    h('div', { class: 'tiles' },
      tile('分析頁面', analysed),
      tile('高風險', pages.high, 'high'),
      tile('中風險', pages.medium, 'medium'),
      tile('低風險', pages.low, 'low'),
      tile('顯示警告頁', counters.warningsShown),
      tile('顯示提醒橫幅', counters.bannersShown),
      tile('選擇仍要前往', counters.proceeds),
      tile('回報誤判', counters.reports.false_positive),
      tile('回報詐騙網站', counters.reports.missed_scam)),
    h('div', { class: 'histograms' },
      histogram('頁面分析耗時', stats.histograms.analysisMs),
      histogram('快取網域檢查耗時', stats.histograms.cachedCheckMs)),
    recentEvents(stats.events));
}

/**
 * Renders the permanent allowlist with a remove button per entry.
 * @param {HTMLElement} list <ul>
 * @param {string[]} domains
 * @param {(domain: string) => void} onRemove
 */
export function renderAllowlist(list, domains, onRemove) {
  clear(list);
  if (domains.length === 0) {
    list.append(h('li', { class: 'muted' }, '允許清單目前是空的。'));
    return;
  }
  for (const domain of domains) {
    const remove = h('button', { type: 'button', 'aria-label': `從允許清單移除 ${domain}` }, '移除');
    remove.addEventListener('click', () => onRemove(domain));
    list.append(h('li', null, h('span', { dir: 'ltr' }, domain), remove));
  }
}

/**
 * Renders the SS_GET_STATUS response as a definition list.
 * @param {HTMLElement} list <dl>
 * @param {{blocklist: {count: number, updatedAt: string, fetchedAt: number}, backendPermitted: boolean}} status
 */
export function renderBlocklistStatus(list, status) {
  clear(list);
  const { blocklist } = status;
  const rows = [
    ['165 清單筆數', blocklist.count > 0 ? formatNumber(blocklist.count) : '尚未同步'],
    ['清單資料時間', blocklist.updatedAt ? formatDateTime(blocklist.updatedAt) : '—'],
    ['上次同步', blocklist.fetchedAt > 0 ? formatDateTime(blocklist.fetchedAt) : '—'],
    ['連線授權', status.backendPermitted ? '已授權' : '尚未授權，請重新儲存服務網址'],
  ];
  if (status.offlineIndex) {
    const { month, count } = status.offlineIndex;
    const label = blocklist.count > 0 ? '內建 165 主機清單（並存）' : '目前使用的內建 165 備援';
    rows.push([label, formatNumber(count) + ' 個主機（民國 ' + month.slice(0, 3) + ' 年 ' + month.slice(3) + ' 月）']);
  }
  for (const [term, value] of rows) list.append(h('dt', null, term), h('dd', null, value));
}

/**
 * File name for a statistics export, e.g. "scamsense-stats-20261218-0930.json".
 * @param {Date} date
 * @returns {string}
 */
export function exportFileName(date) {
  const pad = (value) => String(value).padStart(2, '0');
  const stamp = `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}`;
  return `scamsense-stats-${stamp}.json`;
}
