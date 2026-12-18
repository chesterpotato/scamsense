/**
 * Aggregation of the one-week user study (docs/user-study.md, design spec §5.5).
 *
 * Input: statistics files exported from the extension's options page
 * ({format: 'scamsense-local-stats', formatVersion: 1, exportedAt, stats: {...}},
 * see extension/src/background/stats.js), one per participant, named
 * `participant-<code>.json`. Output: per-participant and overall AGGREGATES only.
 * Domains are read to count distinct domains, but never returned or printed.
 */
import { proportion } from './stats.mjs';

export const EXPORT_FORMAT = 'scamsense-local-stats';
export const LEVELS = Object.freeze(['safe', 'low', 'medium', 'high']);
/** Histogram buckets of stats.js (label, exclusive upper bound in ms). */
export const BUCKETS = Object.freeze([
  ['0-4', 5], ['5-9', 10], ['10-19', 20], ['20-49', 50], ['50-99', 100],
  ['100-249', 250], ['250-499', 500], ['500-999', 1000], ['1000+', Infinity],
]);
const DOMAIN = /^(?=.{1,253}$)[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$/;
const MAX_EVENTS = 2000;

const count = (value) => (Number.isInteger(value) && value >= 0 ? value : 0);
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const domainOf = (value) => (typeof value === 'string' && DOMAIN.test(value) ? value : null);

/**
 * Participant code from a file name: "participant-P03.json" -> "P03"; other names
 * keep their stem.
 * @param {string} fileName
 */
export function participantId(fileName) {
  const stem = String(fileName).replace(/\.json$/i, '');
  const match = /^participant[-_](.+)$/i.exec(stem);
  return (match ? match[1] : stem).slice(0, 40);
}

/**
 * Validates one parsed export file.
 * @returns {{ok: true, data: object}|{ok: false, reason: string}}
 */
export function validateExport(json) {
  if (!isObject(json) || json.format !== EXPORT_FORMAT) return { ok: false, reason: '不是 ScamSense 統計匯出檔' };
  if (json.formatVersion !== 1) return { ok: false, reason: `不支援的格式版本 ${json.formatVersion}` };
  if (!isObject(json.stats) || json.stats.schema !== 1 || !isObject(json.stats.counters)) return { ok: false, reason: '缺少 stats 內容' };
  return { ok: true, data: json };
}

function histogram(raw) {
  const out = Object.fromEntries(BUCKETS.map(([label]) => [label, 0]));
  if (isObject(raw)) for (const [label] of BUCKETS) out[label] = count(raw[label]);
  return out;
}

/**
 * Bucket that contains the p-th percentile of a histogram, e.g. "5-9" (ms).
 * @param {Record<string, number>} hist
 * @param {number} p  0..1
 * @returns {string|null}
 */
export function histogramPercentile(hist, p) {
  const total = BUCKETS.reduce((sum, [label]) => sum + hist[label], 0);
  if (total === 0) return null;
  const rank = Math.max(1, Math.ceil(p * total)); // nearest-rank definition
  let seen = 0;
  for (const [label] of BUCKETS) {
    seen += hist[label];
    if (seen >= rank) return label;
  }
  return BUCKETS[BUCKETS.length - 1][0];
}

/** Share of histogram entries strictly below `ms` (bucket bounds only). */
export function shareBelow(hist, ms) {
  const total = BUCKETS.reduce((sum, [label]) => sum + hist[label], 0);
  if (total === 0) return null;
  const below = BUCKETS.filter(([, upper]) => upper <= ms).reduce((sum, [label]) => sum + hist[label], 0);
  return proportion(below, total);
}

function addHist(a, b) {
  return Object.fromEntries(BUCKETS.map(([label]) => [label, a[label] + b[label]]));
}

/**
 * Aggregates of one participant's export.
 * @param {string} id
 * @param {object} data  a validated export
 */
export function summarizeParticipant(id, data) {
  const { stats } = data;
  const c = stats.counters;
  const pages = Object.fromEntries(LEVELS.map((level) => [level, count(c.pages?.[level])]));
  const totalPages = LEVELS.reduce((sum, level) => sum + pages[level], 0);
  const events = Array.isArray(stats.events) ? stats.events : [];
  const feedback = Array.isArray(stats.feedback) ? stats.feedback : [];
  const flaggedDomains = new Set();
  for (const event of events) {
    const domain = domainOf(event?.registrableDomain);
    if (domain && (event.level === 'medium' || event.level === 'high')) flaggedDomains.add(domain);
  }
  const fpDomains = new Set();
  const fpDomainsAll = new Set();
  for (const entry of feedback) {
    const domain = domainOf(entry?.registrableDomain);
    if (entry?.kind !== 'false_positive' || !domain) continue;
    fpDomainsAll.add(domain);
    if (flaggedDomains.has(domain)) fpDomains.add(domain);
  }
  const since = Date.parse(stats.since);
  const exported = Date.parse(data.exportedAt);
  return {
    id,
    days: Number.isFinite(since) && Number.isFinite(exported) ? Math.round(((exported - since) / 86_400_000) * 10) / 10 : null,
    extensionVersion: typeof data.extensionVersion === 'string' ? data.extensionVersion.slice(0, 20) : null,
    sensitivity: typeof data.settings?.sensitivity === 'string' ? data.settings.sensitivity.slice(0, 20) : null,
    backendEnabled: data.settings?.backendEnabled === true,
    pages,
    totalPages,
    warningsShown: count(c.warningsShown),
    bannersShown: count(c.bannersShown),
    proceeds: count(c.proceeds),
    leaves: count(c.leaves),
    manualChecks: count(c.manualChecks),
    reputationQueries: count(c.reputationQueries),
    reputationFailures: count(c.reputationFailures),
    reports: { falsePositive: count(c.reports?.false_positive), missedScam: count(c.reports?.missed_scam) },
    flaggedDomains: flaggedDomains.size,
    fpReportedFlaggedDomains: fpDomains.size,
    fpReportedDomainsAnyLevel: fpDomainsAll.size,
    eventsTruncated: events.length >= MAX_EVENTS,
    analysisMs: histogram(stats.histograms?.analysisMs),
    cachedCheckMs: histogram(stats.histograms?.cachedCheckMs),
  };
}

/** Derived rates of a participant summary or of the overall sum. */
export function ratesOf(s) {
  const warnings = s.warningsShown + s.bannersShown;
  return {
    measuredFpRate: proportion(s.fpReportedFlaggedDomains, s.flaggedDomains),
    warningsPer100Pages: s.totalPages > 0 ? (100 * warnings) / s.totalPages : null,
    fullWarningsPer100Pages: s.totalPages > 0 ? (100 * s.warningsShown) / s.totalPages : null,
    proceedShare: proportion(s.proceeds, s.warningsShown),
    proceedAmongDecisions: proportion(s.proceeds, s.proceeds + s.leaves),
    analysisP50: histogramPercentile(s.analysisMs, 0.5),
    analysisP95: histogramPercentile(s.analysisMs, 0.95),
    cachedP50: histogramPercentile(s.cachedCheckMs, 0.5),
    cachedP95: histogramPercentile(s.cachedCheckMs, 0.95),
    cachedUnder1s: shareBelow(s.cachedCheckMs, 1000),
  };
}

/** Sum of participant summaries (distinct-domain counts are summed per participant). */
export function overall(participants) {
  const zero = summarizeParticipant('全體', { stats: { schema: 1, counters: {}, histograms: {} } });
  const sum = { ...zero, id: '全體', days: null, extensionVersion: null, sensitivity: null };
  for (const p of participants) {
    for (const level of LEVELS) sum.pages[level] += p.pages[level];
    for (const key of ['totalPages', 'warningsShown', 'bannersShown', 'proceeds', 'leaves', 'manualChecks', 'reputationQueries', 'reputationFailures', 'flaggedDomains', 'fpReportedFlaggedDomains', 'fpReportedDomainsAnyLevel']) {
      sum[key] += p[key];
    }
    sum.reports.falsePositive += p.reports.falsePositive;
    sum.reports.missedScam += p.reports.missedScam;
    sum.analysisMs = addHist(sum.analysisMs, p.analysisMs);
    sum.cachedCheckMs = addHist(sum.cachedCheckMs, p.cachedCheckMs);
    sum.eventsTruncated ||= p.eventsTruncated;
  }
  return sum;
}

/**
 * Aggregates parsed export files.
 * @param {Array<{fileName: string, json: unknown}>} files
 * @returns {{participants: object[], overall: object, skipped: Array<{fileName: string, reason: string}>, duplicates: number}}
 */
export function analyzeExports(files) {
  const latest = new Map();
  const skipped = [];
  let duplicates = 0;
  for (const { fileName, json } of files) {
    const result = validateExport(json);
    if (!result.ok) {
      skipped.push({ fileName, reason: result.reason });
      continue;
    }
    const id = participantId(fileName);
    const previous = latest.get(id);
    if (previous) {
      duplicates += 1;
      // Counters are cumulative: keep the most recent export of a participant.
      if (String(previous.exportedAt) >= String(result.data.exportedAt)) continue;
    }
    latest.set(id, result.data);
  }
  const participants = [...latest].sort(([a], [b]) => a.localeCompare(b)).map(([id, data]) => summarizeParticipant(id, data));
  return { participants, overall: overall(participants), skipped, duplicates };
}
