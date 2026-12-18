/**
 * Local statistics for the one-week user study (design spec §5.5).
 *
 * Stored only in chrome.storage.local (key `stats`) and exported manually by the user.
 * Every entry is built from an explicit list of fields: a registrable domain, a level,
 * a score, finding ids and timings — never a full URL and never page text. Events are
 * logged only for pages rated low or above; safe pages only increment a counter.
 */
import { clampCount, isAsciiDomain, isPlainObject } from './validate.js';

const STORAGE_KEY = 'stats';
const SCHEMA = 1;
const MAX_EVENTS = 2000;
const MAX_FEEDBACK = 500;
const MAX_FINDING_IDS = 20;
const MAX_ELAPSED_MS = 600_000;
const PERSIST_DELAY_MS = 500;
const FINDING_ID_PATTERN = /^[a-z0-9_]{1,64}$/;
const LEVELS = Object.freeze(['safe', 'low', 'medium', 'high']);
const EVENT_LEVELS = new Set(['low', 'medium', 'high']);
const REPORT_KINDS = Object.freeze(['false_positive', 'missed_scam']);
const REPORT_SOURCES = new Set(['popup', 'warning', 'content']);
const COUNTER_KEYS = Object.freeze([
  'warningsShown', 'bannersShown', 'proceeds', 'leaves', 'manualChecks', 'reputationQueries', 'reputationFailures',
]);

/** Analysis-time histogram buckets: label and exclusive upper bound in ms. */
export const HISTOGRAM_BUCKETS = Object.freeze([
  ['0-4', 5], ['5-9', 10], ['10-19', 20], ['20-49', 50], ['50-99', 100],
  ['100-249', 250], ['250-499', 500], ['500-999', 1000], ['1000+', Infinity],
].map(([label, below]) => Object.freeze({ label, below })));

const emptyHistogram = () => Object.fromEntries(HISTOGRAM_BUCKETS.map(({ label }) => [label, 0]));
const emptyByKey = (keys) => Object.fromEntries(keys.map((key) => [key, 0]));

function emptyStats(nowMs) {
  return {
    schema: SCHEMA,
    since: new Date(nowMs).toISOString(),
    counters: {
      pages: emptyByKey(LEVELS),
      reports: emptyByKey(REPORT_KINDS),
      ...emptyByKey(COUNTER_KEYS),
    },
    histograms: { analysisMs: emptyHistogram(), cachedCheckMs: emptyHistogram() },
    events: [],
    feedback: [],
  };
}

const cleanLevel = (level) => (LEVELS.includes(level) ? level : null);
const cleanScore = (score) => (Number.isFinite(score) ? Math.min(100, Math.max(0, Math.round(score))) : null);
const cleanDomain = (domain) => (isAsciiDomain(domain) ? domain : null);
const cleanTs = (ts) => (typeof ts === 'string' && !Number.isNaN(Date.parse(ts)) ? new Date(ts).toISOString() : null);

function cleanFindingIds(ids) {
  return (Array.isArray(ids) ? ids : []).filter((id) => typeof id === 'string' && FINDING_ID_PATTERN.test(id)).slice(0, MAX_FINDING_IDS);
}

function cleanEvent(event) {
  if (!isPlainObject(event)) return null;
  const ts = cleanTs(event.ts);
  const registrableDomain = cleanDomain(event.registrableDomain);
  const level = cleanLevel(event.level);
  if (!ts || !registrableDomain || !EVENT_LEVELS.has(level)) return null;
  return {
    ts,
    registrableDomain,
    level,
    score: cleanScore(event.score),
    findingIds: cleanFindingIds(event.findingIds),
    elapsedMs: Math.min(clampCount(Math.round(event.elapsedMs)), MAX_ELAPSED_MS),
    cached: event.cached === true,
  };
}

function cleanFeedback(entry) {
  if (!isPlainObject(entry)) return null;
  const ts = cleanTs(entry.ts);
  if (!ts || !REPORT_KINDS.includes(entry.kind)) return null;
  return {
    ts,
    kind: entry.kind,
    registrableDomain: cleanDomain(entry.registrableDomain),
    level: cleanLevel(entry.level),
    score: cleanScore(entry.score),
    findingIds: cleanFindingIds(entry.findingIds),
    source: REPORT_SOURCES.has(entry.source) ? entry.source : null,
  };
}

function cleanHistogram(value) {
  const histogram = emptyHistogram();
  if (isPlainObject(value)) {
    for (const label of Object.keys(histogram)) histogram[label] = clampCount(value[label]);
  }
  return histogram;
}

/** Rebuilds a stats object from storage, keeping only well-formed fields. */
function cleanStats(raw, nowMs) {
  const stats = emptyStats(nowMs);
  if (!isPlainObject(raw) || raw.schema !== SCHEMA) return stats;
  stats.since = cleanTs(raw.since) ?? stats.since;
  const counters = isPlainObject(raw.counters) ? raw.counters : {};
  for (const level of LEVELS) stats.counters.pages[level] = clampCount(counters.pages?.[level]);
  for (const kind of REPORT_KINDS) stats.counters.reports[kind] = clampCount(counters.reports?.[kind]);
  for (const key of COUNTER_KEYS) stats.counters[key] = clampCount(counters[key]);
  stats.histograms.analysisMs = cleanHistogram(raw.histograms?.analysisMs);
  stats.histograms.cachedCheckMs = cleanHistogram(raw.histograms?.cachedCheckMs);
  stats.events = (Array.isArray(raw.events) ? raw.events : []).map(cleanEvent).filter(Boolean).slice(-MAX_EVENTS);
  stats.feedback = (Array.isArray(raw.feedback) ? raw.feedback : []).map(cleanFeedback).filter(Boolean).slice(-MAX_FEEDBACK);
  return stats;
}

function bucketFor(ms) {
  return HISTOGRAM_BUCKETS.find(({ below }) => ms < below).label;
}

/**
 * @param {object} deps
 * @param {chrome.storage.StorageArea} deps.storage chrome.storage.local
 * @param {() => number} deps.now
 * @param {() => boolean} deps.isEnabled settings.localStatsEnabled
 */
export function createStats({ storage, now, isEnabled }) {
  let stats = emptyStats(now());
  let timer = null;
  let writes = Promise.resolve();

  function writeNow() {
    clearTimeout(timer);
    timer = null;
    const snapshot = structuredClone(stats);
    writes = writes.then(() => storage.set({ [STORAGE_KEY]: snapshot })).catch(() => {});
    return writes;
  }

  // Writes are coalesced: the worker stays alive for at least 30 s after an event, which
  // is far longer than the delay.
  function persistSoon() {
    if (timer === null) timer = setTimeout(writeNow, PERSIST_DELAY_MS);
  }

  function record(update) {
    if (!isEnabled()) return false;
    update();
    persistSoon();
    return true;
  }

  return {
    async load() {
      stats = cleanStats((await storage.get(STORAGE_KEY))?.[STORAGE_KEY], now());
    },

    /**
     * Counts an analysed page (or fast-path decision) and logs it when level >= low.
     * @param {{registrableDomain: string, level: string, score: number, findingIds: string[], elapsedMs: number, cached: boolean}} entry
     */
    recordAnalysis(entry) {
      return record(() => {
        const level = cleanLevel(entry.level);
        if (level) stats.counters.pages[level] += 1;
        const elapsed = Math.min(clampCount(Math.round(entry.elapsedMs)), MAX_ELAPSED_MS);
        const histogram = entry.cached ? stats.histograms.cachedCheckMs : stats.histograms.analysisMs;
        histogram[bucketFor(elapsed)] += 1;
        const event = cleanEvent({ ...entry, ts: new Date(now()).toISOString() });
        if (event) {
          stats.events.push(event);
          if (stats.events.length > MAX_EVENTS) stats.events.splice(0, stats.events.length - MAX_EVENTS);
        }
      });
    },

    /**
     * Stores a user report ("回報誤判" / "回報詐騙網站").
     * @param {{kind: string, registrableDomain?: string | null, level?: string | null, score?: number | null, findingIds?: string[], source: string}} entry
     */
    recordReport(entry) {
      return record(() => {
        const feedback = cleanFeedback({ ...entry, ts: new Date(now()).toISOString() });
        if (!feedback) return;
        stats.counters.reports[feedback.kind] += 1;
        stats.feedback.push(feedback);
        if (stats.feedback.length > MAX_FEEDBACK) stats.feedback.splice(0, stats.feedback.length - MAX_FEEDBACK);
      });
    },

    /**
     * Increments one of the plain counters (warningsShown, proceeds, …).
     * @param {'warningsShown'|'bannersShown'|'proceeds'|'leaves'|'manualChecks'|'reputationQueries'|'reputationFailures'} key
     */
    increment(key) {
      return record(() => {
        if (COUNTER_KEYS.includes(key)) stats.counters[key] += 1;
      });
    },

    /** Deep copy of the current statistics. */
    snapshot() {
      return structuredClone(stats);
    },

    /**
     * The JSON document offered for download on the options page.
     * @param {object} meta extension / engine versions and non-identifying settings
     */
    exportData(meta) {
      return {
        format: 'scamsense-local-stats',
        formatVersion: SCHEMA,
        exportedAt: new Date(now()).toISOString(),
        ...meta,
        stats: structuredClone(stats),
      };
    },

    async clear() {
      stats = emptyStats(now());
      await writeNow();
    },

    /** Resolves once pending writes reached storage. */
    flush() {
      return timer === null ? writes : writeNow();
    },
  };
}
