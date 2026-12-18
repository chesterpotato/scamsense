/**
 * Compact copies of engine verdicts for storage (session / verdict cache) and messages:
 * evidence objects, page facts and the full URL are dropped and strings are bounded.
 */
import { levelLabel } from '../shared/levels.js';
import { clampString, isPlainObject } from './validate.js';

const MAX_FINDINGS = 20;
const MAX_CONTENT_FINDINGS = 5;
const FINDING_ID_PATTERN = /^[a-z0-9_]{1,64}$/;
const LEVELS = new Set(['safe', 'low', 'medium', 'high']);

function slimFinding(finding) {
  return {
    id: clampString(finding?.id, 64),
    layer: clampString(finding?.layer, 16),
    points: Number.isFinite(finding?.points) ? finding.points : 0,
    severity: clampString(finding?.severity, 16),
    title: clampString(finding?.title, 200),
    detail: clampString(finding?.detail, 600),
  };
}

const slimFindings = (findings) => (Array.isArray(findings) ? findings.slice(0, MAX_FINDINGS).map(slimFinding) : []);

/**
 * @param {object} verdict engine Verdict (design spec §2.5)
 * @returns {object} compact verdict without url, evidence and facts
 */
export function slimVerdict(verdict) {
  const brand = isPlainObject(verdict.officialBrand) ? verdict.officialBrand : null;
  return {
    engineVersion: clampString(verdict.engineVersion, 32),
    hostname: clampString(verdict.hostname, 253),
    unicodeHostname: clampString(verdict.unicodeHostname, 253),
    registrableDomain: clampString(verdict.registrableDomain, 253),
    unicodeRegistrableDomain: clampString(verdict.unicodeRegistrableDomain, 253),
    score: Number.isFinite(verdict.score) ? Math.min(100, Math.max(0, Math.round(verdict.score))) : 0,
    level: LEVELS.has(verdict.level) ? verdict.level : 'safe',
    officialBrand: brand ? { id: clampString(brand.id, 64), name: clampString(brand.name, 100) } : null,
    findings: slimFindings(verdict.findings),
    positives: slimFindings(verdict.positives),
    usedSignals: verdict.usedSignals === true,
    usedReputation: verdict.usedReputation === true,
    analyzedAt: clampString(verdict.analyzedAt, 40),
    elapsedMs: Number.isFinite(verdict.elapsedMs) ? verdict.elapsedMs : 0,
  };
}

/**
 * The subset of a compact verdict the content script needs for the banner, plus the
 * zh-TW level name (content scripts are classic scripts and cannot import core).
 * @param {object} verdict compact verdict
 */
export function contentVerdict(verdict) {
  return {
    level: verdict.level,
    levelLabel: levelLabel(verdict.level),
    score: verdict.score,
    unicodeHostname: verdict.unicodeHostname,
    unicodeRegistrableDomain: verdict.unicodeRegistrableDomain,
    findings: verdict.findings.slice(0, MAX_CONTENT_FINDINGS).map(({ id, severity, title, detail }) => ({ id, severity, title, detail })),
  };
}

/**
 * Finding ids of a verdict (for statistics), validated.
 * @param {{findings?: Array<{id?: string}>}} verdict
 * @returns {string[]}
 */
export function findingIds(verdict) {
  return (Array.isArray(verdict?.findings) ? verdict.findings : [])
    .map((finding) => finding?.id)
    .filter((id) => typeof id === 'string' && FINDING_ID_PATTERN.test(id));
}

/**
 * Validates a compact verdict restored from storage (verdict cache).
 * @param {unknown} value
 * @returns {object | null}
 */
export function reviveVerdict(value) {
  if (!isPlainObject(value) || !LEVELS.has(value.level) || typeof value.registrableDomain !== 'string') return null;
  return slimVerdict(value);
}
