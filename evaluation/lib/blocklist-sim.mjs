/**
 * Simulated local 165 blocklist for configuration C2 (and the circular "full list"
 * reference): which registrable domains the extension's synced list would contain if
 * it had been frozen at a given date.
 *
 * The real list (design spec §6.1) is a set of SHA-256 prefixes of registrable
 * domains from the 165 / MODA lists. The simulation matches exact registrable
 * domains; `prefix32()` reproduces the hash so that prefix collisions with benign
 * sets can be counted separately.
 */
import { createHash } from 'node:crypto';

import { BLOCKLIST_SOURCES } from './datasets.mjs';

/**
 * Index of every listing: registrable domain -> source -> earliest listed date.
 * @param {Record<string, Array<Record<string, string>>>} rowsBySource  dataset rows keyed by source name
 * @returns {Map<string, Map<string, string>>}
 */
export function buildListingIndex(rowsBySource) {
  const index = new Map();
  for (const source of BLOCKLIST_SOURCES) {
    for (const row of rowsBySource[source] ?? []) {
      const domain = String(row.domain ?? '').trim().toLowerCase();
      const date = String(row.listed_date ?? '').trim();
      if (domain === '' || date === '') continue;
      if (!index.has(domain)) index.set(domain, new Map());
      const bySource = index.get(domain);
      const known = bySource.get(source);
      if (known === undefined || date < known) bySource.set(source, date);
    }
  }
  return index;
}

/**
 * The blocklist as it would have been just before `cutoff`: domains with at least
 * one listing dated strictly before it, with the sources that listed them by then.
 * `cutoff = null` keeps every listing (the full list: circular for listed domains).
 * @param {Map<string, Map<string, string>>} index
 * @param {string|null} cutoff  ISO date (exclusive)
 * @returns {Map<string, string[]>}
 */
export function blocklistAsOf(index, cutoff) {
  const list = new Map();
  for (const [domain, bySource] of index) {
    const sources = [...bySource].filter(([, date]) => cutoff === null || date < cutoff).map(([source]) => source).sort();
    if (sources.length > 0) list.set(domain, sources);
  }
  return list;
}

/**
 * `context.localBlocklist` for the engine (spec §2.2), or null when not listed.
 * @param {Map<string, string[]>} list
 * @param {string|null} registrableDomain
 */
export function localBlocklistContext(list, registrableDomain) {
  if (list === null || typeof registrableDomain !== 'string') return null;
  const sources = list.get(registrableDomain);
  return sources === undefined ? null : { listed: true, sources };
}

/**
 * First 4 bytes of SHA-256(utf8(domain)) as an unsigned integer (spec §6.1).
 * @param {string} domain
 */
export function prefix32(domain) {
  return createHash('sha256').update(domain, 'utf8').digest().readUInt32BE(0);
}

/**
 * Number of domains whose 32-bit prefix collides with a listed domain without being
 * listed themselves (the extension would show a local hit until the backend
 * confirms it).
 * @param {Map<string, string[]>} list
 * @param {Iterable<string>} domains
 */
export function countPrefixCollisions(list, domains) {
  const prefixes = new Set([...list.keys()].map(prefix32));
  let collisions = 0;
  for (const domain of domains) {
    if (!list.has(domain) && prefixes.has(prefix32(domain))) collisions += 1;
  }
  return collisions;
}
