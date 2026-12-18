/**
 * Trust boundary for PageSignals (design spec §2.4). Content scripts run in the web
 * page's renderer process, so a compromised renderer could send anything. Before the
 * engine sees the signals, this module rebuilds them field by field with the same caps
 * the collector applies: unknown fields are dropped, every string is truncated, every
 * list and host map is bounded, and every number is clamped.
 */
import { clampCount, clampString, isHttpUrl, isPlainObject } from './validate.js';

const HOST_PATTERN = /^[a-z0-9._:[\]-]{1,253}$/;
const TOKEN_PATTERN = /^[a-z0-9-]{1,30}$/;
const INPUT_TAGS = new Set(['input', 'select', 'textarea']);

const list = (value, max) => (Array.isArray(value) ? value.slice(0, max) : []);
const stringList = (value, max, maxLength) => list(value, max).filter((item) => typeof item === 'string').map((item) => item.slice(0, maxLength));
const httpUrlOrEmpty = (value) => (isHttpUrl(value) ? value.slice(0, 2048) : '');

function hostCounts(value, max) {
  if (!isPlainObject(value)) return {};
  const entries = Object.entries(value)
    .filter(([host, count]) => HOST_PATTERN.test(host) && Number.isFinite(count) && count > 0)
    .map(([host, count]) => [host, clampCount(count, 1_000_000)])
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .slice(0, max);
  return Object.fromEntries(entries);
}

function sanitizeInput(input, formCount) {
  const source = isPlainObject(input) ? input : {};
  const type = typeof source.type === 'string' ? source.type.toLowerCase() : '';
  return {
    form: Number.isInteger(source.form) && source.form >= 0 && source.form < formCount ? source.form : -1,
    tag: INPUT_TAGS.has(source.tag) ? source.tag : 'input',
    type: TOKEN_PATTERN.test(type) ? type : 'text',
    name: clampString(source.name, 100),
    id: clampString(source.id, 100),
    placeholder: clampString(source.placeholder, 100),
    autocomplete: clampString(source.autocomplete, 100).toLowerCase(),
    ariaLabel: clampString(source.ariaLabel, 100),
    label: clampString(source.label, 80),
    maxLength: Number.isInteger(source.maxLength) && source.maxLength >= 0 ? Math.min(source.maxLength, 1_000_000) : null,
    inputMode: clampString(source.inputMode, 20).toLowerCase(),
    visible: source.visible === true,
  };
}

/**
 * Returns a bounded copy of `raw` in the PageSignals v1 shape, or null when `raw` is not
 * a v1 signals object.
 * @param {unknown} raw
 * @returns {object | null}
 */
export function sanitizeSignals(raw) {
  if (!isPlainObject(raw) || raw.v !== 1) return null;
  const meta = isPlainObject(raw.meta) ? raw.meta : {};
  const links = isPlainObject(raw.links) ? raw.links : {};
  const contact = isPlainObject(links.contact) ? links.contact : {};
  const resources = isPlainObject(raw.resources) ? raw.resources : {};
  const iframes = isPlainObject(raw.iframes) ? raw.iframes : {};
  const stats = isPlainObject(raw.stats) ? raw.stats : {};
  const forms = list(raw.forms, 50).map((form) => ({
    action: httpUrlOrEmpty(form?.action),
    method: form?.method === 'post' ? 'post' : 'get',
    inputCount: clampCount(form?.inputCount, 100_000),
  }));
  return {
    v: 1,
    url: httpUrlOrEmpty(raw.url),
    title: clampString(raw.title, 300),
    meta: {
      ogSiteName: clampString(meta.ogSiteName, 300),
      ogTitle: clampString(meta.ogTitle, 300),
      applicationName: clampString(meta.applicationName, 300),
      description: clampString(meta.description, 300),
      refresh: typeof meta.refresh === 'string' ? meta.refresh.slice(0, 300) : null,
    },
    headings: stringList(raw.headings, 20, 150),
    logos: stringList(raw.logos, 10, 150),
    text: clampString(raw.text, 20_000),
    forms,
    inputs: list(raw.inputs, 200).map((input) => sanitizeInput(input, forms.length)),
    links: {
      total: clampCount(links.total),
      nullCount: clampCount(links.nullCount),
      hosts: hostCounts(links.hosts, 30),
      contact: {
        line: clampCount(contact.line),
        telegram: clampCount(contact.telegram),
        whatsapp: clampCount(contact.whatsapp),
      },
      apk: clampCount(links.apk),
    },
    resources: {
      favicons: list(resources.favicons, 5).filter(isHttpUrl).map((url) => url.slice(0, 2048)),
      imageHosts: hostCounts(resources.imageHosts, 20),
      scriptHosts: hostCounts(resources.scriptHosts, 20),
      styleHosts: hostCounts(resources.styleHosts, 10),
    },
    iframes: { count: clampCount(iframes.count), hosts: hostCounts(iframes.hosts, 10) },
    stats: {
      textLength: clampCount(stats.textLength),
      collectMs: Number.isFinite(stats.collectMs) && stats.collectMs > 0 ? Math.min(stats.collectMs, 600_000) : 0,
      truncated: stats.truncated === true,
    },
  };
}
