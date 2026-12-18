/**
 * Markdown helpers for the zh-TW reports (evaluation/results/*.md).
 *
 * Report text can contain attacker-chosen strings (domains, page titles, finding
 * details quoting page text), so every cell is sanitised: control and bidi
 * characters removed, pipes and line breaks neutralised, HTML, link and image
 * syntax and autolinks disabled, length capped. Scam
 * domains are additionally "defanged" (example[.]com) and wrapped in code spans so
 * that no Markdown renderer turns them into clickable links.
 */

const UNSAFE = /[\p{Cc}\p{Cf}\u2028\u2029]/gu;

/**
 * Makes text safe for a table cell.
 * @param {unknown} value
 * @param {number} [max]
 */
export function cell(value, max = 300) {
  const text = String(value ?? '').replace(UNSAFE, ' ').replace(/\s+/g, ' ').trim();
  const chars = [...text];
  const cut = chars.length > max ? `${chars.slice(0, max - 1).join('')}…` : text;
  return cut
    .replace(/\bhttp(s?):\/\//gi, 'hxxp$1://') // no autolinks (GFM links bare http(s):// and www.)
    .replace(/\bwww\./gi, 'www[.]')
    .replaceAll('\\', '\\\\')
    .replaceAll('|', '\\|')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('[', '\\[') // no [text](url) links or ![](url) images
    .replaceAll(']', '\\]');
}

/**
 * Inline code span that cannot be broken out of (backticks are replaced).
 * @param {unknown} value
 * @param {number} [max]
 */
export function code(value, max = 120) {
  const text = String(value ?? '').replace(UNSAFE, '').replace(/\s+/g, ' ').trim().replaceAll('`', 'ˋ');
  const chars = [...text];
  const cut = chars.length > max ? `${chars.slice(0, max - 1).join('')}…` : text;
  return `\`${cut.replaceAll('|', '\\|')}\``;
}

/**
 * Defangs a domain or URL so that it is never rendered as a link:
 * dots become "[.]" and the scheme "hxxp(s)".
 * @param {string} value
 */
export function defang(value) {
  return String(value ?? '').replace(/^http/i, 'hxxp').replaceAll('.', '[.]');
}

/**
 * A Markdown table.
 * @param {string[]} headers
 * @param {Array<Array<unknown>>} rows  cells are passed through `cell()` unless they are
 *   objects `{raw: string}` (already formatted, e.g. code spans)
 * @param {Array<'l'|'r'|'c'>} [align]
 */
export function table(headers, rows, align = []) {
  const fmt = (value) => (value !== null && typeof value === 'object' && 'raw' in value ? value.raw : cell(value));
  const sep = headers.map((_, i) => (align[i] === 'r' ? '---:' : align[i] === 'c' ? ':---:' : '---'));
  return [
    `| ${headers.map(fmt).join(' | ')} |`,
    `| ${sep.join(' | ')} |`,
    ...rows.map((row) => `| ${row.map(fmt).join(' | ')} |`),
  ].join('\n');
}

/** Marks an already formatted cell. */
export const raw = (text) => ({ raw: text });

/**
 * Percentage with one decimal ("12.3%"); '—' for null.
 * @param {number|null} rate  0..1
 * @param {number} [digits]
 */
export function pct(rate, digits = 1) {
  return rate === null || rate === undefined || !Number.isFinite(rate) ? '—' : `${(rate * 100).toFixed(digits)}%`;
}

/**
 * "12.3%（11.0–13.6%）" from a proportion object of stats.proportion().
 * @param {{rate: number|null, ci95: [number, number]|null}} p
 */
export function rateWithCi(p) {
  if (!p || p.rate === null) return '—';
  const ci = p.ci95 ? `（${(p.ci95[0] * 100).toFixed(1)}–${(p.ci95[1] * 100).toFixed(1)}%）` : '';
  return `${pct(p.rate)}${ci}`;
}

/** Integer with zh-TW grouping. */
export function num(value) {
  return Number.isFinite(value) ? value.toLocaleString('zh-TW') : '—';
}

/** Milliseconds with a sensible precision. */
export function ms(value) {
  if (!Number.isFinite(value)) return '—';
  return value < 1 ? `${value.toFixed(3)} ms` : value < 100 ? `${value.toFixed(2)} ms` : `${Math.round(value)} ms`;
}
