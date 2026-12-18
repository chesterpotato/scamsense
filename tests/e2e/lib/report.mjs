/**
 * Small helpers for the E2E summary: percentiles, terminal tables with CJK text and
 * PNG size checks.
 */

/**
 * Nearest-rank percentile: the smallest value such that at least p % of the samples
 * are less than or equal to it (p95 of 12 samples is the 12th smallest).
 * @param {number[]} values
 * @param {number} p 0-100
 * @returns {number}
 */
export function percentile(values, p) {
  if (values.length === 0) return Number.NaN;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.max(1, Math.ceil((p / 100) * sorted.length));
  return sorted[Math.min(rank, sorted.length) - 1];
}

/** p50 / p95 / min / max of a sample list. */
export function summarize(values) {
  return {
    n: values.length,
    p50: percentile(values, 50),
    p95: percentile(values, 95),
    min: Math.min(...values),
    max: Math.max(...values),
  };
}

// East Asian wide and fullwidth characters take two terminal columns.
const WIDE = /[\u1100-\u115f\u2e80-\u303e\u3041-\u33ff\u3400-\u4dbf\u4e00-\u9fff\ua960-\ua97f\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe4f\uff00-\uff60\uffe0-\uffe6]/u;

/** Terminal column width of a string. */
export function displayWidth(text) {
  let width = 0;
  for (const char of String(text)) width += WIDE.test(char) ? 2 : 1;
  return width;
}

const pad = (text, width) => `${text}${' '.repeat(Math.max(0, width - displayWidth(text)))}`;

/**
 * Markdown table padded for the terminal (CJK-aware), so it reads well in both.
 * @param {string[]} headers
 * @param {Array<Array<string | number>>} rows
 * @returns {string}
 */
export function table(headers, rows) {
  const cells = [headers, ...rows].map((row) => row.map((cell) => String(cell ?? '').replace(/\|/g, '／').replace(/\s+/g, ' ')));
  const widths = headers.map((_, column) => Math.max(3, ...cells.map((row) => displayWidth(row[column] ?? ''))));
  const line = (row) => `| ${row.map((cell, column) => pad(cell ?? '', widths[column])).join(' | ')} |`;
  return [line(cells[0]), `| ${widths.map((width) => '-'.repeat(width)).join(' | ')} |`, ...cells.slice(1).map(line)].join('\n');
}

/**
 * Width and height of a PNG image from its IHDR chunk.
 * @param {Buffer} buffer
 * @returns {{width: number, height: number} | null}
 */
export function pngSize(buffer) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (!Buffer.isBuffer(buffer) || buffer.length < 24 || !buffer.subarray(0, 8).equals(signature)) return null;
  return { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20) };
}
