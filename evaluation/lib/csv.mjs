/**
 * Minimal RFC 4180 CSV reader for the normalised dataset files in
 * evaluation/data/datasets/ (written by Python's csv module: comma separated,
 * fields quoted only when they contain a comma, a quote or a line break, quotes
 * doubled inside quoted fields, LF or CRLF line ends, optional UTF-8 BOM).
 *
 * Node has no built-in CSV parser and the evaluation must not add dependencies.
 */

/**
 * Parses CSV text into rows of fields.
 * @param {string} text
 * @returns {string[][]}
 * @throws {Error} on an unterminated quoted field
 */
export function parseCsv(text) {
  if (typeof text !== 'string') throw new TypeError('parseCsv: text must be a string');
  const input = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  let i = 0;
  const endField = () => {
    row.push(field);
    field = '';
  };
  const endRow = () => {
    endField();
    rows.push(row);
    row = [];
  };
  while (i < input.length) {
    const ch = input[i];
    if (quoted) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        quoted = false;
        i += 1;
        continue;
      }
      field += ch;
      i += 1;
      continue;
    }
    if (ch === '"' && field === '') {
      quoted = true;
    } else if (ch === ',') {
      endField();
    } else if (ch === '\n') {
      endRow();
    } else if (ch === '\r') {
      if (input[i + 1] === '\n') i += 1;
      endRow();
    } else {
      field += ch;
    }
    i += 1;
  }
  if (quoted) throw new Error('parseCsv: unterminated quoted field');
  // A final line without a trailing newline still counts; a trailing newline adds no row.
  if (field !== '' || row.length > 0) endRow();
  return rows;
}

/**
 * Parses CSV text with a header line into objects keyed by column name.
 * Rows with a different number of fields than the header are rejected.
 * @param {string} text
 * @param {{expectedColumns?: readonly string[]}} [options]
 * @returns {{columns: string[], rows: Array<Record<string, string>>}}
 */
export function parseCsvObjects(text, { expectedColumns } = {}) {
  const [header = [], ...records] = parseCsv(text);
  if (expectedColumns && expectedColumns.join(',') !== header.join(',')) {
    throw new Error(`parseCsvObjects: unexpected columns ${JSON.stringify(header)}`);
  }
  const rows = records.map((fields, index) => {
    if (fields.length !== header.length) {
      throw new Error(`parseCsvObjects: line ${index + 2} has ${fields.length} fields, expected ${header.length}`);
    }
    const out = {};
    header.forEach((name, column) => {
      out[name] = fields[column];
    });
    return out;
  });
  return { columns: header, rows };
}
