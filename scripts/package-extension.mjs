#!/usr/bin/env node
// Packs extension/ into a ZIP for "Load unpacked" sharing or a Chrome Web Store upload.
//
//   npm run package                -> dist/scamsense-extension-<version>.zip
//   node scripts/package-extension.mjs --out <file.zip>
//
// Node built-ins only. The archive is deterministic: entries are sorted, every
// timestamp is fixed (1980-01-01, the ZIP epoch) and no OS metadata is stored, so
// the same sources always give byte-identical output (easy to verify a release).
// Hidden files (".DS_Store", ".git…") are never packed, and the script refuses to
// pack anything that looks like a secret.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXTENSION_DIR = path.join(ROOT, 'extension');

/** Files that must never ship inside the extension package. */
const FORBIDDEN = [/\.env(\..*)?$/i, /\.pem$/i, /\.key$/i, /(^|\/)node_modules\//, /\.map$/i];

const DOS_DATE = (0 << 9) | (1 << 5) | 1; // 1980-01-01
const DOS_TIME = 0;

/** CRC-32 (IEEE 802.3), as required by the ZIP format. */
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32(buffer) {
  let crc = 0xffffffff;
  for (const byte of buffer) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Lists the files to pack, as sorted POSIX paths relative to `dir`.
 * @param {string} dir
 * @returns {string[]}
 */
export function listFiles(dir) {
  const out = [];
  const walk = (current, prefix) => {
    for (const name of readdirSync(current).sort()) {
      if (name.startsWith('.')) continue;
      const full = path.join(current, name);
      const rel = prefix ? `${prefix}/${name}` : name;
      const stat = statSync(full);
      if (stat.isDirectory()) walk(full, rel);
      else if (stat.isFile()) out.push(rel);
    }
  };
  walk(dir, '');
  return out;
}

/**
 * Builds a ZIP archive (deflate, or store when deflate does not help).
 * @param {Array<{name: string, data: Buffer}>} entries
 * @returns {Buffer}
 */
export function buildZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBytes = Buffer.from(name, 'utf8');
    const deflated = deflateRawSync(data, { level: 9 });
    const useDeflate = deflated.length < data.length;
    const body = useDeflate ? deflated : data;
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed: 2.0
    local.writeUInt16LE(0x0800, 6); // flags: UTF-8 names
    local.writeUInt16LE(useDeflate ? 8 : 0, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, nameBytes, body);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4); // version made by: 2.0, MS-DOS attributes
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(useDeflate ? 8 : 0, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(body.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt16LE(0, 30); // extra
    central.writeUInt16LE(0, 32); // comment
    central.writeUInt16LE(0, 34); // disk
    central.writeUInt16LE(0, 36); // internal attributes
    central.writeUInt32LE(0, 38); // external attributes
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBytes);

    offset += local.length + nameBytes.length + body.length;
  }
  const centralSize = centrals.reduce((sum, b) => sum + b.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, end]);
}

/**
 * Packs `extensionDir` into `outFile` and returns a summary.
 * @param {{extensionDir?: string, outFile?: string}} [options]
 */
export function packageExtension({ extensionDir = EXTENSION_DIR, outFile } = {}) {
  const manifest = JSON.parse(readFileSync(path.join(extensionDir, 'manifest.json'), 'utf8'));
  if (manifest.manifest_version !== 3) throw new Error('manifest.json must be Manifest V3');
  const files = listFiles(extensionDir);
  const bad = files.filter((f) => FORBIDDEN.some((re) => re.test(f)));
  if (bad.length > 0) throw new Error(`refusing to pack: ${bad.join(', ')}`);
  const entries = files.map((name) => ({ name, data: readFileSync(path.join(extensionDir, ...name.split('/'))) }));
  const zip = buildZip(entries);
  const target = outFile ?? path.join(ROOT, 'dist', `scamsense-extension-${manifest.version}.zip`);
  mkdirSync(path.dirname(target), { recursive: true });
  writeFileSync(target, zip);
  return { file: target, entries: files.length, bytes: zip.length, sha256: createHash('sha256').update(zip).digest('hex'), version: manifest.version };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outIndex = process.argv.indexOf('--out');
  const outFile = outIndex > 0 ? path.resolve(process.argv[outIndex + 1] ?? '') : undefined;
  const result = packageExtension({ outFile });
  console.log(`ScamSense ${result.version}: ${result.entries} files, ${result.bytes} bytes`);
  console.log(`-> ${path.relative(process.cwd(), result.file)}`);
  console.log(`sha256 ${result.sha256}`);
}
