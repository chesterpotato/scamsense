// Tests for scripts/package-extension.mjs: the ZIP must contain exactly the
// extension's files with intact contents, and be byte-for-byte reproducible.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import { buildZip, crc32, listFiles, packageExtension } from '../../scripts/package-extension.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const EXTENSION_DIR = path.join(ROOT, 'extension');

/** Minimal ZIP reader: walks the central directory and returns {name: Buffer}. */
function readZip(zip) {
  const end = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  assert.ok(end >= 0, 'end of central directory present');
  const count = zip.readUInt16LE(end + 10);
  let p = zip.readUInt32LE(end + 16);
  const out = {};
  for (let i = 0; i < count; i++) {
    assert.equal(zip.readUInt32LE(p), 0x02014b50);
    const method = zip.readUInt16LE(p + 10);
    const crc = zip.readUInt32LE(p + 16);
    const compressed = zip.readUInt32LE(p + 20);
    const nameLength = zip.readUInt16LE(p + 28);
    const extra = zip.readUInt16LE(p + 30);
    const comment = zip.readUInt16LE(p + 32);
    const localOffset = zip.readUInt32LE(p + 42);
    const name = zip.subarray(p + 46, p + 46 + nameLength).toString('utf8');
    const localNameLength = zip.readUInt16LE(localOffset + 26);
    const localExtra = zip.readUInt16LE(localOffset + 28);
    const start = localOffset + 30 + localNameLength + localExtra;
    const body = zip.subarray(start, start + compressed);
    const data = method === 8 ? inflateRawSync(body) : Buffer.from(body);
    assert.equal(crc32(data), crc, `CRC of ${name}`);
    out[name] = data;
    p += 46 + nameLength + extra + comment;
  }
  return out;
}

test('crc32 matches the standard check value', () => {
  assert.equal(crc32(Buffer.from('123456789')), 0xcbf43926);
});

test('the package holds every extension file, unchanged, and nothing else', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'scamsense-pkg-'));
  try {
    const result = packageExtension({ outFile: path.join(dir, 'a.zip') });
    const entries = readZip(readFileSync(result.file));
    const files = listFiles(EXTENSION_DIR);
    assert.deepEqual(Object.keys(entries).sort(), files);
    assert.ok(files.includes('manifest.json') && files.includes('src/background/service-worker.js'));
    for (const name of files) assert.ok(entries[name].equals(readFileSync(path.join(EXTENSION_DIR, ...name.split('/')))), name);
    assert.equal(files.some((f) => f.split('/').some((part) => part.startsWith('.'))), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('packaging is reproducible byte for byte', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'scamsense-pkg-'));
  try {
    const a = packageExtension({ outFile: path.join(dir, 'a.zip') });
    const b = packageExtension({ outFile: path.join(dir, 'b.zip') });
    assert.equal(a.sha256, b.sha256);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('refuses to pack secrets and skips hidden files', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'scamsense-pkg-'));
  try {
    const ext = path.join(dir, 'ext');
    mkdirSync(ext);
    writeFileSync(path.join(ext, 'manifest.json'), JSON.stringify({ manifest_version: 3, version: '0.0.1' }));
    writeFileSync(path.join(ext, '.DS_Store'), 'junk');
    const ok = packageExtension({ extensionDir: ext, outFile: path.join(dir, 'ok.zip') });
    assert.deepEqual(Object.keys(readZip(readFileSync(ok.file))), ['manifest.json']);
    writeFileSync(path.join(ext, 'backend.env'), 'KEY=1');
    assert.throws(() => packageExtension({ extensionDir: ext, outFile: path.join(dir, 'bad.zip') }), /refusing to pack/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('buildZip stores incompressible data and deflates text', () => {
  const zip = buildZip([{ name: 'a.txt', data: Buffer.from('a'.repeat(1000)) }, { name: 'b.bin', data: Buffer.from([1]) }]);
  const entries = readZip(zip);
  assert.equal(entries['a.txt'].toString(), 'a'.repeat(1000));
  assert.deepEqual([...entries['b.bin']], [1]);
});
