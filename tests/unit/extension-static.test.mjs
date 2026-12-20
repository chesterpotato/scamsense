/**
 * Static and page-level checks of the extension package (design spec §5):
 * - manifest.json is valid MV3 with minimal permissions and no exposed resources;
 * - every referenced file exists and every ES import resolves inside extension/;
 * - no HTML-injection or code-evaluation APIs anywhere under extension/src, no inline
 *   scripts or handlers in the pages, no secrets in the package;
 * - the shared DOM builder rejects unsafe markup, and the popup, warning and options
 *   pages render hostile data as text (entry scripts run in jsdom with a fake chrome).
 *
 * Run: node --test tests/unit/extension-static.test.mjs
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { inflateSync, crc32 } from 'node:zlib';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, afterEach, describe, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { JSDOM, VirtualConsole } from 'jsdom';

import { MSG } from '../../extension/src/shared/protocol.js';
import { createEvent, createStorageArea, EXTENSION_ID } from '../fixtures/background/fake-chrome.mjs';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const EXTENSION = path.join(ROOT, 'extension');
const SRC = path.join(EXTENSION, 'src');
const manifest = JSON.parse(readFileSync(path.join(EXTENSION, 'manifest.json'), 'utf8'));
const exists = (file) => {
  try {
    return statSync(file).isFile();
  } catch {
    return false;
  }
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** All files below `dir`, recursively. */
function walk(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(full) : [full];
  });
}

const PAGES = ['src/popup/popup.html', 'src/options/options.html', 'src/warning/warning.html'];
const CONTENT_SCRIPTS = ['src/content/collector.js', 'src/content/banner.js', 'src/content/content.js'];

describe('manifest.json (spec §5.1)', () => {
  test('is Manifest V3 with the ScamSense identity in zh-TW', () => {
    assert.equal(manifest.manifest_version, 3);
    assert.equal(manifest.name, 'ScamSense 防詐偵測');
    assert.equal(manifest.version, '1.1.0');
    assert.match(manifest.description, /[\u4e00-\u9fff]/);
    assert.ok(manifest.description.length <= 132, 'Chrome Web Store description limit');
    assert.deepEqual(manifest.background, { service_worker: 'src/background/service-worker.js', type: 'module' });
    assert.equal(manifest.action.default_popup, 'src/popup/popup.html');
    assert.equal(manifest.options_page, 'src/options/options.html');
  });

  test('requests only the permissions it needs', () => {
    assert.deepEqual([...manifest.permissions].sort(), ['alarms', 'storage', 'webNavigation']);
    const broad = new Set(['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*']);
    assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*', 'http://localhost/*', 'https://*.onrender.com/*']);
    assert.ok(manifest.host_permissions.every((pattern) => !broad.has(pattern)));
    assert.deepEqual(manifest.optional_host_permissions, ['https://*/*'], 'custom backends are granted at runtime');
    for (const key of ['web_accessible_resources', 'externally_connectable', 'key', 'content_security_policy_sandbox', 'sandbox', 'optional_permissions']) {
      assert.equal(key in manifest, false, key);
    }
  });

  test('extension pages run under a strict CSP', () => {
    const csp = manifest.content_security_policy.extension_pages;
    assert.match(csp, /script-src 'self'(;|$)/);
    assert.match(csp, /object-src 'none'/);
    for (const unsafe of ["'unsafe-eval'", "'unsafe-inline'", "'wasm-unsafe-eval'", 'http:', 'https:', '*']) {
      assert.equal(csp.includes(unsafe), false, unsafe);
    }
  });

  test('only the field summary runs in subframes, links start early, page scan stays top-only', () => {
    assert.equal(manifest.content_scripts.length, 3);
    const [links, fields, entry] = manifest.content_scripts;
    for (const spec of [links, fields]) {
      assert.deepEqual(spec.matches, ['http://*/*', 'https://*/*']);
      assert.equal(spec.world, undefined);
    }
    assert.equal(links.run_at, 'document_start');
    assert.equal(links.all_frames, false);
    assert.deepEqual(links.js, ['src/content/link-ui.js', 'src/content/links.js']);
    assert.deepEqual(links.css, ['src/content/links.css']);
    assert.deepEqual(fields.js, ['src/content/frame.js']);
    assert.equal(fields.all_frames, true);
    assert.equal(fields.run_at, 'document_idle');
    assert.deepEqual(entry.matches, ['http://*/*', 'https://*/*']);
    assert.deepEqual(entry.js, CONTENT_SCRIPTS);
    assert.equal(entry.run_at, 'document_idle');
    assert.equal(entry.all_frames, false);
    assert.equal(entry.world, undefined, 'isolated world');
    assert.equal(entry.css, undefined);
  });

  test('every file the manifest references exists', () => {
    const referenced = [
      ...Object.values(manifest.icons),
      ...Object.values(manifest.action.default_icon),
      manifest.action.default_popup,
      manifest.options_page,
      manifest.background.service_worker,
      ...manifest.content_scripts.flatMap((entry) => entry.js),
    ];
    for (const file of referenced) assert.ok(exists(path.join(EXTENSION, file)), file);
  });

  test('icons are RGBA PNGs of the declared sizes', () => {
    for (const [size, file] of Object.entries(manifest.icons)) {
      const png = readFileSync(path.join(EXTENSION, file));
      assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], file);
      assert.equal(png.toString('ascii', 12, 16), 'IHDR');
      assert.equal(png.readUInt32BE(16), Number(size));
      assert.equal(png.readUInt32BE(20), Number(size));
      assert.equal(png[24], 8, 'bit depth');
      assert.equal(png[25], 6, 'RGBA');
    }
  });

  test('scripts/make_icons.py reproduces the committed icon headers and every RGBA byte', (t) => {
    const out = mkdtempSync(path.join(tmpdir(), 'scamsense-icons-'));
    after(() => rmSync(out, { recursive: true, force: true }));
    const run = spawnSync(process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3'), [path.join(ROOT, 'scripts', 'make_icons.py'), '--out', out], { encoding: 'utf8' });
    if (run.error) {
      t.skip('python3 is not available');
      return;
    }
    assert.equal(run.status, 0, run.stderr);
    for (const file of Object.values(manifest.icons)) {
      const name = path.basename(file);
      const actual = readFileSync(path.join(out, name));
      const expected = readFileSync(path.join(EXTENSION, file));
      if (actual.equals(expected)) continue;
      // Different zlib builds can emit different, lossless DEFLATE streams.
      // The generator emits one IDAT. Compare all other bytes and the inflated rows.
      const rows = png => {
        const end = 41 + png.readUInt32BE(33);
        assert.equal(png.toString('ascii', 37, 41), 'IDAT');
        assert.equal(crc32(png.subarray(37, end)), png.readUInt32BE(end));
        return Buffer.concat([png.subarray(0, 33), inflateSync(png.subarray(41, end)), png.subarray(end + 4)]);
      };
      assert.ok(rows(actual).equals(rows(expected)), name);
    }
  });
});

describe('source hygiene (no injection sinks, no remote code, no secrets)', () => {
  const sources = walk(SRC).filter((file) => /\.(m?js|html)$/.test(file));
  const FORBIDDEN = [
    [/\binnerHTML\b/, 'innerHTML'],
    [/\bouterHTML\b/, 'outerHTML'],
    [/\binsertAdjacentHTML\b/, 'insertAdjacentHTML'],
    [/\bdocument\s*\.\s*write(?:ln)?\b/, 'document.write'],
    [/\bcreateContextualFragment\b/, 'createContextualFragment'],
    [/\b(?:set|parse)HTMLUnsafe\b/, 'setHTMLUnsafe'],
    [/(?<![.\w])eval\s*\(/, 'eval'],
    [/\bnew\s+Function\b/, 'new Function'],
    [/(?<![.\w])Function\s*\(/, 'Function()'],
    [/\bset(?:Timeout|Interval)\s*\(\s*['"`]/, 'string timer'],
    [/\bimportScripts\b/, 'importScripts'],
  ];

  test('extension/src contains no HTML-injection or code-evaluation APIs', () => {
    assert.ok(sources.length > 20);
    const violations = [];
    for (const file of sources) {
      readFileSync(file, 'utf8').split('\n').forEach((line, index) => {
        for (const [pattern, name] of FORBIDDEN) {
          if (pattern.test(line)) violations.push(`${path.relative(ROOT, file)}:${index + 1} ${name}`);
        }
      });
    }
    assert.deepEqual(violations, []);
  });

  test('the forbidden-API scan itself catches the patterns', () => {
    for (const sample of ['el.innerHTML = x', 'el.outerHTML', 'el.insertAdjacentHTML("x", y)', 'document.write(x)', 'eval(code)',
      'new Function("a")', 'Function("return 1")()', 'setTimeout("alert(1)", 1)', 'range.createContextualFragment(s)']) {
      assert.ok(FORBIDDEN.some(([pattern]) => pattern.test(sample)), sample);
    }
    for (const sample of ['retrieval(x)', 'evaluate(x)', 'typeof fn === "function"', 'setTimeout(run, 1)']) {
      assert.ok(!FORBIDDEN.some(([pattern]) => pattern.test(sample)), sample);
    }
  });

  test('every ES import resolves to a file inside extension/ (no remote or bare imports)', () => {
    const entries = [manifest.background.service_worker, 'src/popup/popup.js', 'src/options/options.js', 'src/warning/warning.js'];
    const seen = new Set();
    const queue = entries.map((entry) => path.join(EXTENSION, entry));
    const IMPORT = /^\s*(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]/gm;
    while (queue.length > 0) {
      const file = queue.pop();
      if (seen.has(file)) continue;
      seen.add(file);
      const code = readFileSync(file, 'utf8');
      // JSDoc type references such as {import('./http.js').HttpError} are not imports,
      // so comment lines are left out of the dynamic-import check.
      const codeLines = code.split('\n').filter((line) => !/^\s*(?:\/\/|\/?\*)/.test(line)).join('\n');
      assert.equal(/\bimport\s*\(/.test(codeLines), false, `${file}: no dynamic import`);
      for (const [, specifier] of code.matchAll(IMPORT)) {
        assert.match(specifier, /^\.\.?\//, `${path.relative(ROOT, file)} imports ${specifier}`);
        const target = path.resolve(path.dirname(file), specifier);
        assert.ok(target.startsWith(EXTENSION + path.sep), `${specifier} escapes extension/`);
        assert.ok(exists(target), `${path.relative(ROOT, file)} -> ${specifier} is missing`);
        queue.push(target);
      }
    }
    assert.ok(seen.has(path.join(SRC, 'core', 'engine.js')), 'the worker loads the core engine');
  });

  test('content scripts are classic scripts and use the protocol literals', () => {
    for (const file of manifest.content_scripts.flatMap((s) => s.js)) {
      const code = readFileSync(path.join(EXTENSION, file), 'utf8');
      assert.equal(/^\s*(?:import|export)\b/m.test(code), false, `${file} must not be an ES module`);
      assert.match(code, /^\(\(\) => \{\n {2}'use strict';/m, `${file} is wrapped in a strict IIFE`);
    }
    const content = readFileSync(path.join(EXTENSION, 'src/content/content.js'), 'utf8');
    const literal = (key) => new RegExp(`${key}: '([A-Z_]+)'`).exec(content)?.[1];
    assert.equal(literal('PAGE_SIGNALS'), MSG.PAGE_SIGNALS);
    assert.equal(literal('REPORT'), MSG.REPORT);
    assert.equal(literal('RESCAN'), MSG.RESCAN);
  });

  test('the package contains no API keys, private keys or hard-coded credentials', () => {
    const SECRET_PATTERNS = [
      /AIza[0-9A-Za-z_-]{35}/,
      /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
      /\b(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{16,}/,
      /\b(?:api[_-]?key|secret|password|access[_-]?token)\s*[:=]\s*['"][^'"\s]{12,}['"]/i,
    ];
    for (const file of walk(EXTENSION).filter((name) => /\.(m?js|json|html|css|txt|md)$/.test(name))) {
      const text = readFileSync(file, 'utf8');
      for (const pattern of SECRET_PATTERNS) assert.equal(pattern.test(text), false, `${path.relative(ROOT, file)} matches ${pattern}`);
    }
  });
});

describe('extension pages: markup', () => {
  for (const page of PAGES) {
    test(`${page} loads only local module scripts and has no inline code`, () => {
      const file = path.join(EXTENSION, page);
      const { document } = new JSDOM(readFileSync(file, 'utf8')).window;
      assert.equal(document.documentElement.lang, 'zh-Hant-TW');
      assert.equal(document.querySelector('meta[charset]').getAttribute('charset').toLowerCase(), 'utf-8');
      assert.match(document.title, /[\u4e00-\u9fff]/);

      const scripts = [...document.querySelectorAll('script')];
      assert.equal(scripts.length, 1);
      for (const script of scripts) {
        assert.equal(script.textContent.trim(), '', 'no inline script');
        assert.equal(script.type, 'module');
        const src = script.getAttribute('src');
        assert.doesNotMatch(src, /^[a-z][a-z0-9+.-]*:|^\/\//i, 'local script');
        assert.ok(exists(path.resolve(path.dirname(file), src)), src);
      }
      assert.equal(document.querySelectorAll('style, [style]').length, 0, 'no inline styles');
      for (const element of document.querySelectorAll('*')) {
        for (const attribute of element.getAttributeNames()) {
          assert.equal(attribute.startsWith('on'), false, `${element.localName}[${attribute}]`);
          assert.doesNotMatch(element.getAttribute(attribute), /^\s*javascript:/i);
        }
      }
      for (const element of document.querySelectorAll('link[href], img[src]')) {
        const ref = element.getAttribute('href') ?? element.getAttribute('src');
        assert.ok(exists(path.resolve(path.dirname(file), ref)), ref);
      }
      for (const link of document.querySelectorAll('a[href^="http"]')) {
        assert.equal(link.getAttribute('href'), 'https://165.npa.gov.tw/');
        assert.equal(link.getAttribute('target'), '_blank');
        assert.deepEqual(link.getAttribute('rel').split(/\s+/).sort(), ['noopener', 'noreferrer']);
      }
      const css = [...document.querySelectorAll('link[rel="stylesheet"]')].map((link) => readFileSync(path.resolve(path.dirname(file), link.getAttribute('href')), 'utf8'));
      for (const sheet of css) assert.doesNotMatch(sheet, /@import|url\(\s*['"]?(?:https?:)?\/\//i, 'no remote CSS resources');
    });
  }

  test('the warning page carries the required zh-TW guidance and controls', () => {
    const { document } = new JSDOM(readFileSync(path.join(EXTENSION, 'src/warning/warning.html'), 'utf8')).window;
    const text = document.body.textContent;
    assert.match(document.querySelector('h1').textContent, /ScamSense 已攔截可疑網站/);
    for (const phrase of ['不要在這個網站輸入帳號密碼、信用卡號或簡訊驗證碼', '165', '自行輸入網址或使用書籤', '我了解風險']) {
      assert.ok(text.includes(phrase), phrase);
    }
    assert.equal(document.getElementById('ss-leave').textContent, '離開此網站');
    assert.ok(document.getElementById('ss-leave').classList.contains('primary'));
    assert.equal(document.getElementById('ss-report').textContent, '回報誤判');
    assert.equal(document.getElementById('ss-proceed').textContent, '仍要前往');
    assert.equal(document.getElementById('ss-proceed').disabled, true);
    assert.equal(document.getElementById('ss-status').getAttribute('role'), 'status');
    assert.equal(document.getElementById('ss-error').getAttribute('role'), 'alert');
    assert.ok([...document.querySelectorAll('button')].every((button) => button.type === 'button'));
  });
});

/** Installs jsdom globals for the shared DOM helpers. */
function useDocument(html = '<!doctype html><body></body>') {
  const dom = new JSDOM(html);
  globalThis.document = dom.window.document;
  return dom.window.document;
}

afterEach(() => {
  for (const name of ['document', 'window', 'chrome', 'location']) delete globalThis[name];
});

describe('shared/dom.js h(): only safe elements, attributes and text', async () => {
  const { h, append, isSafeUrl } = await import('../../extension/src/shared/dom.js');

  test('text children are never parsed as markup', () => {
    useDocument();
    const element = h('p', { class: 'x' }, '<img src=x onerror=alert(1)>', 42, null, false, ['a', h('b', null, 'c')]);
    assert.equal(element.querySelector('img'), null);
    assert.equal(element.textContent, '<img src=x onerror=alert(1)>42ac');
    assert.throws(() => append(element, { nodeName: 'fake' }), TypeError);
    assert.throws(() => append(element, () => 1), TypeError);
  });

  test('rejects dangerous tags, attributes and URL schemes', () => {
    useDocument();
    for (const tag of ['script', 'iframe', 'style', 'object', 'embed', 'base', 'link', 'meta', 'template', 'SCRIPT', 'img onerror', '', 42]) {
      assert.throws(() => h(tag), TypeError, String(tag));
    }
    for (const attributes of [{ onclick: 'x' }, { OnLoad: 'x' }, { style: 'color:red' }, { srcdoc: '<p>' }, { 'a b': 1 }, { '"><x': 1 }]) {
      assert.throws(() => h('div', attributes), TypeError, JSON.stringify(attributes));
    }
    for (const url of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' javascript:alert(1)', 'java\nscript:alert(1)', '\u0001javascript:x',
      'data:text/html,<script>alert(1)</script>', 'vbscript:x', 'file:///etc/passwd']) {
      assert.equal(isSafeUrl(url), false, url);
      assert.throws(() => h('a', { href: url }), TypeError, url);
      assert.throws(() => h('img', { src: url }), TypeError, url);
    }
    assert.throws(() => h('div', ['not', 'an', 'object']), TypeError);
  });

  test('accepts ordinary attributes and safe URLs', () => {
    useDocument();
    const link = h('a', { href: 'https://165.npa.gov.tw/', target: '_blank', rel: 'noopener noreferrer', 'aria-label': '165' }, '165');
    assert.equal(link.getAttribute('href'), 'https://165.npa.gov.tw/');
    assert.equal(h('a', { href: 'options.html#stats' }).getAttribute('href'), 'options.html#stats');
    assert.equal(h('a', { href: 'blob:chrome-extension://abc/1234', download: 'x.json' }).getAttribute('download'), 'x.json');
    const input = h('input', { type: 'checkbox', checked: true, disabled: false, hidden: null });
    assert.equal(input.getAttribute('checked'), '');
    assert.equal(input.hasAttribute('disabled'), false);
    assert.equal(input.hasAttribute('hidden'), false);
  });
});

/** Fake chrome for one extension page: sendMessage is answered by `respond`. */
function pageChrome(respond, { granted = true, tabs = [{ id: 7 }] } = {}) {
  const sent = [];
  const requests = [];
  const removed = [];
  let optionsOpened = 0;
  const local = createStorageArea('local', () => {});
  const chrome = {
    runtime: {
      id: EXTENSION_ID,
      sendMessage: async (message) => {
        sent.push(message);
        return respond(message);
      },
      openOptionsPage: () => {
        optionsOpened += 1;
      },
    },
    storage: { local, onChanged: createEvent() },
    tabs: { query: async () => tabs },
    permissions: {
      request: async ({ origins }) => {
        requests.push(origins);
        return granted;
      },
      remove: async ({ origins }) => {
        removed.push(origins);
        return true;
      },
    },
  };
  return { chrome, sent, requests, removed, local, optionsOpened: () => optionsOpened };
}

let pageRun = 0;

/** Loads an extension page in jsdom and runs its entry module with the given globals. */
async function openPage(page, entry, { chrome, hash = '', confirm = () => true }) {
  const html = readFileSync(path.join(EXTENSION, page), 'utf8');
  const dom = new JSDOM(html, { url: `chrome-extension://${EXTENSION_ID}/${page}${hash}`, virtualConsole: new VirtualConsole() });
  after(() => dom.window.close());
  dom.window.confirm = confirm;
  const replaced = [];
  globalThis.document = dom.window.document;
  globalThis.window = dom.window;
  globalThis.chrome = chrome;
  globalThis.location = { hash, replace: (url) => replaced.push(url) };
  await import(`${pathToFileURL(path.join(EXTENSION, entry)).href}?run=${++pageRun}`);
  await sleep(20);
  return { document: dom.window.document, window: dom.window, replaced };
}

const click = async (element) => {
  element.click();
  await sleep(10);
};
const XSS = '<img src=x onerror="globalThis.pwned=1">';
const HIGH_VERDICT = {
  hostname: 'xn--cthaybk-2fg.com',
  unicodeHostname: 'c\u0430thaybk.com',
  registrableDomain: 'xn--cthaybk-2fg.com',
  unicodeRegistrableDomain: 'c\u0430thaybk.com',
  level: 'high',
  score: 92,
  officialBrand: null,
  findings: [
    { id: 'confusable_brand', severity: 'critical', title: XSS, detail: '<script>globalThis.pwned=1</script>' },
    { id: 'punycode_domain', severity: 'high', title: '網域使用 Punycode 編碼', detail: '' },
    { id: 'new_domain', severity: 'medium', title: '網域註冊未滿 30 天', detail: '' },
    { id: 'suspicious_tld', severity: 'low', title: '第四個原因', detail: '' },
  ],
};

describe('warning page (entry script with a fake chrome)', () => {
  const TOKEN = '0123456789abcdef0123456789abcdef';
  const WARNING = { url: 'https://xn--cthaybk-2fg.com/login', verdict: HIGH_VERDICT, cached: true, source: 'verdict_cache', elapsedMs: 3 };

  test('renders the verdict as text, with punycode and the detection time', async () => {
    const fake = pageChrome((message) => (message.type === MSG.GET_WARNING ? WARNING : { ok: true }));
    const { document, window } = await openPage('src/warning/warning.html', 'src/warning/warning.js', { chrome: fake.chrome, hash: `#${TOKEN}` });
    assert.deepEqual(fake.sent[0], { token: TOKEN, type: MSG.GET_WARNING });
    assert.equal(document.getElementById('ss-domain').textContent, 'c\u0430thaybk.com');
    assert.equal(document.getElementById('ss-punycode').hidden, false);
    assert.match(document.getElementById('ss-punycode').textContent, /xn--cthaybk-2fg\.com/);
    assert.equal(document.getElementById('ss-level').textContent, '高風險');
    assert.equal(document.getElementById('ss-score').textContent, '風險分數 92／100');
    assert.equal(document.getElementById('ss-elapsed').textContent, '偵測耗時 3 毫秒（快取）');
    const reasons = document.getElementById('ss-reasons');
    assert.equal(reasons.querySelectorAll('li').length, 4);
    assert.equal(reasons.querySelectorAll('img, script').length, 0);
    assert.ok(reasons.textContent.includes(XSS));
    assert.equal(reasons.querySelector('[role="img"]').getAttribute('aria-label'), '嚴重程度：極高');
    assert.equal(window.pwned, undefined);
    assert.equal(document.activeElement, document.getElementById('ss-leave'), 'the safe choice has focus');
  });

  test('"仍要前往" needs the checkbox and only navigates to http(s) URLs', async () => {
    let proceedAnswer = { url: 'https://xn--cthaybk-2fg.com/login' };
    const fake = pageChrome((message) => (message.type === MSG.GET_WARNING ? WARNING : proceedAnswer));
    const { document, window, replaced } = await openPage('src/warning/warning.html', 'src/warning/warning.js', { chrome: fake.chrome, hash: `#${TOKEN}` });
    const proceed = document.getElementById('ss-proceed');
    const checkbox = document.getElementById('ss-understand');
    assert.equal(proceed.disabled, true);
    proceed.disabled = false; // even if the button were forced on, the checkbox is re-checked
    await click(proceed);
    assert.equal(fake.sent.some((message) => message.type === MSG.PROCEED), false);

    checkbox.checked = true;
    checkbox.dispatchEvent(new window.Event('change'));
    assert.equal(proceed.disabled, false);
    await click(proceed);
    assert.deepEqual(fake.sent.at(-1), { token: TOKEN, type: MSG.PROCEED });
    assert.deepEqual(replaced, ['https://xn--cthaybk-2fg.com/login']);

    proceedAnswer = { url: 'javascript:alert(1)' };
    proceed.disabled = false;
    await click(proceed);
    assert.equal(replaced.length, 1, 'never navigates to a non-http URL');
  });

  test('"離開此網站" and "回報誤判" send their messages with the token', async () => {
    const fake = pageChrome((message) => (message.type === MSG.GET_WARNING ? WARNING : { ok: true, recorded: true }));
    const { document } = await openPage('src/warning/warning.html', 'src/warning/warning.js', { chrome: fake.chrome, hash: `#${TOKEN}` });
    await click(document.getElementById('ss-report'));
    assert.deepEqual(fake.sent.at(-1), { kind: 'false_positive', token: TOKEN, type: MSG.REPORT });
    assert.match(document.getElementById('ss-status').textContent, /已記錄您的誤判回報/);
    await click(document.getElementById('ss-leave'));
    assert.deepEqual(fake.sent.at(-1), { token: TOKEN, type: MSG.LEAVE });
  });

  test('a malformed or expired token shows an error instead of details', async () => {
    const malformed = pageChrome(() => WARNING);
    const first = await openPage('src/warning/warning.html', 'src/warning/warning.js', { chrome: malformed.chrome, hash: '#../../popup' });
    assert.equal(malformed.sent.length, 0, 'nothing is requested for a malformed token');
    assert.equal(first.document.getElementById('ss-error').hidden, false);
    assert.equal(first.document.getElementById('ss-site').hidden, true);
    assert.equal(first.document.getElementById('ss-proceed-box').hidden, true);

    const expired = pageChrome(() => ({ error: 'expired', message: '此警告頁已失效或已使用過。' }));
    const second = await openPage('src/warning/warning.html', 'src/warning/warning.js', { chrome: expired.chrome, hash: `#${TOKEN}` });
    assert.equal(second.document.getElementById('ss-error').textContent, '此警告頁已失效或已使用過。');
    assert.equal(second.document.getElementById('ss-report').disabled, true);
  });
});

describe('popup (entry script with a fake chrome)', () => {
  function respondPopup(message) {
    if (message.type === MSG.GET_TAB_VERDICT) return { verdict: HIGH_VERDICT, partial: false };
    if (message.type === MSG.REPORT) return { ok: true, recorded: true };
    if (message.type === MSG.CHECK_URL) {
      return message.input.startsWith('javascript:')
        ? { error: 'invalid_input', message: '只能檢查 http:// 或 https:// 網址。' }
        : { verdict: { ...HIGH_VERDICT, level: 'safe', score: 0, findings: [], officialBrand: { id: 'cathay', name: '國泰世華銀行' }, hostname: 'www.cathaybk.com.tw', unicodeHostname: 'www.cathaybk.com.tw' } };
    }
    return { error: 'unknown_type' };
  }

  test('shows the current verdict (top 3 reasons, as text) and reports', async () => {
    const fake = pageChrome(respondPopup);
    const { document, window } = await openPage('src/popup/popup.html', 'src/popup/popup.js', { chrome: fake.chrome });
    assert.deepEqual(fake.sent[0], { tabId: 7, type: MSG.GET_TAB_VERDICT });
    const card = document.getElementById('pp-verdict');
    assert.equal(card.querySelector('.chip').textContent, '高風險');
    assert.equal(card.querySelector('.domain').textContent, 'c\u0430thaybk.com');
    assert.match(card.querySelector('.punycode').textContent, /xn--cthaybk-2fg\.com/);
    assert.equal(card.querySelectorAll('.reasons li').length, 3);
    assert.equal(card.querySelectorAll('img, script').length, 0);
    assert.equal(window.pwned, undefined);
    assert.equal(document.getElementById('pp-protection').checked, true);

    await click(document.getElementById('pp-report-scam'));
    assert.deepEqual(fake.sent.at(-1), { kind: 'missed_scam', tabId: 7, type: MSG.REPORT });
    assert.match(document.getElementById('pp-report-status').textContent, /已記錄您的回報/);
    await click(document.getElementById('pp-options'));
    assert.equal(fake.optionsOpened(), 1);
  });

  test('manual check: input is capped at 2,048 characters and errors are shown as text', async () => {
    const fake = pageChrome(respondPopup);
    const { document, window } = await openPage('src/popup/popup.html', 'src/popup/popup.js', { chrome: fake.chrome });
    const input = document.getElementById('pp-check-input');
    assert.equal(input.maxLength, 2048);
    input.value = 'javascript:alert(1)';
    document.getElementById('pp-check-form').dispatchEvent(new window.Event('submit', { cancelable: true }));
    await sleep(10);
    assert.deepEqual(fake.sent.at(-1), { input: 'javascript:alert(1)', type: MSG.CHECK_URL });
    assert.equal(document.getElementById('pp-check-result').textContent, '只能檢查 http:// 或 https:// 網址。');

    input.value = 'www.cathaybk.com.tw';
    document.getElementById('pp-check-form').dispatchEvent(new window.Event('submit', { cancelable: true }));
    await sleep(10);
    assert.match(document.getElementById('pp-check-result').textContent, /官方網站：國泰世華銀行/);
  });

  test('the protection switch is saved to chrome.storage.local', async () => {
    const fake = pageChrome(respondPopup);
    const { document, window } = await openPage('src/popup/popup.html', 'src/popup/popup.js', { chrome: fake.chrome });
    const toggle = document.getElementById('pp-protection');
    toggle.checked = false;
    toggle.dispatchEvent(new window.Event('change'));
    await sleep(10);
    assert.equal((await fake.local.get('settings')).settings.protectionEnabled, false);
  });
});

describe('options page (entry script with a fake chrome)', () => {
  const STATS = {
    schema: 1,
    since: '2026-12-11T00:00:00.000Z',
    counters: {
      pages: { safe: 120, low: 3, medium: 2, high: 1 },
      reports: { false_positive: 1, missed_scam: 0 },
      warningsShown: 1, bannersShown: 2, proceeds: 0, leaves: 1, manualChecks: 4, reputationQueries: 3, reputationFailures: 0,
    },
    histograms: { analysisMs: { '0-4': 100, '5-9': 26 }, cachedCheckMs: { '0-4': 1 } },
    events: [{ ts: '2026-12-12T00:00:00.000Z', registrableDomain: XSS, level: 'high', score: 90, findingIds: [], elapsedMs: 4, cached: false }],
    feedback: [],
  };

  function respondOptions(message) {
    switch (message.type) {
      case MSG.GET_STATUS:
        return { engineVersion: '1.0.0', extensionVersion: '1.0.0', blocklist: { count: 3, updatedAt: '2026-12-18T00:00:00Z', fetchedAt: Date.parse('2026-12-18T01:00:00Z') }, backendPermitted: true };
      case MSG.GET_ALLOWLIST:
        return { domains: ['ok.example', XSS] };
      case MSG.GET_STATS:
        return { stats: STATS };
      case MSG.EXPORT_STATS:
        return { format: 'scamsense-local-stats', formatVersion: 1, stats: STATS };
      case MSG.ALLOWLIST_ADD:
        return { ok: true, domain: 'new.example', domains: ['new.example', 'ok.example'] };
      case MSG.ALLOWLIST_REMOVE:
        return { ok: true, domains: [] };
      default:
        return { ok: true };
    }
  }

  test('renders status, allowlist and statistics as text', async () => {
    const fake = pageChrome(respondOptions);
    const { document, window } = await openPage('src/options/options.html', 'src/options/options.js', { chrome: fake.chrome });
    assert.equal(document.getElementById('op-version').textContent, '擴充功能 1.0.0・偵測引擎 1.0.0');
    const allowlist = document.getElementById('op-allowlist');
    assert.equal(allowlist.querySelectorAll('li').length, 2);
    assert.ok(allowlist.textContent.includes(XSS));
    const stats = document.getElementById('op-stats');
    assert.match(stats.textContent, /分析頁面/);
    assert.ok(stats.textContent.includes(XSS));
    assert.equal(document.querySelectorAll('#op-stats img, #op-allowlist img, script:not([src])').length, 0);
    assert.equal(window.pwned, undefined);
    assert.match(document.getElementById('op-blocklist').textContent, /165 清單筆數3/);
    assert.equal(document.querySelector('input[data-setting="protectionEnabled"]').checked, true);
    assert.equal(document.querySelector('input[name="sensitivity"][value="balanced"]').checked, true);
  });

  test('a custom backend URL is validated and needs the user to grant its host', async () => {
    const fake = pageChrome(respondOptions);
    const { document, window } = await openPage('src/options/options.html', 'src/options/options.js', { chrome: fake.chrome });
    const input = document.getElementById('op-backend-url');
    const submit = () => document.getElementById('op-backend-form').dispatchEvent(new window.Event('submit', { cancelable: true }));

    input.value = 'http://evil.example';
    submit();
    await sleep(10);
    assert.deepEqual(fake.requests, []);
    assert.match(document.getElementById('op-backend-status').textContent, /[\u4e00-\u9fff]/);
    assert.equal((await fake.local.get('settings')).settings, undefined);

    input.value = 'https://rep.example.org/';
    submit();
    await sleep(10);
    assert.deepEqual(fake.requests, [['https://rep.example.org/*']]);
    assert.equal((await fake.local.get('settings')).settings.backendUrl, 'https://rep.example.org');

    input.value = 'http://127.0.0.1:9000';
    submit();
    await sleep(10);
    assert.equal(fake.requests.length, 1, 'local backends need no extra permission');
    assert.deepEqual(fake.removed, [['https://rep.example.org/*']], 'the previous custom host permission is released');
  });

  test('a denied host permission leaves the backend unchanged', async () => {
    const fake = pageChrome(respondOptions, { granted: false });
    const { document, window } = await openPage('src/options/options.html', 'src/options/options.js', { chrome: fake.chrome });
    document.getElementById('op-backend-url').value = 'https://rep.example.org';
    document.getElementById('op-backend-form').dispatchEvent(new window.Event('submit', { cancelable: true }));
    await sleep(10);
    assert.equal((await fake.local.get('settings')).settings, undefined);
    assert.match(document.getElementById('op-backend-status').textContent, /沒有取得連線授權/);
  });

  test('"立即同步" reports the 165 list sync result in zh-TW', async () => {
    let syncAnswer = { status: 'updated', count: 12345 };
    const fake = pageChrome((message) => (message.type === MSG.SYNC_BLOCKLIST ? syncAnswer : respondOptions(message)));
    const { document } = await openPage('src/options/options.html', 'src/options/options.js', { chrome: fake.chrome });
    const status = document.getElementById('op-backend-status');
    await click(document.getElementById('op-sync'));
    assert.equal(status.textContent, '同步完成，共 12,345 筆。');
    assert.equal(document.getElementById('op-sync').disabled, false);
    syncAnswer = { status: 'not_permitted' };
    await click(document.getElementById('op-sync'));
    assert.match(status.textContent, /尚未授權/);
    syncAnswer = { status: 'updated' };
    await click(document.getElementById('op-sync'));
    assert.equal(status.textContent, '同步完成，共 — 筆。', 'a malformed answer cannot break the page');
  });

  test('toggles, sensitivity, allowlist, export and clearing', async () => {
    const fake = pageChrome(respondOptions);
    let confirmAnswer = false;
    const { document, window } = await openPage('src/options/options.html', 'src/options/options.js', { chrome: fake.chrome, confirm: () => confirmAnswer });
    const demo = document.querySelector('input[data-setting="demoMode"]');
    demo.checked = true;
    demo.dispatchEvent(new window.Event('change'));
    const strict = document.querySelector('input[name="sensitivity"][value="strict"]');
    strict.checked = true;
    strict.dispatchEvent(new window.Event('change'));
    await sleep(10);
    const { settings } = await fake.local.get('settings');
    assert.equal(settings.demoMode, true);
    assert.equal(settings.sensitivity, 'strict');

    document.getElementById('op-allowlist-input').value = 'https://new.example/path';
    document.getElementById('op-allowlist-form').dispatchEvent(new window.Event('submit', { cancelable: true }));
    await sleep(10);
    assert.deepEqual(fake.sent.at(-1), { input: 'https://new.example/path', type: MSG.ALLOWLIST_ADD });
    await click(document.querySelector('#op-allowlist button'));
    assert.deepEqual(fake.sent.at(-1), { domain: 'new.example', type: MSG.ALLOWLIST_REMOVE });

    const blobs = [];
    const { createObjectURL, revokeObjectURL } = URL;
    URL.createObjectURL = (blob) => {
      blobs.push(blob);
      return `blob:chrome-extension://${EXTENSION_ID}/export`;
    };
    URL.revokeObjectURL = () => {};
    try {
      await click(document.getElementById('op-export'));
    } finally {
      URL.createObjectURL = createObjectURL;
      URL.revokeObjectURL = revokeObjectURL;
    }
    assert.equal(blobs.length, 1);
    assert.equal(JSON.parse(await blobs[0].text()).format, 'scamsense-local-stats');
    assert.equal(document.querySelector('a[download]'), null, 'the temporary link is removed');

    await click(document.getElementById('op-clear-stats'));
    assert.equal(fake.sent.some((message) => message.type === MSG.CLEAR_STATS), false, 'cancelled in the confirm dialog');
    confirmAnswer = true;
    await click(document.getElementById('op-clear-stats'));
    assert.equal(fake.sent.some((message) => message.type === MSG.CLEAR_STATS), true);
  });
});

describe('page view helpers', () => {
  test('warning detection-time text and export file names', async () => {
    const { detectionTimeText } = await import('../../extension/src/warning/view.js');
    const { exportFileName } = await import('../../extension/src/options/view.js');
    assert.equal(detectionTimeText({ elapsedMs: 3.4, cached: true, source: 'verdict_cache' }), '偵測耗時 3 毫秒（快取）');
    assert.equal(detectionTimeText({ elapsedMs: 12, cached: true, source: 'blocklist' }), '偵測耗時 12 毫秒（165 清單）');
    assert.equal(detectionTimeText({ elapsedMs: 1234, cached: false, source: 'analysis' }), '偵測耗時 1,234 毫秒');
    assert.equal(exportFileName(new Date(2026, 11, 18, 9, 5)), 'scamsense-stats-20261218-0905.json');
  });
});
