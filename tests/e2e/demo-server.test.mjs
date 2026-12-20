/**
 * Tests of the demo server (demo/server.mjs, demo/lib/*): virtual hosts, path
 * confinement (traversal, encoded separators, hidden files, symbolic links), methods,
 * headers, error pages and the request log. Runs without a browser.
 */
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';

import { parseArgs } from '../../demo/server.mjs';
import { CONTENT_SECURITY_POLICY, LISTEN_HOST, logSafe, startDemoServer } from '../../demo/lib/demo-server.mjs';
import { buildHostMap, loadHostMap, normalizeHostHeader } from '../../demo/lib/host-map.mjs';
import { contentTypeFor, parseRequestPath, requestPath } from '../../demo/lib/static-files.mjs';

/**
 * Sends a raw HTTP/1.1 request (paths are sent byte for byte, unlike fetch or
 * http.request, which normalise or reject them) and returns status, headers and body.
 */
function rawRequest(port, { method = 'GET', target = '/', host, headers = {}, version = 'HTTP/1.1' }) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, LISTEN_HOST);
    const chunks = [];
    socket.setTimeout(5000, () => socket.destroy(new Error('timeout')));
    socket.on('connect', () => {
      const lines = [`${method} ${target} ${version}`];
      if (host !== undefined) lines.push(`Host: ${host}`);
      for (const [name, value] of Object.entries(headers)) lines.push(`${name}: ${value}`);
      lines.push('Connection: close', '', '');
      socket.write(lines.join('\r\n'), 'latin1');
    });
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('error', reject);
    socket.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      const split = text.indexOf('\r\n\r\n');
      const head = text.slice(0, split).split('\r\n');
      const status = Number(head[0].split(' ')[1]);
      const responseHeaders = {};
      for (const line of head.slice(1)) {
        const colon = line.indexOf(':');
        responseHeaders[line.slice(0, colon).toLowerCase()] = line.slice(colon + 1).trim();
      }
      resolve({ status, headers: responseHeaders, body: text.slice(split + 4) });
    });
  });
}

describe('demo server with the real demo/sites', () => {
  const logLines = [];
  let demo;
  const get = (host, target, options = {}) => rawRequest(demo.port, { host: `${host}:${demo.port}`, target, ...options });

  before(async () => {
    demo = await startDemoServer({ port: 0, log: (line) => logLines.push(line) });
  });
  after(() => demo.close());

  test('listens on 127.0.0.1 only', () => {
    assert.equal(demo.server.address().address, '127.0.0.1');
  });

  test('every demo host and the portal hosts serve their own index page with the security headers', async () => {
    const hostMap = loadHostMap();
    const hosts = [...hostMap.portal.hosts, ...hostMap.sites.map((site) => site.host)];
    const titles = new Set();
    for (const host of hosts) {
      const res = await get(host, '/');
      assert.equal(res.status, 200, host);
      assert.equal(res.headers['content-type'], 'text/html; charset=utf-8', host);
      assert.equal(res.headers['content-security-policy'], CONTENT_SECURITY_POLICY, host);
      assert.equal(res.headers['x-content-type-options'], 'nosniff', host);
      assert.equal(res.headers['x-frame-options'], 'DENY', host);
      assert.equal(res.headers['referrer-policy'], 'no-referrer', host);
      assert.match(res.body, /ScamSense 課堂示範用模擬網頁：表單不會送出任何資料/, host);
      titles.add(res.body.match(/<title>([^<]*)<\/title>/)[1]);
    }
    // The three portal hosts share one page; every demo site has its own.
    assert.equal(titles.size, hostMap.sites.length + 1);
  });

  test('the CSP forbids other origins, inline code, framing and form submission', () => {
    const directives = Object.fromEntries(CONTENT_SECURITY_POLICY.split('; ').map((part) => [part.split(' ')[0], part.slice(part.indexOf(' ') + 1)]));
    assert.equal(directives['default-src'], "'none'");
    for (const name of ['script-src', 'style-src', 'img-src', 'font-src']) assert.equal(directives[name], "'self'", name);
    for (const name of ['connect-src', 'frame-src', 'object-src', 'form-action', 'frame-ancestors', 'base-uri']) assert.equal(directives[name], "'none'", name);
    assert.doesNotMatch(CONTENT_SECURITY_POLICY, /unsafe-|https?:|\*/);
  });

  test('the Host header is matched case-insensitively, with or without port and trailing dot', async () => {
    for (const host of ['CATHAYBK-LOGIN.COM.LOCALHOST', 'cathaybk-login.com.localhost.', `cathaybk-login.com.localhost:${demo.port}`]) {
      const res = await rawRequest(demo.port, { host, target: '/' });
      assert.equal(res.status, 200, host);
      assert.match(res.body, /國泰世華銀行｜個人網路銀行登入/, host);
    }
  });

  test('unknown hosts get the 404 page, missing or malformed Host headers get 400, nothing is reflected', async () => {
    const unknown = await get('no-such-site.localhost', '/');
    assert.equal(unknown.status, 404);
    assert.doesNotMatch(unknown.body, /no-such-site/);
    for (const host of [undefined, '', 'bad host', 'a<script>.localhost', 'x.localhost:99999999', '[::1']) {
      const res = await rawRequest(demo.port, { host, target: '/' });
      assert.equal(res.status, 400, `Host: ${host}`);
      assert.doesNotMatch(res.body, /script>/);
    }
  });

  test('path traversal is refused in every spelling, also through /_shared/', async () => {
    const attempts = [
      '/../hosts.json',
      '/%2e%2e/hosts.json',
      '/%2E%2E/hosts.json',
      '/..%2fhosts.json',
      '/..%2Fhosts.json',
      '/%2e%2e%2fhosts.json',
      '/.%2e/hosts.json',
      '/foo/../../hosts.json',
      '/_shared/../hosts.json',
      '/_shared/%2e%2e/fake-bank-cathay/index.html',
      '/_shared/..%2f..%2f..%2fpackage.json',
      '/..\\hosts.json',
      '/%5c..%5chosts.json',
      '/%00../hosts.json',
      '/index.html%00.css',
      '//etc/passwd',
      '/%',
      '/%zz',
      'http://cathaybk-login.com.localhost/../hosts.json',
      '*',
    ];
    for (const target of attempts) {
      const res = await get('cathaybk-login.com.localhost', target);
      assert.ok([400, 404].includes(res.status), `${target} -> ${res.status}`);
      assert.doesNotMatch(res.body, /defaultPort|"sites"|scamsense/, target);
    }
    // Decoded exactly once: "%252e%252e" is a literal file name "%2e%2e", which does not exist.
    assert.equal((await get('cathaybk-login.com.localhost', '/%252e%252e/hosts.json')).status, 404);
  });

  test('hidden files and directories are never served, and there is no directory listing', async () => {
    assert.equal((await get('cathaybk-login.com.localhost', '/.DS_Store')).status, 404);
    assert.equal((await get('cathaybk-login.com.localhost', '/.git/config')).status, 404);
    assert.equal((await get('cathaybk-login.com.localhost', '/%2egit/config')).status, 404);
    const sharedRoot = await get('cathaybk-login.com.localhost', '/_shared/');
    assert.equal(sharedRoot.status, 404);
    assert.doesNotMatch(sharedRoot.body, /demo\.js|demo\.css/);
  });

  test('shared assets are served on every host with the right Content-Type', async () => {
    const js = await get('demo.localhost', '/_shared/demo.js');
    assert.equal(js.status, 200);
    assert.equal(js.headers['content-type'], 'text/javascript; charset=utf-8');
    const css = await get('xiaomao-tea.com.localhost', '/_shared/demo.css');
    assert.equal(css.status, 200);
    assert.equal(css.headers['content-type'], 'text/css; charset=utf-8');
    const pageCss = await get('xiaomao-tea.com.localhost', '/style.css');
    assert.equal(pageCss.headers['content-type'], 'text/css; charset=utf-8');
  });

  test('only GET and HEAD are accepted', async () => {
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE']) {
      const res = await get('xiaomao-tea.com.localhost', '/checkout/', { method, headers: { 'Content-Length': '0' } });
      assert.equal(res.status, 405, method);
      assert.equal(res.headers.allow, 'GET, HEAD', method);
    }
    const head = await get('cathaybk-login.com.localhost', '/', { method: 'HEAD' });
    const full = await get('cathaybk-login.com.localhost', '/');
    assert.equal(head.status, 200);
    assert.equal(head.body, '');
    assert.equal(head.headers['content-length'], full.headers['content-length']);
  });

  test('error pages are static and carry the same security headers', async () => {
    const res = await get('cathaybk-login.com.localhost', '/%3Cscript%3Ealert(1)%3C%2Fscript%3E.html');
    assert.equal(res.status, 404);
    assert.doesNotMatch(res.body, /alert|<script/);
    assert.equal(res.headers['content-security-policy'], CONTENT_SECURITY_POLICY);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
  });

  test('one log line per request with method, host, path and status, never the query string', async () => {
    logLines.length = 0;
    await get('cathaybk-login.com.localhost', '/style.css?token=SECRET-123&id=A123456789');
    await get('cathaybk-login.com.localhost', '/?q=SECRET-456#frag');
    await get('no-such-site.localhost', '/x');
    await rawRequest(demo.port, { host: 'bad host', target: '/' });
    // Rejected by Node's HTTP parser before the handler runs: still answered and logged.
    const parserReject = await rawRequest(demo.port, { host: 'bad\u0001host', target: '/' });
    assert.equal(parserReject.status, 400);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(logLines.length, 5, logLines.join('\n'));
    assert.match(logLines[0], /^\d{4}-\d\d-\d\dT[\d:.]+Z GET cathaybk-login\.com\.localhost \/style\.css 200$/);
    assert.match(logLines[1], / GET cathaybk-login\.com\.localhost \/ 200$/);
    assert.match(logLines[2], / GET no-such-site\.localhost \/x 404$/);
    assert.match(logLines[3], / GET - \/ 400$/);
    assert.match(logLines[4], /Z - - - 400$/);
    assert.doesNotMatch(logLines.join('\n'), /SECRET|A123456789|frag/);
  });
});

describe('demo server path confinement with a temporary site', () => {
  let tmp;
  let demo;
  const get = (target) => rawRequest(demo.port, { host: 'alpha.localhost', target });

  before(async () => {
    tmp = mkdtempSync(path.join(os.tmpdir(), 'scamsense-demo-test-'));
    const sites = path.join(tmp, 'sites');
    const write = (file, text) => {
      mkdirSync(path.dirname(path.join(sites, file)), { recursive: true });
      writeFileSync(path.join(sites, file), text);
    };
    write('portal/index.html', '<!doctype html><title>portal</title>');
    write('alpha/index.html', '<!doctype html><title>alpha</title>');
    write('alpha/sub/index.html', '<!doctype html><title>alpha sub</title>');
    write('alpha/sub/data.bin', 'binary');
    write('alpha/.hidden.txt', 'hidden');
    write('alpha/empty-dir/readme.txt', 'no index here');
    write('_shared/demo.js', '// shared');
    writeFileSync(path.join(tmp, 'secret.txt'), 'TOP-SECRET');
    mkdirSync(path.join(tmp, 'outside'));
    writeFileSync(path.join(tmp, 'outside', 'secret.txt'), 'TOP-SECRET');
    symlinkSync(path.join(tmp, 'secret.txt'), path.join(sites, 'alpha', 'link.txt'));
    symlinkSync(path.join(tmp, 'outside'), path.join(sites, 'alpha', 'linkdir'));
    symlinkSync(path.join(sites, 'alpha', 'sub', 'index.html'), path.join(sites, 'alpha', 'inside-link.html'));
    const hostMap = buildHostMap({
      defaultPort: 8787,
      portal: { site: 'portal', hosts: ['demo.localhost'] },
      sites: [{ code: 'A', host: 'alpha.localhost', analysedAs: 'alpha', site: 'alpha', kind: 'scam', scenario: 'test', expectedLevel: 'high', allowedLevels: ['high'] }],
    }, sites);
    demo = await startDemoServer({ port: 0, hostMap, log: () => {} });
  });

  after(async () => {
    await demo?.close();
    rmSync(tmp, { recursive: true, force: true });
  });

  test('symbolic links that leave the site are refused; links inside it work', async () => {
    for (const target of ['/link.txt', '/linkdir/secret.txt', '/linkdir/']) {
      const res = await get(target);
      assert.equal(res.status, 404, target);
      assert.doesNotMatch(res.body, /TOP-SECRET/, target);
    }
    const inside = await get('/inside-link.html');
    assert.equal(inside.status, 200);
    assert.match(inside.body, /alpha sub/);
  });

  test('directories redirect to their trailing-slash form and serve only index.html', async () => {
    const redirect = await get('/sub');
    assert.equal(redirect.status, 301);
    assert.equal(redirect.headers.location, '/sub/');
    assert.match((await get('/sub/')).body, /alpha sub/);
    assert.equal((await get('/empty-dir/')).status, 404);
    assert.doesNotMatch((await get('/empty-dir/')).body, /readme/);
  });

  test('unknown file types and hidden files are not served', async () => {
    assert.equal((await get('/sub/data.bin')).status, 404);
    assert.equal((await get('/.hidden.txt')).status, 404);
    assert.equal((await get('/missing.html')).status, 404);
  });
});

describe('request path and host parsing', () => {
  test('requestPath accepts origin-form targets only and drops query and fragment', () => {
    assert.equal(requestPath('/a/b?x=1#y'), '/a/b');
    assert.equal(requestPath('/'), '/');
    for (const target of ['', '*', 'http://x/', '//evil.example/x', 'a/b', null, `/${'a'.repeat(1100)}`]) {
      assert.equal(requestPath(target), null, String(target).slice(0, 20));
    }
  });

  test('parseRequestPath rejects traversal, control characters and deep paths', () => {
    assert.deepEqual(parseRequestPath('/a/b/'), { ok: true, segments: ['a', 'b'], trailingSlash: true });
    assert.equal(parseRequestPath('/%2e%2e/x').reason, 'traversal');
    assert.equal(parseRequestPath('/a/%2E/x').reason, 'traversal');
    assert.equal(parseRequestPath('/%E0%A4%A').reason, 'bad_encoding');
    assert.equal(parseRequestPath('/a%00b').reason, 'forbidden_character');
    assert.equal(parseRequestPath('/a%5cb').reason, 'forbidden_character');
    assert.equal(parseRequestPath(`/${'a/'.repeat(20)}`).reason, 'too_deep');
    assert.equal(parseRequestPath('/.env').status, 404);
  });

  test('contentTypeFor only knows the demo file types', () => {
    assert.equal(contentTypeFor('a.HTML'), 'text/html; charset=utf-8');
    assert.equal(contentTypeFor('a.js'), 'text/javascript; charset=utf-8');
    for (const file of ['a.mjs', 'a.php', 'a', 'a.html.bak', 'a.map']) assert.equal(contentTypeFor(file), null, file);
  });

  test('normalizeHostHeader', () => {
    assert.equal(normalizeHostHeader('Demo.LocalHost:8787'), 'demo.localhost');
    assert.equal(normalizeHostHeader('xn--ctbcbnk-6fg.com.localhost.'), 'xn--ctbcbnk-6fg.com.localhost');
    assert.equal(normalizeHostHeader('[::1]:8787'), '[::1]');
    for (const value of [undefined, '', 'a b', 'a_b.localhost', 'x:port', 'x:123456', '-x.localhost', '[::1']) {
      assert.equal(normalizeHostHeader(value), null, String(value));
    }
  });

  test('logSafe keeps log lines printable and bounded', () => {
    assert.equal(logSafe('a\nb\u0007c'), 'a?b?c');
    assert.equal(logSafe(''), '-');
    assert.equal(logSafe(undefined), '-');
    assert.equal(logSafe('x'.repeat(300)).length, 200);
  });
});

describe('hosts.json validation', () => {
  const realSitesDir = path.dirname(loadHostMap().portal.dir);
  const base = () => ({
    defaultPort: 8787,
    portal: { site: 'portal', hosts: ['demo.localhost'] },
    sites: [{ code: 'A', host: 'cathaybk-login.com.localhost', analysedAs: 'cathaybk-login.com', site: 'fake-bank-cathay', kind: 'scam', scenario: 's', expectedLevel: 'high', allowedLevels: ['high'] }],
  });
  const rejects = (mutate, pattern) => {
    const json = base();
    mutate(json);
    assert.throws(() => buildHostMap(json, realSitesDir), pattern);
  };

  test('the real hosts.json is valid and every site has a unique code and host', () => {
    const hostMap = loadHostMap();
    assert.ok(hostMap.sites.length >= 10);
    assert.equal(new Set(hostMap.sites.map((site) => site.code)).size, hostMap.sites.length);
    assert.ok(hostMap.sites.some((site) => site.blocklisted), 'one demo domain must be on the stub 165 list');
  });

  test('rejects hosts outside .localhost, bad site directories and inconsistent levels', () => {
    rejects((json) => { json.sites[0].host = 'cathaybk-login.com'; }, /\.localhost/);
    rejects((json) => { json.sites[0].analysedAs = 'other.com'; }, /analysedAs/);
    rejects((json) => { json.sites[0].site = '../demo'; }, /invalid site directory/);
    rejects((json) => { json.sites[0].site = '_shared'; }, /invalid site directory/);
    rejects((json) => { json.sites[0].site = 'no-such-dir'; }, /missing directory/);
    rejects((json) => { json.sites[0].expectedLevel = 'medium'; }, /expectedLevel/);
    rejects((json) => { Object.assign(json.sites[0], { kind: 'benign', allowedLevels: ['low', 'medium'], expectedLevel: 'low' }); }, /benign/);
    rejects((json) => { Object.assign(json.sites[0], { kind: 'benign', allowedLevels: ['low'], expectedLevel: 'low', blocklisted: true }); }, /blocklist/);
    rejects((json) => { json.sites.push({ ...json.sites[0], code: 'B' }); }, /duplicate host/);
    rejects((json) => { json.sites.push({ ...json.sites[0], host: 'x.localhost', analysedAs: 'x' }); }, /unique capital letter/);
    rejects((json) => { json.portal.hosts = ['example.com']; }, /must be local/);
    rejects((json) => { json.defaultPort = 70000; }, /defaultPort/);
  });

  test('hoverLinks are real root https URLs with a level and a note', () => {
    const link = (overrides) => ({ href: 'https://newebpay2.online/', expectedLevel: 'high', note: '假冒藍新金流', ...overrides });
    const withLinks = (links) => (json) => { json.sites[0].hoverLinks = links; };
    rejects(withLinks([]), /non-empty array/);
    rejects(withLinks('https://newebpay2.online/'), /non-empty array/);
    rejects(withLinks([link({ href: 'http://newebpay2.online/' })]), /https:\/\/<domain>\//);
    rejects(withLinks([link({ href: 'https://newebpay2.online/login?x=1' })]), /https:\/\/<domain>\//);
    rejects(withLinks([link({ href: 'https://cathaybk-login.com.localhost/' })]), /real domains/);
    rejects(withLinks([link(), link()]), /duplicate href/);
    rejects(withLinks([link({ expectedLevel: 'critical' })]), /expectedLevel/);
    rejects(withLinks([link({ note: ' ' })]), /note/);
    const json = base();
    json.sites[0].hoverLinks = [link()];
    assert.deepEqual(buildHostMap(json, realSitesDir).sites[0].hoverLinks, [link()]);
    assert.deepEqual(buildHostMap(base(), realSitesDir).sites[0].hoverLinks, []);
  });
});

describe('demo server command line', () => {
  test('parseArgs reads --port in both spellings and rejects bad values', () => {
    assert.deepEqual(parseArgs([]), { help: false });
    assert.deepEqual(parseArgs(['--port', '9000']), { help: false, port: 9000 });
    assert.deepEqual(parseArgs(['--port=0']), { help: false, port: 0 });
    assert.equal(parseArgs(['--help']).help, true);
    for (const argv of [['--port'], ['--port', 'abc'], ['--port', '70000'], ['--port=-1'], ['--host', '0.0.0.0']]) {
      assert.throws(() => parseArgs(argv), /埠號|無法辨識/, argv.join(' '));
    }
  });
});
