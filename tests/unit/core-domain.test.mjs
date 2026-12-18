import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { isIPv4, isIPv6, isPrivateHost, parseHostInfo } from '../../extension/src/core/domain.js';
import { parsePsl } from '../../extension/src/core/psl.js';
import { pslText } from '../fixtures/core/helpers.mjs';

const psl = parsePsl(pslText);
const parse = (url, demoMode = false) => parseHostInfo(url, { psl, demoMode });
const reason = (url, demoMode = false) => parse(url, demoMode).reason;

describe('domain: HostInfo', () => {
  test('matches the spec example', () => {
    assert.deepEqual(parse('https://cathaybk-login.com/path'), {
      url: 'https://cathaybk-login.com/path',
      protocol: 'https:',
      port: '',
      hostname: 'cathaybk-login.com',
      unicodeHostname: 'cathaybk-login.com',
      registrableDomain: 'cathaybk-login.com',
      unicodeRegistrableDomain: 'cathaybk-login.com',
      publicSuffix: 'com',
      publicSuffixIsPrivate: false,
      sld: 'cathaybk-login',
      unicodeSld: 'cathaybk-login',
      subdomainLabels: [],
      pathname: '/path',
      username: '',
      isIp: false,
      ipVersion: null,
      hasPunycode: false,
      isDemo: false,
    });
  });

  test('subdomains, multi-label suffixes and private suffixes', () => {
    const bank = parse('https://ebank.www.cathaybk.com.tw/login?x=1#top');
    assert.equal(bank.registrableDomain, 'cathaybk.com.tw');
    assert.equal(bank.publicSuffix, 'com.tw');
    assert.equal(bank.sld, 'cathaybk');
    assert.deepEqual(bank.subdomainLabels, ['ebank', 'www']);
    assert.equal(bank.pathname, '/login');

    const pages = parse('https://a.b.my-shop.github.io/');
    assert.equal(pages.registrableDomain, 'my-shop.github.io');
    assert.equal(pages.publicSuffixIsPrivate, true);
    assert.equal(pages.sld, 'my-shop');
    assert.deepEqual(pages.subdomainLabels, ['a', 'b']);
  });

  test('normalises case, trailing dots, default ports and IPv4 shorthand', () => {
    const info = parse('HTTPS://WWW.CathayBK.com.TW.:443/A');
    assert.equal(info.hostname, 'www.cathaybk.com.tw');
    assert.equal(info.port, '');
    assert.equal(info.url, 'https://www.cathaybk.com.tw./A');
    assert.equal(parse('http://example.com:8080/').port, '8080');
    assert.equal(parse('http://0x8.8.8.8/').hostname, '8.8.8.8');
  });

  test('IDN hosts keep ASCII and Unicode forms', () => {
    const info = parse('https://www.\u0430pple.com/');
    assert.equal(info.hostname, 'www.xn--pple-43d.com');
    assert.equal(info.unicodeHostname, 'www.\u0430pple.com');
    assert.equal(info.sld, 'xn--pple-43d');
    assert.equal(info.unicodeSld, '\u0430pple');
    assert.equal(info.hasPunycode, true);

    const tw = parse('https://例子.台灣/');
    assert.equal(tw.registrableDomain, 'xn--fsqu00a.xn--kpry57d');
    assert.equal(tw.unicodeRegistrableDomain, '例子.台灣');
    assert.equal(tw.publicSuffix, 'xn--kpry57d');
  });

  test('userinfo is reported (user@host trick)', () => {
    const info = parse('https://www.cathaybk.com.tw@evil.example.com/');
    assert.equal(info.hostname, 'evil.example.com');
    assert.equal(info.username, 'www.cathaybk.com.tw');
    assert.equal(parse('https://:secret@evil.example.com/').username, ':secret');
    assert.equal(parse('https://a:b@evil.example.com/').username, 'a');
  });

  test('public IP hosts are analysed without a registrable domain', () => {
    const v4 = parse('http://8.8.8.8:8080/login');
    assert.equal(v4.isIp, true);
    assert.equal(v4.ipVersion, 4);
    assert.equal(v4.registrableDomain, null);
    assert.equal(v4.port, '8080');
    const v6 = parse('http://[2606:4700:4700::1111]/');
    assert.equal(v6.isIp, true);
    assert.equal(v6.ipVersion, 6);
    assert.equal(v6.hostname, '[2606:4700:4700::1111]');
  });
});

describe('domain: skip rules', () => {
  test('invalid_url', () => {
    for (const url of ['', 'not a url', 'https://', 'http://a..b.com/', `https://${'a'.repeat(64)}.com/`, `https://${'abcdefghi.'.repeat(26)}com/`, null, 42, {}]) {
      assert.equal(reason(url), 'invalid_url', String(url));
    }
  });

  test('not_http', () => {
    for (const url of ['ftp://example.com/', 'chrome://settings', 'file:///etc/passwd', 'javascript:alert(1)', 'data:text/html,hi', 'chrome-extension://abc/x.html', 'about:blank']) {
      assert.equal(reason(url), 'not_http', url);
    }
  });

  test('local_or_private', () => {
    const urls = [
      'http://localhost:3000/',
      'http://cathaybk-login.com.localhost/',
      'http://intranet/',
      'http://printer.local/',
      'http://nas.lan/',
      'http://router.home.arpa/',
      'http://app.internal/',
      'http://127.0.0.1/',
      'http://10.0.0.8/',
      'http://172.16.5.4/',
      'http://192.168.1.1/',
      'http://169.254.169.254/latest/meta-data',
      'http://100.64.0.1/',
      'http://0.0.0.0/',
      'http://0x7f.1/',
      'http://[::1]/',
      'http://[fe80::1]/',
      'http://[fd00::1]/',
      'http://[::ffff:192.168.0.1]/',
      'http://[::ffff:127.0.0.1]/',
    ];
    for (const url of urls) assert.equal(reason(url), 'local_or_private', url);
  });

  test('no_registrable_domain for bare ICANN suffixes', () => {
    for (const url of ['https://com.tw/', 'https://co.uk/']) {
      assert.equal(reason(url), 'no_registrable_domain', url);
    }
  });

  test('hosts that are themselves PRIVATE suffixes are analysed as their own site', () => {
    const info = parseHostInfo('https://github.io/login', { psl });
    assert.equal(info.skip, undefined);
    assert.equal(info.registrableDomain, 'github.io');
    assert.equal(info.publicSuffixIsPrivate, true);
  });

  test('requires the PSL rules', () => {
    assert.throws(() => parseHostInfo('https://example.com/', {}), TypeError);
  });
});

describe('domain: demo mode', () => {
  test('strips ".localhost" and the port, and rewrites the URL', () => {
    const info = parse('http://cathaybk-login.com.localhost:8080/x?y#z', true);
    assert.equal(info.hostname, 'cathaybk-login.com');
    assert.equal(info.registrableDomain, 'cathaybk-login.com');
    assert.equal(info.port, '');
    assert.equal(info.url, 'http://cathaybk-login.com/x?y#z');
    assert.equal(info.isDemo, true);
  });

  test('keeps the remaining subdomains', () => {
    const info = parse('http://www.cathaybk.com.tw.secure-login.xyz.localhost:8080/', true);
    assert.equal(info.registrableDomain, 'secure-login.xyz');
    assert.deepEqual(info.subdomainLabels, ['www', 'cathaybk', 'com', 'tw']);
  });

  test('single-label remainders and plain localhost are still skipped', () => {
    assert.equal(reason('http://demo.localhost:8080/', true), 'local_or_private');
    assert.equal(reason('http://localhost:8080/', true), 'local_or_private');
    assert.equal(reason('http://127.0.0.1.localhost/', true), 'local_or_private');
  });

  test('ordinary hosts are unaffected', () => {
    assert.equal(parse('https://example.com/', true).isDemo, false);
  });
});

describe('domain: IP helpers', () => {
  test('isIPv4 accepts canonical dotted quads only', () => {
    for (const ip of ['1.2.3.4', '255.255.255.255', '0.0.0.0']) assert.equal(isIPv4(ip), true, ip);
    for (const ip of ['1.2.3', '256.1.1.1', '01.2.3.4', '1.2.3.4.5', 'a.b.c.d', '', null]) assert.equal(isIPv4(ip), false, String(ip));
  });

  test('isIPv6 handles brackets, compression and embedded IPv4', () => {
    for (const ip of ['::1', '[::1]', '2001:db8::1', '::ffff:1.2.3.4', '1:2:3:4:5:6:7:8', '[fe80::1]']) assert.equal(isIPv6(ip), true, ip);
    for (const ip of [':::', '1::2::3', '1:2:3:4:5:6:7:8:9', '12345::', 'g::1', '[::1', '', null]) assert.equal(isIPv6(ip), false, String(ip));
  });

  test('isPrivateHost', () => {
    for (const host of ['localhost', 'a.localhost', '10.1.2.3', '192.168.0.1', '[::1]', '::1', 'fc00::1', 'intranet', '', '2001:db8::1']) {
      assert.equal(isPrivateHost(host), true, host);
    }
    for (const host of ['example.com', '8.8.8.8', '2606:4700::1111', '[2001:4860:4860::8888]']) {
      assert.equal(isPrivateHost(host), false, host);
    }
  });
});
