/**
 * Checks of the mock pages in demo/sites/:
 * - the classroom rules: visible footer, no form target (except the benign checkout,
 *   which posts to itself on purpose), no external resources, no inline code or styles,
 *   no images or logos, Traditional Chinese, no e-mail addresses;
 * - the behaviour of the shared demo.js and of the portal's port fix-up;
 * - that each page demonstrates what demo/sites/hosts.json claims, using the
 *   extension's real collector and engine in demo mode (tests/e2e/lib/offline-verdicts.mjs),
 *   including the URL-only level of every real scam link of the hover demo (page L).
 */
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';

import { JSDOM } from 'jsdom';

import { loadHostMap } from '../../demo/lib/host-map.mjs';
import { FIXED_NOW, ROOT, demoVerdict, describeFindings, loadEngine } from './lib/offline-verdicts.mjs';

const hostMap = loadHostMap();
const SITES_DIR = path.join(ROOT, 'demo', 'sites');
const FOOTER = 'ScamSense 課堂示範用模擬網頁：表單不會送出任何資料';
const SIMPLIFIED = /[们这网络软数视频设报应发现为关实时检测风险骗诈访问页账验]/u;
const AWARENESS_TERMS = JSON.parse(readFileSync(path.join(ROOT, 'extension/data/lexicon.json'), 'utf8')).awarenessTerms;

const pageDirs = readdirSync(SITES_DIR, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && entry.name !== '_shared')
  .map((entry) => entry.name);

const source = (dir) => readFileSync(path.join(SITES_DIR, dir, 'index.html'), 'utf8');
const parse = (dir) => new JSDOM(source(dir)).window.document;
const isLocalReference = (value) => value.startsWith('/') && !value.startsWith('//');

describe('demo pages follow the classroom rules', () => {
  test('every site directory is in hosts.json and every hosts.json site exists', () => {
    const used = new Set([hostMap.portal.site, ...hostMap.sites.map((site) => site.site)]);
    assert.deepEqual([...used].sort(), [...pageDirs].sort());
  });

  for (const dir of pageDirs) {
    test(`${dir}: footer, shared assets, language, no inline code`, () => {
      const document = parse(dir);
      assert.equal(document.documentElement.lang, 'zh-Hant-TW');
      const footer = document.querySelector('footer.demo-footer');
      assert.ok(footer, 'fixed demo footer is missing');
      assert.equal(footer.textContent.trim(), FOOTER);
      for (const term of AWARENESS_TERMS) assert.ok(!FOOTER.includes(term), `footer contains awareness term ${term}`);
      assert.ok(document.querySelector('script[src="/_shared/demo.js"]'), 'shared demo.js is missing');
      assert.ok(document.querySelector('link[rel="stylesheet"][href="/_shared/demo.css"]'), 'shared demo.css is missing');
      for (const script of document.querySelectorAll('script')) {
        assert.ok(script.getAttribute('src'), 'inline <script> is not allowed (CSP script-src self)');
        assert.equal(script.textContent.trim(), '');
      }
      assert.equal(document.querySelectorAll('style').length, 0, '<style> is not allowed (CSP style-src self)');
      for (const element of document.querySelectorAll('*')) {
        for (const attribute of element.getAttributeNames()) {
          assert.ok(attribute !== 'style' && !attribute.startsWith('on'), `<${element.localName} ${attribute}> is not allowed`);
        }
      }
    });

    test(`${dir}: no external resources, images or real contact data`, () => {
      const document = parse(dir);
      assert.equal(document.querySelectorAll('img, picture, svg, iframe, frame, object, embed, video, audio, base').length, 0);
      for (const element of document.querySelectorAll('[src], link[href]')) {
        const value = element.getAttribute('src') ?? element.getAttribute('href');
        assert.ok(isLocalReference(value), `<${element.localName}> loads ${value}`);
      }
      for (const anchor of document.querySelectorAll('a[href]')) {
        const href = anchor.getAttribute('href');
        if (isLocalReference(href)) continue;
        // Mock "LINE group" links of the investment page and the portal's own links are the only exceptions.
        const portalLink = dir === hostMap.portal.site && /^http:\/\/[a-z0-9.-]+\.localhost:8787\/$/.test(href);
        assert.ok(portalLink || anchor.hasAttribute('data-demo-external'), `external link without data-demo-external: ${href}`);
      }
      const text = source(dir); // raw file, so comments are checked too
      assert.doesNotMatch(text, /[\w.+-]+@[\w-]+\.[\w.]+/, 'no e-mail addresses');
      assert.doesNotMatch(text, SIMPLIFIED, 'simplified Chinese characters');
    });

    test(`${dir}: forms never send data anywhere`, () => {
      const document = parse(dir);
      for (const form of document.querySelectorAll('form')) {
        if (dir === 'shop-checkout') {
          // Same-site target on purpose (exercises the cross-domain-form rule); demo.js and
          // the CSP form-action 'none' still stop the submission.
          assert.equal(form.getAttribute('action'), '/checkout/');
        } else {
          assert.equal(form.hasAttribute('action'), false, 'demo forms have no action');
        }
        assert.ok(!form.hasAttribute('target'));
        for (const button of form.querySelectorAll('[formaction]')) assert.fail(`formaction="${button.getAttribute('formaction')}"`);
      }
    });
  }
});

describe('shared demo.js', () => {
  const script = readFileSync(path.join(SITES_DIR, '_shared', 'demo.js'), 'utf8');

  function load(html) {
    const dom = new JSDOM(html, { url: 'http://demo-test.localhost:8787/', runScripts: 'outside-only' });
    dom.window.eval(script);
    return dom;
  }

  test('a submit is cancelled and the notice is shown', () => {
    const dom = load('<form><input name="otp"><button type="submit">送出</button></form>');
    const { document, Event } = dom.window;
    const form = document.querySelector('form');
    const event = new Event('submit', { bubbles: true, cancelable: true });
    form.dispatchEvent(event);
    assert.equal(event.defaultPrevented, true);
    assert.equal(form.querySelector('.demo-notice').textContent, '（示範頁：資料未送出）');
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    assert.equal(form.querySelectorAll('.demo-notice').length, 1, 'notice is reused, not duplicated');
    dom.window.close();
  });

  test('external mock links never navigate', () => {
    const dom = load('<main><a data-demo-external href="https://line.me/R/ti/g/demo">加入群組</a></main>');
    const { document, MouseEvent } = dom.window;
    const event = new MouseEvent('click', { bubbles: true, cancelable: true });
    document.querySelector('a').dispatchEvent(event);
    assert.equal(event.defaultPrevented, true);
    assert.equal(document.querySelector('.demo-notice').textContent, '（示範頁：不會開啟外部連結）');
    dom.window.close();
  });

  test('external links cannot be opened by middle click, the context menu or dragging', () => {
    const dom = load('<main><article><a data-demo-external href="https://newebpay2.online/"><span>連結</span></a></article><a href="/">站內</a></main>');
    const { document, MouseEvent, Event } = dom.window;
    for (const type of ['auxclick', 'contextmenu', 'dragstart']) {
      const event = type === 'dragstart' ? new Event(type, { bubbles: true, cancelable: true }) : new MouseEvent(type, { bubbles: true, cancelable: true, button: 1 });
      document.querySelector('span').dispatchEvent(event);
      assert.equal(event.defaultPrevented, true, type);
    }
    assert.ok(document.querySelector('article > .demo-notice'), 'notice shown next to the message');
    const local = new MouseEvent('click', { bubbles: true, cancelable: true });
    document.querySelector('a[href="/"]').dispatchEvent(local);
    assert.equal(local.defaultPrevented, false, 'same-site links still work');
    dom.window.close();
  });

  test('countdowns render as HH:MM:SS and invalid values are ignored', () => {
    const dom = load('<span id="a" data-demo-countdown="5400">x</span><span id="b" data-demo-countdown="abc">keep</span>');
    const { document } = dom.window;
    assert.equal(document.getElementById('a').textContent, '01:30:00');
    assert.equal(document.getElementById('b').textContent, 'keep');
    dom.window.close();
  });

  test('the portal points its links at the port it is served on', () => {
    const portalScript = readFileSync(path.join(SITES_DIR, 'portal', 'portal.js'), 'utf8');
    const dom = new JSDOM(readFileSync(path.join(SITES_DIR, 'portal', 'index.html'), 'utf8'), { url: 'http://demo.localhost:9123/', runScripts: 'outside-only' });
    dom.window.eval(portalScript);
    const links = [...dom.window.document.querySelectorAll('a[data-demo-host]')];
    assert.equal(links.length, hostMap.sites.length);
    for (const link of links) assert.equal(link.getAttribute('href'), `http://${link.getAttribute('data-demo-host')}:9123/`);
    dom.window.close();
  });
});

describe('each demo page demonstrates what hosts.json claims (real collector + engine, demo mode)', () => {
  const ids = (verdict) => new Set([...verdict.findings, ...verdict.positives].map((finding) => finding.id));

  for (const site of hostMap.sites) {
    test(`${site.code} ${site.host} -> ${site.expectedLevel}`, () => {
      const local = demoVerdict(site);
      if (site.blocklisted) {
        // Content alone (before the 165 list is synced) ...
        assert.ok(site.heuristicLevels.includes(local.level), `content-only level ${local.level} (${local.score}): ${describeFindings(local)}`);
        // ... and the URL check in onBeforeNavigate once the hashed list contains the domain.
        const listed = demoVerdict(site, { withSignals: false, localBlocklist: { listed: true, sources: ['165_local'] } });
        assert.equal(listed.level, site.expectedLevel, describeFindings(listed));
        for (const id of site.expectedFindings) assert.ok(ids(listed).has(id), `missing ${id}: ${describeFindings(listed)}`);
        return;
      }
      const detail = `${local.level} ${local.score}: ${describeFindings(local)}`;
      assert.ok(site.allowedLevels.includes(local.level), `level outside allowedLevels: ${detail}`);
      assert.equal(local.level, site.expectedLevel, `update expectedLevel in hosts.json and docs/demo-guide.md: ${detail}`);
      for (const id of site.expectedFindings) assert.ok(ids(local).has(id), `missing finding ${id}: ${detail}`);
      if (site.kind === 'benign') assert.ok(['safe', 'low'].includes(local.level), 'a benign control must never warn');
    });
  }

  for (const site of hostMap.sites.filter((entry) => entry.hoverLinks.length > 0)) {
    test(`${site.code}: the page carries exactly the hover links of hosts.json, and clicks on them are blocked`, () => {
      const document = parse(site.site);
      const links = [...document.querySelectorAll('a[data-hover-check]')];
      assert.deepEqual(links.map((link) => link.getAttribute('href')).sort(), site.hoverLinks.map((link) => link.href).sort());
      for (const link of links) assert.ok(link.hasAttribute('data-demo-external'), `${link.getAttribute('href')} must be click-blocked by demo.js`);
      assert.ok(site.hoverLinks.some((link) => link.expectedLevel === 'high'), 'at least one high-risk link');
      assert.ok(site.hoverLinks.some((link) => link.expectedLevel === 'safe'), 'at least one official control link');
    });

    for (const link of site.hoverLinks) {
      test(`${site.code}: hovering ${link.href} -> ${link.expectedLevel} (URL only, real engine)`, () => {
        const verdict = loadEngine().analyze({ url: link.href, context: { sensitivity: 'balanced', now: FIXED_NOW } });
        assert.equal(verdict.level, link.expectedLevel, `${verdict.score}: ${describeFindings(verdict)}`);
      });
    }
  }

  test('the scam pages are recognisable from the URL alone only where the domain itself is suspicious', () => {
    const urlOnly = Object.fromEntries(hostMap.sites.map((site) => [site.code, demoVerdict(site, { withSignals: false })]));
    // The homoglyph domain is high-risk before any content is read.
    assert.equal(urlOnly.F.level, 'high', describeFindings(urlOnly.F));
    // The investment domain looks harmless: its MEDIUM verdict comes from the page content only.
    assert.equal(urlOnly.D.level, 'safe', describeFindings(urlOnly.D));
    // The official domain is recognised as official.
    assert.ok(ids(urlOnly.J).has('official_domain'));
  });
});
