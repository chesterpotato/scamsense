/**
 * Content-script tests in jsdom: the page-signal collector (design spec §2.4) against
 * fixture pages and hostile documents, the in-page banner (closed shadow root, zh-TW,
 * accessible buttons, link tooltip) and the content-script controller (messages, banner,
 * re-sends, SPA rescans, link warnings on hover).
 *
 * The classic scripts are run inside each jsdom window with vm.Script, exactly as they
 * are injected by Chrome (no bundling, no module system).
 *
 * Run: node --test tests/unit/collector.test.mjs
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, describe, test } from 'node:test';
import vm from 'node:vm';

import { JSDOM } from 'jsdom';

import { sanitizeSignals } from '../../extension/src/background/signals.js';

const ROOT = new URL('../../', import.meta.url);
const read = (path) => readFileSync(new URL(path, ROOT), 'utf8');
const SCRIPTS = {
  collector: new vm.Script(read('extension/src/content/collector.js'), { filename: 'collector.js' }),
  banner: new vm.Script(read('extension/src/content/banner.js'), { filename: 'banner.js' }),
  content: new vm.Script(read('extension/src/content/content.js'), { filename: 'content.js' }),
};
const fixture = (name) => read(`tests/fixtures/pages/${name}`);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const windows = [];
// Closing the windows stops their timers (e.g. the bubble's 15 s auto-hide).
after(() => {
  for (const window of windows) window.close();
});

/**
 * Loads `html` into a jsdom window (page scripts are NOT executed) and runs the given
 * extension content scripts in it.
 */
function load(html, { url = 'https://page.example/', scripts = ['collector'], before } = {}) {
  const dom = new JSDOM(html, { url, runScripts: 'outside-only', pretendToBeVisual: true });
  windows.push(dom.window);
  before?.(dom.window);
  for (const name of scripts) SCRIPTS[name].runInContext(dom.getInternalVMContext());
  return dom;
}

// Results are copied into this realm (jsdom objects have other prototypes) for deepEqual.
const json = (value) => JSON.parse(JSON.stringify(value));
const collect = (dom, options) => json(dom.window.ScamSenseCollector.collectPageSignals(dom.window.document, dom.window, options));

/** Every string in the signals respects the caps of spec §2.4. */
function assertWithinLimits(signals) {
  assert.ok(signals.url.length <= 2048);
  assert.ok(signals.title.length <= 300);
  for (const value of Object.values(signals.meta)) assert.ok(value === null || value.length <= 300);
  assert.ok(signals.headings.length <= 20 && signals.headings.every((text) => text.length <= 150));
  assert.ok(signals.logos.length <= 10 && signals.logos.every((text) => text.length <= 150));
  assert.ok(signals.text.length <= 20000);
  assert.ok(signals.forms.length <= 50);
  assert.ok(signals.inputs.length <= 200);
  for (const input of signals.inputs) {
    for (const key of ['name', 'id', 'placeholder', 'autocomplete', 'ariaLabel']) assert.ok(input[key].length <= 100, key);
    assert.ok(input.label.length <= 80);
    assert.ok(input.inputMode.length <= 20);
    assert.ok(input.maxLength === null || Number.isSafeInteger(input.maxLength));
  }
  assert.ok(Object.keys(signals.links.hosts).length <= 30);
  assert.ok(Object.keys(signals.links.hosts).every((host) => host.length <= 253));
  assert.ok(signals.resources.favicons.length <= 5);
  assert.ok(Object.keys(signals.resources.imageHosts).length <= 20);
  assert.ok(Object.keys(signals.resources.scriptHosts).length <= 20);
  assert.ok(Object.keys(signals.resources.styleHosts).length <= 10);
  assert.ok(Object.keys(signals.iframes.hosts).length <= 10);
}

describe('collector: fixture pages', () => {
  test('fake bank login page', () => {
    const url = 'https://cathaybk-login.example/login?session=1';
    const signals = collect(load(fixture('fake-bank-login.html'), { url }));
    assert.equal(signals.v, 1);
    assert.equal(signals.url, url);
    assert.equal(signals.title, '國泰世華銀行 | 網路銀行 帳戶安全驗證');
    assert.deepEqual(signals.meta, {
      ogSiteName: '國泰世華銀行',
      ogTitle: 'MyB2B 網路銀行登入',
      applicationName: 'Cathay United Bank',
      description: '您的帳戶異常，請立即登入驗證身分，以免帳戶遭到凍結。',
      refresh: null,
    });
    assert.deepEqual(signals.headings, ['網路銀行登入', '帳戶安全驗證']);
    assert.deepEqual(signals.logos, ['國泰世華銀行 Logo']);
    assert.match(signals.text, /系統偵測到您的帳戶有異常登入/);
    assert.match(signals.text, /身分證字號 使用者代號 網銀密碼 簡訊驗證碼 登入/);
    for (const hidden of ['script-secret-text', 'secret-style-text', 'noscript-secret-text', 'template-secret-text', 'svg-secret-text', 'hidden-attribute-text', 'display-none-text']) {
      assert.equal(signals.text.includes(hidden), false, hidden);
    }
    assert.deepEqual(signals.forms, [{ action: 'https://collect.phish-backend.example/api/verify.php', method: 'post', inputCount: 5 }]);

    const byName = Object.fromEntries(signals.inputs.map((input) => [input.name, input]));
    assert.deepEqual(byName.pwd, { form: 0, tag: 'input', type: 'password', name: 'pwd', id: '', placeholder: '', autocomplete: '', ariaLabel: '', label: '網銀密碼', maxLength: 16, inputMode: '', visible: true });
    assert.equal(byName.custId.label, '身分證字號');
    assert.equal(byName.custId.placeholder, '請輸入身分證字號');
    assert.equal(byName.smsCode.label, '簡訊驗證碼', 'aria-labelledby');
    assert.equal(byName.smsCode.inputMode, 'numeric');
    assert.equal(byName.campaign.visible, false);
    assert.equal(byName.campaign.label, '');

    assert.equal(signals.links.total, 6);
    assert.equal(signals.links.nullCount, 3);
    assert.deepEqual(signals.links.contact, { line: 1, telegram: 0, whatsapp: 0 });
    assert.equal(signals.links.hosts['www.cathaybk.com.tw'], 1);
    assert.deepEqual(signals.resources.favicons, ['https://cathaybk-login.example/favicon.ico', 'https://cdn.phish-assets.example/cathay/fav.png']);
    assert.deepEqual(signals.resources.scriptHosts, { 'cdn.phish-assets.example': 1 });
    assert.deepEqual(signals.resources.styleHosts, { 'cdn.phish-assets.example': 1 });
    assert.equal(signals.stats.truncated, false);
    assert.equal(signals.stats.textLength, signals.text.length);
  });

  test('card payment form: base URL, card / CVV / OTP fields and label heuristics', () => {
    const signals = collect(load(fixture('card-form.html'), { url: 'https://parcel-fee.example/pay' }));
    assert.deepEqual(signals.forms, [
      { action: 'https://pay.parcel-fee.example/checkout/submit', method: 'post', inputCount: 7 },
      { action: '', method: 'get', inputCount: 1 },
    ]);
    const byName = Object.fromEntries(signals.inputs.map((input) => [input.name, input]));
    assert.equal(byName.cardNo.autocomplete, 'cc-number');
    assert.equal(byName.cardNo.maxLength, 19);
    assert.equal(byName.cardNo.label, '信用卡卡號', 'wrapping <label>');
    assert.equal(byName.cvv.type, 'password');
    assert.equal(byName.cvv.label, '背面末三碼', '<label for>');
    assert.equal(byName.exp.label, '有效期限', 'text just before the field');
    assert.equal(byName.otp.autocomplete, 'one-time-code');
    assert.equal(byName.otp.label, '', 'text of another field is not this field\'s label');
    assert.equal(byName.installments.tag, 'select');
    assert.equal(byName.installments.label, '');
    assert.equal(byName.note.tag, 'textarea');
    assert.equal(byName.search.form, 1);
    assert.equal(byName.search.ariaLabel, '搜尋');
    assert.equal(byName.orphan.form, -1);
    assert.deepEqual(signals.logos, ['宅配通 標誌'], 'data: URLs are not used as names');
    assert.deepEqual(signals.iframes, { count: 1, hosts: { 'tracker.ads.example': 1 } });
  });

  test('LINE investment-group page: contact links, APK downloads and meta refresh', () => {
    const signals = collect(load(fixture('line-investment.html'), { url: 'https://stock-vip.example/' }));
    assert.equal(signals.meta.refresh, '30; url=https://lin.ee/AbCdEf');
    assert.deepEqual(signals.headings, ['加入 LINE 群組，每天免費領取飆股', '保證獲利 月報酬 30% 穩賺不賠']);
    assert.match(signals.text, /今日僅剩 3 個名額！股市名師親自帶單/);
    assert.deepEqual(signals.links.contact, { line: 4, telegram: 1, whatsapp: 1 });
    assert.equal(signals.links.apk, 2);
    assert.equal(signals.links.nullCount, 1);
    assert.equal(signals.links.total, 9);
    assert.equal(signals.links.hosts['dl.invest-app.example'], 2);
    assert.deepEqual(signals.logos, ['logo-gold.png']);
    assert.deepEqual(signals.inputs, []);
  });

  test('benign article: no sensitive fields and no contact links', () => {
    const signals = collect(load(fixture('benign.html'), { url: 'https://blog.example.org/tainan' }));
    assert.equal(signals.title, '週末台南小吃散步地圖');
    assert.deepEqual(signals.inputs.map((input) => [input.type, input.label]), [['search', '搜尋文章']]);
    assert.deepEqual(signals.links.contact, { line: 0, telegram: 0, whatsapp: 0 });
    assert.equal(signals.links.apk, 0);
    assert.equal(signals.links.hosts['zh.wikipedia.org'], 1);
    assert.equal(signals.stats.truncated, false);
  });

  test('the output passes the service worker\'s sanitizer unchanged and is fast', () => {
    for (const name of ['fake-bank-login.html', 'card-form.html', 'line-investment.html', 'benign.html']) {
      const dom = load(fixture(name), { url: 'https://fixture.example/page' });
      const started = performance.now();
      const signals = collect(dom);
      assert.ok(performance.now() - started < 50, `${name} collected in < 50 ms`);
      assertWithinLimits(signals);
      assert.deepEqual(sanitizeSignals(signals), signals, name);
    }
  });
});

describe('collector: hostile and huge pages', () => {
  test('huge pages are truncated to the caps', () => {
    const paragraphs = Array.from({ length: 20000 }, (_, i) => `<p>第 ${i} 段 lorem ipsum dolor sit amet</p>`).join('');
    const dom = load(`<title>big</title><body>${paragraphs}</body>`);
    const started = performance.now();
    const signals = collect(dom);
    const elapsed = performance.now() - started;
    assert.equal(signals.text.length, 20000);
    assert.equal(signals.stats.textLength, 20000);
    assert.equal(signals.stats.truncated, true);
    assert.ok(JSON.stringify(signals).length < 100_000);
    assert.ok(elapsed < 1500, `took ${elapsed} ms`);
  });

  test('10,000 inputs and forms are capped and bounded in time', () => {
    const fields = Array.from({ length: 10000 }, (_, i) => `<form action="/a${i}"><label>欄位 ${i}<input name="f${i}" type="${i % 2 ? 'password' : 'text'}"></label></form>`).join('');
    const dom = load(`<body>${fields}</body>`);
    const started = performance.now();
    const signals = collect(dom);
    const elapsed = performance.now() - started;
    assert.equal(signals.inputs.length, 200);
    assert.equal(signals.forms.length, 50);
    assert.equal(signals.stats.truncated, true);
    assert.equal(signals.inputs[1].type, 'password');
    assert.equal(signals.inputs[1].form, 1);
    assert.ok(JSON.stringify(signals).length < 200_000);
    assert.ok(elapsed < 2000, `took ${elapsed} ms`);
    assertWithinLimits(signals);
  });

  test('extremely long attributes, titles and URLs are truncated', () => {
    const big = 'A'.repeat(1_000_000);
    const dom = load(`<title>${'T'.repeat(100_000)}</title><meta name="description" content="${big}">
      <h1>${'H'.repeat(50_000)}</h1>
      <form action="https://x.example/${big}"><input name="${big}" placeholder="${big}" aria-label="${big}" autocomplete="${big}"
      inputmode="${big}" maxlength="99999999999999999999" id="${big}"></form>
      <img alt="logo ${big}" src="${big}"><a href="https://${'a'.repeat(300)}.example/">x</a><a href="${big}">y</a>
      <link rel="icon" href="https://x.example/${big}">`);
    const started = performance.now();
    const signals = collect(dom);
    assert.ok(performance.now() - started < 1000);
    assertWithinLimits(signals);
    assert.equal(signals.title.length, 300);
    assert.equal(signals.inputs[0].maxLength, null);
    assert.equal(signals.forms[0].action.length, 2048, 'padded URLs still reveal their host');
    assert.ok(signals.forms[0].action.startsWith('https://x.example/AAAA'));
    assert.deepEqual(signals.links.hosts, { 'page.example': 1 }, 'over-long host names are ignored');
    assert.equal(signals.stats.truncated, true);
    assert.ok(JSON.stringify(signals).length < 40_000, "about 5 MB of input yields a message of a few dozen KB");
  });

  test('DOM clobbering cannot redirect or break the extraction', () => {
    const dom = load(`<html><head><title>Real title</title></head><body>
      <img name="querySelectorAll"><img name="createTreeWalker"><img name="title"><img name="body"><img name="documentElement">
      <img name="getElementById"><img name="baseURI"><form name="location"></form>
      <form id="f" action="https://real-action.example/post" method="post"><input name="action"><input name="method">
      <input name="getAttribute"><input name="elements"><input name="id"><input name="querySelectorAll"><input name="localName">
      <input name="nodeType"><input name="parentNode"></form><p>visible text</p></body></html>`, { url: 'https://clobber.example/' });
    const signals = collect(dom);
    assert.equal(signals.url, 'https://clobber.example/');
    assert.equal(signals.title, 'Real title');
    assert.deepEqual(signals.forms[1], { action: 'https://real-action.example/post', method: 'post', inputCount: 9 });
    assert.equal(signals.inputs.length, 9);
    assert.equal(signals.text, 'visible text');
    assert.equal(signals.stats.truncated, false);
  });

  test('deeply nested markup and many tiny text nodes do not blow up', () => {
    const deep = load(`<body>${'<div>'.repeat(3000)}deep text${'</div>'.repeat(3000)}</body>`);
    assert.equal(collect(deep).text, 'deep text');
    const tiny = load(`<body><div>${'<b>x</b>'.repeat(60_000)}</div></body>`);
    const signals = collect(tiny);
    assert.equal(signals.text.length, 20000);
    assert.equal(signals.stats.truncated, true);
  });

  test('never throws: odd documents and failing sections give partial data', () => {
    const { collectPageSignals } = load('<p>x</p>').window.ScamSenseCollector;
    for (const args of [[], [null], [{}], [{}, {}], ['not a document', 42]]) {
      const signals = collectPageSignals(...args);
      assert.equal(signals.v, 1);
      assert.equal(signals.stats.truncated, true);
    }

    const xml = load('<p>x</p>').window.document.implementation.createDocument(null, 'svg', null);
    assert.equal(collectPageSignals(xml, load('<p>x</p>').window).v, 1);

    const dom = load('<title>t</title><h1>標題</h1>', { url: 'https://partial.example/' });
    const hostileWindow = new Proxy(dom.window, {
      get(target, property) {
        if (property === 'location') throw new Error('blocked');
        return Reflect.get(target, property);
      },
    });
    const partial = json(collectPageSignals(dom.window.document, hostileWindow));
    assert.equal(partial.url, '');
    assert.equal(partial.title, 't');
    assert.deepEqual(partial.headings, ['標題']);
    assert.equal(partial.stats.truncated, true);
  });

  test('defines only ScamSenseCollector (frozen) and accepts an injected clock', () => {
    const dom = new JSDOM('<p>x</p>', { runScripts: 'outside-only' });
    const before = new Set(Object.getOwnPropertyNames(dom.window));
    SCRIPTS.collector.runInContext(dom.getInternalVMContext());
    const added = Object.getOwnPropertyNames(dom.window).filter((name) => !before.has(name));
    assert.deepEqual(added, ['ScamSenseCollector']);
    assert.ok(Object.isFrozen(dom.window.ScamSenseCollector));
    let tick = 0;
    const signals = collect(dom, { now: () => (tick++ === 0 ? 100 : 112.34) });
    assert.equal(signals.stats.collectMs, 12.3);
  });
});

describe('banner: closed shadow root, zh-TW, accessible', () => {
  const view = {
    title: 'ScamSense 提醒：這個網站可能是詐騙網站',
    summary: '中風險・風險分數 45／100・suspicious-shop.top',
    reasons: [
      { title: '使用常被濫用的頂級網域', detail: '.top 網域常被用於詐騙網站。' },
      { title: '<img src=x onerror="globalThis.pwned=1">', detail: '<script>globalThis.pwned=1</script>' },
    ],
  };

  function setup(html = '<body><p>page</p></body>') {
    const dom = load(html, { scripts: ['banner'] });
    const banner = dom.window.ScamSenseBanner.create(dom.window.document, dom.window);
    return { dom, banner, document: dom.window.document };
  }

  test('renders in a closed shadow root on a pinned host element', () => {
    const { banner, document } = setup();
    assert.equal(banner.show(view), true);
    const host = document.querySelector('scamsense-banner');
    assert.equal(host.parentNode, document.documentElement);
    assert.equal(host.shadowRoot, null, 'page scripts cannot reach the shadow root');
    assert.equal(banner.shadowRoot.mode, 'closed');
    assert.equal(host.style.getPropertyValue('position'), 'fixed');
    assert.equal(host.style.getPropertyPriority('position'), 'important');
    assert.equal(host.style.getPropertyValue('z-index'), '2147483647');
    assert.equal(host.style.getPropertyValue('pointer-events'), 'none');
    assert.equal(document.querySelectorAll('style').length, 0, 'styles use CSSOM, not page-visible <style> elements');
    assert.equal(banner.isShown(), true);
  });

  test('shows the reasons on demand, as text only', () => {
    const { banner, dom } = setup();
    banner.show(view);
    const root = banner.shadowRoot;
    const alert = root.querySelector('[role="alert"]');
    assert.ok(alert);
    assert.match(alert.textContent, /這個網站可能是詐騙網站/);
    assert.match(alert.textContent, /風險分數 45／100/);
    const buttons = [...root.querySelectorAll('button')].map((button) => button.textContent);
    assert.deepEqual(buttons, ['查看原因', '回報誤判', '關閉']);
    assert.ok([...root.querySelectorAll('button')].every((button) => button.type === 'button'));

    const reasons = root.getElementById('scamsense-reasons');
    const toggle = root.querySelector('button[aria-controls="scamsense-reasons"]');
    assert.equal(reasons.hidden, true);
    assert.equal(toggle.getAttribute('aria-expanded'), 'false');
    toggle.click();
    assert.equal(reasons.hidden, false);
    assert.equal(toggle.getAttribute('aria-expanded'), 'true');
    assert.equal(toggle.textContent, '隱藏原因');
    assert.equal(reasons.querySelectorAll('li').length, 2);
    assert.equal(root.querySelectorAll('img, script').length, 0, 'markup in reasons is not parsed');
    assert.match(reasons.textContent, /<img src=x onerror=/);
    assert.equal(dom.window.pwned, undefined);
    assert.equal(root.querySelector('button[aria-label="關閉 ScamSense 提醒"]').textContent, '關閉');
  });

  test('report and close buttons call back and update their state', async () => {
    const { banner, document } = setup();
    let closed = 0;
    let answer = false;
    banner.show(view, { onReport: async () => answer, onClose: () => { closed += 1; } });
    const report = () => [...banner.shadowRoot.querySelectorAll('button')].find((button) => /回報/.test(button.textContent));
    report().click();
    await sleep(0);
    assert.equal(report().textContent, '回報失敗，請稍後再試');
    assert.equal(report().disabled, false);
    answer = true;
    report().click();
    await sleep(0);
    assert.equal(report().textContent, '已回報，謝謝！');
    assert.equal(report().disabled, true);

    [...banner.shadowRoot.querySelectorAll('button')].find((button) => button.textContent === '關閉').click();
    assert.equal(closed, 1);
    assert.equal(banner.isShown(), false);
    assert.equal(document.querySelector('scamsense-banner'), null);
  });

  test('the sensitive-field bubble appears once per page and can be re-armed', () => {
    const { banner, document } = setup('<body><input type="password" id="pw"></body>');
    banner.show(view);
    const field = document.getElementById('pw');
    assert.equal(banner.warnField(field), true);
    assert.equal(banner.warnField(field), false, 'only once');
    const bubble = banner.shadowRoot.querySelector('.bubble');
    assert.equal(bubble.getAttribute('role'), 'alert');
    assert.match(bubble.textContent, /請勿在此輸入密碼、信用卡號或簡訊驗證碼/);
    assert.match(bubble.textContent, /165/);
    bubble.querySelector('button').click();
    assert.equal(banner.shadowRoot.querySelector('.bubble'), null);
    banner.reset();
    assert.equal(banner.isShown(), false);
    assert.equal(banner.warnField(field), true, 're-armed after reset');
  });

  test('the link tooltip shows level, reasons and advice as text, and never takes pointer events', () => {
    const { banner, document, dom } = setup('<body><a id="l" href="https://newebpay2.online/">連結</a></body>');
    const tipView = {
      level: 'high',
      title: 'ScamSense 警告：這個連結很可能是詐騙網站',
      summary: '高風險・風險分數 80／100・newebpay2.online',
      reasons: [{ title: '網域與知名品牌官網極為相似', detail: '<img src=x onerror="globalThis.pwned=1">' }],
      advice: '請不要點擊這個連結，也不要輸入任何資料。如有疑慮，請撥打 165 反詐騙專線。',
    };
    assert.equal(banner.showLinkTip(document.getElementById('l'), tipView), true);
    assert.equal(banner.isLinkTipShown(), true);
    const tip = banner.shadowRoot.querySelector('.tip');
    assert.ok(tip.classList.contains('high'));
    assert.equal(tip.getAttribute('role'), 'status');
    assert.match(tip.textContent, /高風險・風險分數 80／100・newebpay2\.online/);
    assert.match(tip.textContent, /網域與知名品牌官網極為相似/);
    assert.match(tip.textContent, /165/);
    assert.equal(tip.querySelectorAll('img, script, button').length, 0, 'text only, nothing to click');
    assert.equal(dom.window.pwned, undefined);
    assert.equal(banner.isShown(), false, 'the page banner is a separate element');

    banner.showLinkTip(document.getElementById('l'), { ...tipView, level: 'medium', reasons: [] });
    assert.equal(banner.shadowRoot.querySelectorAll('.tip').length, 1, 'replaced, not stacked');
    assert.ok(!banner.shadowRoot.querySelector('.tip').classList.contains('high'));
    banner.hideLinkTip();
    assert.equal(banner.isLinkTipShown(), false);
    assert.equal(document.querySelector('scamsense-banner'), null, 'host removed when nothing is shown');
  });

  test('re-attaches when the page removes the host, and degrades without a body', () => {
    const { banner, document } = setup();
    banner.show(view);
    document.querySelector('scamsense-banner').remove();
    assert.equal(banner.show(view), true);
    assert.ok(document.querySelector('scamsense-banner'));

    const dom = load('<p>x</p>', { scripts: ['banner'] });
    const xml = dom.window.document.implementation.createDocument(null, 'svg', null);
    const orphan = dom.window.ScamSenseBanner.create(xml, dom.window);
    assert.equal(orphan.show(view), false);
  });
});

describe('content script controller', () => {
  const MEDIUM = {
    verdict: {
      level: 'medium',
      levelLabel: '中風險',
      score: 45,
      unicodeHostname: 'shop.suspicious-shop.top',
      unicodeRegistrableDomain: 'suspicious-shop.top',
      findings: [{ id: 'suspicious_tld', severity: 'medium', title: '使用常被濫用的頂級網域', detail: '.top 網域常被用於詐騙網站。' }],
    },
    ui: { banner: true, warning: false },
  };

  function fakeRuntime(respond = () => MEDIUM) {
    const sent = [];
    const listeners = [];
    return {
      id: 'extension-id',
      sent,
      listeners,
      sendMessage: async (message) => {
        sent.push(message);
        return respond(message);
      },
      onMessage: { addListener: (listener) => listeners.push(listener) },
    };
  }

  function setup(html, { respond, before } = {}) {
    const dom = load(html, { scripts: ['collector', 'banner', 'content'], url: 'https://shop.suspicious-shop.top/checkout', before });
    const { window } = dom;
    const runtime = fakeRuntime(respond);
    const banner = window.ScamSenseBanner.create(window.document, window);
    const controller = window.ScamSenseContent.createController({
      doc: window.document,
      win: window,
      runtime,
      collector: window.ScamSenseCollector,
      banner,
      timing: { resendDelayMs: 10, rescanDelayMs: 10, linkScanDelayMs: 10 },
    });
    return { dom, window, document: window.document, runtime, banner, controller };
  }

  const PAGE = '<body><form><label>帳號 <input name="user"></label></form></body>';
  const addField = (document, attributes) => {
    const input = document.createElement('input');
    for (const [name, value] of Object.entries(attributes)) input.setAttribute(name, value);
    document.body.append(input);
    return input;
  };

  test('sends the page signals (and nothing else) and shows the banner when asked to', async () => {
    const { runtime, banner, controller, document } = setup(PAGE);
    controller.start();
    await sleep(0);
    assert.equal(runtime.sent.length, 1);
    assert.deepEqual(Object.keys(runtime.sent[0]), ['type', 'signals']);
    assert.equal(runtime.sent[0].type, 'SS_PAGE_SIGNALS');
    assert.equal(runtime.sent[0].signals.v, 1);
    assert.equal(banner.isShown(), true);
    assert.equal(controller.state().bannerActive, true);
    assert.match(banner.shadowRoot.textContent, /中風險・風險分數 45／100・suspicious-shop\.top/);
    assert.ok(document.querySelector('scamsense-banner'));
  });

  test('no banner for low-risk answers, failed messaging or a high verdict being redirected', async () => {
    for (const respond of [
      () => ({ verdict: { ...MEDIUM.verdict, level: 'low' }, ui: { banner: false, warning: false } }),
      () => ({ verdict: { ...MEDIUM.verdict, level: 'high' }, ui: { banner: false, warning: true } }),
      () => ({ skip: 'protection_disabled' }),
      () => undefined,
      () => Promise.reject(new Error('Extension context invalidated.')),
    ]) {
      const { banner, controller } = setup(PAGE, { respond });
      controller.start();
      await sleep(0);
      assert.equal(banner.isShown(), false);
    }
  });

  test('focusing a sensitive field on a flagged page shows the one-time bubble', async () => {
    const { banner, controller, document, window } = setup('<body><input name="user"><input type="password" name="pw"></body>');
    controller.start();
    await sleep(0);
    document.querySelector('input[name="user"]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));
    assert.equal(banner.shadowRoot.querySelector('.bubble'), null, 'plain text field');
    document.querySelector('input[name="pw"]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));
    assert.ok(banner.shadowRoot.querySelector('.bubble'));
  });

  test('re-sends when sensitive fields appear later, at most three times', async () => {
    const { runtime, controller, document } = setup(PAGE, { respond: () => ({ verdict: null, skip: 'x' }) });
    controller.start();
    await sleep(0);
    addField(document, { name: 'nickname' });
    await sleep(40);
    assert.equal(runtime.sent.length, 1, 'non-sensitive fields do not trigger a re-send');

    const sensitive = [{ type: 'password' }, { autocomplete: 'cc-number' }, { name: 'otp_code' }, { placeholder: '請輸入信用卡卡號' }];
    for (const attributes of sensitive) {
      addField(document, attributes);
      await sleep(40);
    }
    assert.equal(runtime.sent.length, 4, 'initial scan + 3 re-sends');
    assert.equal(controller.state().resends, 3);
    assert.equal(controller.state().observing, false);
  });

  test('SPA rescans come only from the extension, and stale answers are ignored', async () => {
    const pending = [];
    const { runtime, controller, banner } = setup(PAGE, {
      respond: () => new Promise((resolve) => pending.push(resolve)),
    });
    controller.start();
    await sleep(0);
    const [listener] = runtime.listeners;
    listener({ type: 'SS_RESCAN' }, { id: 'another-extension' });
    listener({ type: 'SS_RESCAN' }, { id: 'extension-id', tab: { id: 3 }, url: 'https://evil.example/' });
    listener({ type: 'SS_SOMETHING' }, { id: 'extension-id' });
    await sleep(30);
    assert.equal(runtime.sent.length, 1);

    listener({ type: 'SS_RESCAN' }, { id: 'extension-id' });
    await sleep(30);
    assert.equal(runtime.sent.length, 2);
    pending[1]({ verdict: null, skip: 'not_http' });
    await sleep(0);
    pending[0](MEDIUM);
    await sleep(0);
    assert.equal(banner.isShown(), false, 'the answer for the old route arrived late and was dropped');
  });

  test('back/forward cache restores trigger a rescan', async () => {
    const { runtime, controller, window } = setup(PAGE);
    controller.start();
    await sleep(0);
    window.dispatchEvent(new window.PageTransitionEvent('pageshow', { persisted: false }));
    window.dispatchEvent(new window.PageTransitionEvent('pageshow', { persisted: true }));
    await sleep(30);
    assert.equal(runtime.sent.length, 2);
  });

  test('the banner\'s report button sends SS_REPORT for this page', async () => {
    const { runtime, controller, banner } = setup(PAGE, {
      respond: (message) => (message.type === 'SS_REPORT' ? { ok: true, recorded: true } : MEDIUM),
    });
    controller.start();
    await sleep(0);
    [...banner.shadowRoot.querySelectorAll('button')].find((button) => button.textContent === '回報誤判').click();
    await sleep(0);
    assert.deepEqual(json(runtime.sent.at(-1)), { type: 'SS_REPORT', kind: 'false_positive' });
    assert.ok([...banner.shadowRoot.querySelectorAll('button')].some((button) => button.textContent === '已回報，謝謝！'));
  });

  test('waits for prerendered pages to be activated', async () => {
    let prerendering = true;
    const { runtime, controller, document, window } = setup(PAGE, {
      before: (win) => Object.defineProperty(win.Document.prototype, 'prerendering', { configurable: true, get: () => prerendering }),
    });
    controller.start();
    await sleep(0);
    assert.equal(runtime.sent.length, 0);
    prerendering = false;
    document.dispatchEvent(new window.Event('prerenderingchange'));
    await sleep(0);
    assert.equal(runtime.sent.length, 1);
  });

  test('page-side DOM clobbering does not break the controller', async () => {
    const { runtime, controller } = setup('<body><img name="querySelectorAll"><img name="documentElement"><img name="addEventListener"><input type="password"></body>');
    controller.start();
    await sleep(0);
    assert.equal(runtime.sent.length, 1);
    assert.equal(runtime.sent[0].signals.inputs[0].type, 'password');
  });

  test('starts by itself when injected as the extension content script', async () => {
    const runtime = fakeRuntime();
    load(PAGE, { scripts: ['collector', 'banner', 'content'], before: (window) => { window.chrome = { runtime }; } });
    await sleep(0);
    assert.equal(runtime.sent.length, 1);
    assert.equal(runtime.sent[0].type, 'SS_PAGE_SIGNALS');
    assert.equal(runtime.listeners.length, 1);
  });

  describe('link warnings on hover', () => {
    const LINK_HIGH = {
      verdict: {
        level: 'high',
        levelLabel: '高風險',
        score: 80,
        unicodeHostname: 'newebpay2.online',
        unicodeRegistrableDomain: 'newebpay2.online',
        findings: [
          { id: 'lookalike_typo', severity: 'critical', title: '網域與知名品牌官網極為相似', detail: '與藍新金流官方網域只差 1 個字元。' },
          { id: 'domain_pattern_model', severity: 'medium', title: '網域命名方式與已知詐騙網站相似', detail: '' },
          { id: 'suspicious_tld', severity: 'medium', title: '使用詐騙網站常見的網域結尾', detail: '' },
        ],
      },
      tip: true,
    };
    const LINKS = `<body>
      <p id="text">文字 <a id="scam" href="https://newebpay2.online/#x"><b id="inner">更新資料</b></a></p>
      <a id="safe" href="https://shopee.tw/">官方</a>
      <a id="local" href="/orders">站內</a>
      <a id="js" href="javascript:alert(1)">js</a>
      <a id="mail" href="mailto:help">mail</a>
    </body>`;
    const pageRespond = (linkAnswer) => (message) => (message.type === 'SS_CHECK_LINK' ? linkAnswer(message) : { verdict: null, skip: 'x' });
    const linkMessages = (runtime) => runtime.sent.filter((message) => message.type === 'SS_CHECK_LINK');

    function hover(window, element, relatedTarget = null) {
      element.dispatchEvent(new window.MouseEvent('mouseover', { bubbles: true, relatedTarget }));
    }
    function leave(window, element, relatedTarget) {
      element.dispatchEvent(new window.MouseEvent('mouseout', { bubbles: true, relatedTarget }));
    }
    function linkSetup(answer = () => LINK_HIGH) {
      const context = setup(LINKS, { respond: pageRespond(answer) });
      context.controller.start();
      return context;
    }

    test('resting on a link to another host asks for its URL (fragment removed) and shows the tooltip', async () => {
      const { runtime, banner, window, document, controller } = linkSetup();
      await sleep(0);
      hover(window, document.getElementById('inner'));
      assert.equal(controller.state().watchingLink, true);
      assert.equal(linkMessages(runtime).length, 0, 'waits for the pointer to rest');
      await sleep(320);
      assert.deepEqual(json(linkMessages(runtime)), [{ type: 'SS_CHECK_LINK', url: 'https://newebpay2.online/' }]);
      assert.equal(banner.isLinkTipShown(), true);
      const text = banner.shadowRoot.querySelector('.tip').textContent;
      assert.match(text, /這個連結很可能是詐騙網站/);
      assert.match(text, /高風險・風險分數 80／100・newebpay2\.online/);
      assert.equal(banner.shadowRoot.querySelectorAll('.tip li').length, 2, 'at most two reasons');
      assert.equal(banner.isShown(), false, 'no page banner for a link');

      leave(window, document.getElementById('inner'), document.getElementById('scam'));
      assert.equal(banner.isLinkTipShown(), true, 'moving inside the link keeps the tooltip');
      leave(window, document.getElementById('scam'), document.getElementById('text'));
      assert.equal(banner.isLinkTipShown(), false);
      assert.equal(controller.state().watchingLink, false);
    });

    test('same-host, non-http and quickly-left links are never sent', async () => {
      const { runtime, window, document } = linkSetup();
      await sleep(0);
      for (const id of ['local', 'js', 'mail', 'text']) {
        hover(window, document.getElementById(id));
        await sleep(300);
      }
      hover(window, document.getElementById('scam'));
      leave(window, document.getElementById('scam'), document.getElementById('text'));
      await sleep(300);
      assert.equal(linkMessages(runtime).length, 0);
    });

    test('no tooltip for safe links, failed messaging or a stale answer', async () => {
      for (const answer of [
        () => ({ verdict: { ...LINK_HIGH.verdict, level: 'safe', score: 0 }, tip: false }),
        () => ({ skip: 'protection_disabled' }),
        () => undefined,
        () => Promise.reject(new Error('Extension context invalidated.')),
      ]) {
        const { banner, window, document } = linkSetup(answer);
        await sleep(0);
        hover(window, document.getElementById('safe'));
        await sleep(300);
        assert.equal(banner.isLinkTipShown(), false);
      }

      let release;
      const { banner, window, document } = linkSetup(() => new Promise((resolve) => { release = resolve; }));
      await sleep(0);
      hover(window, document.getElementById('scam'));
      await sleep(300);
      leave(window, document.getElementById('scam'), document.body);
      release(LINK_HIGH);
      await sleep(0);
      assert.equal(banner.isLinkTipShown(), false, 'the pointer left before the answer arrived');
    });

    test('keyboard focus shows the tooltip; Escape, blur and scrolling hide it', async () => {
      const { banner, window, document } = linkSetup();
      await sleep(0);
      const scam = document.getElementById('scam');
      scam.dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));
      await sleep(300);
      assert.equal(banner.isLinkTipShown(), true);
      document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      assert.equal(banner.isLinkTipShown(), false);

      hover(window, document.getElementById('safe'));
      hover(window, scam);
      await sleep(300);
      assert.equal(banner.isLinkTipShown(), true);
      scam.dispatchEvent(new window.FocusEvent('focusout', { bubbles: true }));
      assert.equal(banner.isLinkTipShown(), false);

      hover(window, document.getElementById('safe'));
      hover(window, scam);
      await sleep(300);
      window.dispatchEvent(new window.Event('scroll'));
      assert.equal(banner.isLinkTipShown(), false);
    });

    test('page-side clobbering of baseURI and closest does not break link warnings', async () => {
      const context = setup('<body><img name="baseURI"><a id="scam" href="https://newebpay2.online/">x</a></body>', { respond: pageRespond(() => LINK_HIGH) });
      context.controller.start();
      await sleep(0);
      const anchor = context.document.getElementById('scam');
      anchor.closest = () => null;
      hover(context.window, anchor);
      await sleep(300);
      assert.equal(linkMessages(context.runtime).length, 1);
      assert.equal(context.banner.isLinkTipShown(), true);
    });
  });

  describe('red underline on risky links, before any hover', () => {
    const PAGE_LINKS = `<body>
      <a id="s1" href="https://newebpay2.online/pay?x=1">一</a>
      <a id="s2" href="https://newebpay2.online/other">二</a>
      <a id="m" href="http://mycard-520.com/">三</a>
      <a id="ok" href="https://shopee.tw/">官方</a>
      <a id="self" href="/local">站內</a>
      <a id="js" href="javascript:void 0">js</a>
    </body>`;
    const LEVELS = { 'https://newebpay2.online/': 'high', 'http://mycard-520.com/': 'medium', 'https://shopee.tw/': 'safe' };
    const answerLinks = (message) => ({ results: message.urls.map((url) => ({ url, level: LEVELS[url] ?? 'safe', mark: ['medium', 'high'].includes(LEVELS[url]) })) });
    const linkBatches = (runtime) => runtime.sent.filter((message) => message.type === 'SS_CHECK_LINKS');

    function marksSetup(html = PAGE_LINKS, answer = answerLinks) {
      const context = setup(html, {
        respond: (message) => (message.type === 'SS_CHECK_LINKS' ? answer(message) : { verdict: null, skip: 'x' }),
      });
      context.controller.start();
      return context;
    }
    const risk = (document, id) => document.getElementById(id).getAttribute('data-scamsense-risk');

    test('checks each other host once (root URL only) and underlines medium and high links', async () => {
      const { runtime, document, controller } = marksSetup();
      await sleep(0);
      const batches = linkBatches(runtime);
      assert.equal(batches.length, 1);
      assert.deepEqual(json(batches[0].urls), ['https://newebpay2.online/', 'http://mycard-520.com/', 'https://shopee.tw/']);
      assert.equal(risk(document, 's1'), 'high');
      assert.equal(risk(document, 's2'), 'high');
      assert.equal(risk(document, 'm'), 'medium');
      for (const id of ['ok', 'self', 'js']) assert.equal(risk(document, id), null, id);
      const style = document.getElementById('s1').style;
      assert.equal(style.getPropertyValue('text-decoration-color'), 'rgb(217, 48, 37)');
      assert.equal(style.getPropertyPriority('text-decoration-color'), 'important');
      assert.equal(document.getElementById('ok').getAttribute('style'), null, 'safe links are untouched');
      assert.equal(controller.state().markedLinks, 3);
    });

    test('links added later are marked from what is known, and only new hosts are sent', async () => {
      const { runtime, document } = marksSetup();
      await sleep(0);
      const add = (href) => {
        const anchor = document.createElement('a');
        anchor.href = href;
        anchor.textContent = 'x';
        document.body.append(anchor);
        return anchor;
      };
      const known = add('https://newebpay2.online/again');
      const fresh = add('https://shopee-tw-app.github.io/');
      await sleep(40);
      assert.equal(known.getAttribute('data-scamsense-risk'), 'high');
      const batches = linkBatches(runtime);
      assert.equal(batches.length, 2);
      assert.deepEqual(json(batches[1].urls), ['https://shopee-tw-app.github.io/']);
      assert.equal(fresh.getAttribute('data-scamsense-risk'), null, 'safe according to this fake answer');
    });

    test('no marks when the worker skips, fails or answers for other URLs; failures are retried', async () => {
      for (const answer of [
        () => ({ skip: 'protection_disabled' }),
        () => undefined,
        () => Promise.reject(new Error('Extension context invalidated.')),
        (message) => ({ results: message.urls.map(() => ({ url: 'https://elsewhere.example/', level: 'high', mark: true })) }),
      ]) {
        const { document } = marksSetup(PAGE_LINKS, answer);
        await sleep(0);
        assert.equal(document.querySelectorAll('[data-scamsense-risk]').length, 0);
      }
      let fail = true;
      const { runtime, document, controller } = marksSetup(PAGE_LINKS, (message) => (fail ? Promise.reject(new Error('down')) : answerLinks(message)));
      await sleep(0);
      fail = false;
      await controller.scanLinks();
      assert.equal(linkBatches(runtime).length, 2);
      assert.equal(risk(document, 's1'), 'high');
    });

    test('many hosts are sent in batches of 100, and at most 300 hosts per page', async () => {
      const links = Array.from({ length: 350 }, (_, i) => `<a href="https://host${i}.example/">${i}</a>`).join('');
      const { runtime } = marksSetup(`<body>${links}</body>`);
      await sleep(0);
      assert.deepEqual(linkBatches(runtime).map((message) => message.urls.length), [100, 100, 100]);
    });
  });

  test('isSensitiveField recognises password, card, CVV and one-time-code inputs', () => {
    const { window, document } = setup('<body></body>');
    const { isSensitiveField } = window.ScamSenseContent;
    const field = (attributes, tag = 'input') => {
      const element = document.createElement(tag);
      for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
      return element;
    };
    for (const attributes of [{ type: 'password' }, { autocomplete: 'cc-number' }, { autocomplete: ' CC-CSC ' }, { autocomplete: 'one-time-code' },
      { name: 'cardNumber' }, { id: 'cvv2' }, { placeholder: '簡訊驗證碼' }, { 'aria-label': '信用卡卡號' }, { name: 'otp' }]) {
      assert.equal(isSensitiveField(field(attributes)), true, JSON.stringify(attributes));
    }
    for (const attributes of [{ name: 'user' }, { placeholder: '驗證碼' }, { type: 'checkbox', name: 'cvv' }, { type: 'hidden', name: 'otp' }]) {
      assert.equal(isSensitiveField(field(attributes)), false, JSON.stringify(attributes));
    }
    assert.equal(isSensitiveField(field({ name: 'cvv' }, 'textarea')), false);
    assert.equal(isSensitiveField(null), false);
  });
});
