#!/usr/bin/env node
/**
 * ScamSense end-to-end test (npm run test:e2e).
 *
 * 1. Starts the demo server (demo/) and the deterministic stub backend
 *    (tests/e2e/stub-backend.mjs) on free ports of 127.0.0.1.
 * 2. Launches Google Chrome (headless by default) with the unpacked extension in a
 *    throw-away profile; Chrome can only reach localhost (see lib/chrome.mjs).
 * 3. Turns on demo mode, points the extension at the stub and syncs the hashed 165
 *    list, all through the real options page.
 * 4. Visits every demo page of demo/sites/hosts.json and checks warning page / banner /
 *    badge / popup against the expectations, then the behaviour around the warning page
 *    ("仍要前往", "離開此網站", forged and foreign tokens, web pages cannot open it),
 *    the backend path of a manual check and the latency of first and cached visits.
 * 5. On page L, checks that the real scam links are underlined in red before any hover,
 *    then hovers them and checks the link tooltip (and that nothing is sent to the
 *    reputation service).
 * 6. Writes the screenshots of docs/images/ (1280×800) and prints a summary table.
 *    Exit code 0 = all checks passed, 1 = a check failed, 2 = the run could not start.
 *
 *   node tests/e2e/run-e2e.mjs [--headful] [--runs <n ≥ 10>] [--screenshots <dir> | --no-screenshots]
 *                              [--frames <dir>] [--json <file>] [--profile-root <dir>]
 *
 * CHROME_PATH overrides the Chrome binary (default: /Applications/Google Chrome.app).
 */
import { randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { startDemoServer } from '../../demo/lib/demo-server.mjs';
import { loadHostMap } from '../../demo/lib/host-map.mjs';
import { launchChrome } from './lib/chrome.mjs';
import { createDriver, hexColor, sleep, waitFor } from './lib/extension-driver.mjs';
import { ROOT, demoVerdict } from './lib/offline-verdicts.mjs';
import { pngSize, summarize, table } from './lib/report.mjs';
import { startStubBackend } from './stub-backend.mjs';

const LEVEL_TEXT = Object.freeze({ safe: '安全', low: '低風險', medium: '中風險', high: '高風險' });
const BADGES = Object.freeze({
  high: { text: '高', color: '#d93025' },
  medium: { text: '中', color: '#f29900' },
  low: { text: '低', color: '#f9ab00' },
  official: { text: '✓', color: '#188038' },
  safe: { text: '', color: null },
});
const MIN_RUNS = 10;
/** Requirement: the cached revisit must be blocked within one second (p95). */
const CACHED_P95_LIMIT_MS = 1000;
/** After a verdict, how long a page is watched for a late warning redirect or banner. */
const SETTLE_MS = 800;
const HAN = /\p{Script=Han}/u;
const SIMPLIFIED = /[们这网络软数视频设报应发现为关实时检测风险骗诈访问页账验]/u;
const USAGE = `用法：node tests/e2e/run-e2e.mjs [--headful] [--runs <次數，至少 ${MIN_RUNS}>] [--screenshots <資料夾> | --no-screenshots] [--frames <資料夾>] [--json <檔案>] [--profile-root <資料夾>]`;

// ---- command line -----------------------------------------------------------------

export function parseArgs(argv) {
  const options = { headless: true, runs: 12, screenshots: path.join(ROOT, 'docs', 'images'), frames: null, json: null, profileRoot: os.tmpdir(), help: false };
  const value = (i, name) => {
    if (argv[i + 1] === undefined || argv[i + 1].startsWith('--')) throw new Error(`${name} 需要一個值`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') options.help = true;
    else if (arg === '--headful') options.headless = false;
    else if (arg === '--no-screenshots') options.screenshots = null;
    else if (arg === '--runs') {
      options.runs = Number(value(i++, arg));
      if (!Number.isInteger(options.runs) || options.runs < MIN_RUNS || options.runs > 500) throw new Error(`--runs 必須是 ${MIN_RUNS} 到 500 的整數`);
    } else if (arg === '--screenshots') options.screenshots = path.resolve(value(i++, arg));
    else if (arg === '--frames') options.frames = path.resolve(value(i++, arg));
    else if (arg === '--json') options.json = path.resolve(value(i++, arg));
    else if (arg === '--profile-root') options.profileRoot = path.resolve(value(i++, arg));
    else throw new Error(`無法辨識的參數：${arg}`);
  }
  return options;
}

// ---- small helpers ----------------------------------------------------------------

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

const isFullVerdict = (response) => Boolean(response?.verdict && response.partial === false);
/*
 * Conditions on {response, onWarning}: `response` is the SS_GET_TAB_VERDICT answer,
 * `onWarning` is true once the tab shows the warning page. SS_GET_TAB_VERDICT should say
 * so itself (skip: 'warning_page'), but chrome.webNavigation.getFrame() returns null for
 * the extension's own pages, so the service worker answers 'unavailable' there (reported
 * as a product bug); the tab URL reported by DevTools is used as well.
 */
const isReady = ({ response, onWarning }) => onWarning || isFullVerdict(response);
const isWarning = ({ onWarning }) => onWarning;
const hasFullVerdict = ({ response }) => isFullVerdict(response);
const scoreOf = (text) => Number(/風險分數\s*(\d+)/.exec(text ?? '')?.[1] ?? Number.NaN);
const msOf = (text) => Number(/偵測耗時\s*([\d,]+)\s*毫秒/.exec(text ?? '')?.[1]?.replace(/,/g, '') ?? Number.NaN);

/** Waits for a navigation promise without letting a replaced navigation fail the run. */
const settle = (navigation) => Promise.race([navigation, sleep(5000)]);

async function readWarning(page) {
  await page.waitForFunction(
    () => document.querySelectorAll('#ss-reasons li').length > 0 || !document.getElementById('ss-error').hidden,
    { timeout: 10_000 },
  );
  return page.evaluate(() => {
    const text = (id) => document.getElementById(id)?.textContent.trim() ?? '';
    const shown = (id) => document.getElementById(id)?.hidden === false;
    return {
      title: text('ss-title'),
      domain: text('ss-domain'),
      punycode: shown('ss-punycode') ? text('ss-punycode') : '',
      visited: shown('ss-visited') ? text('ss-visited') : '',
      level: text('ss-level'),
      score: text('ss-score'),
      elapsed: text('ss-elapsed'),
      reasons: [...document.querySelectorAll('#ss-reasons li')].map((item) => item.textContent.trim()),
      reasonTitles: [...document.querySelectorAll('#ss-reasons li')].map((item) => (item.querySelector('strong, .reason-title, h3')?.textContent ?? item.textContent).trim()),
      error: shown('ss-error') ? text('ss-error') : '',
      proceedDisabled: document.getElementById('ss-proceed')?.disabled === true,
    };
  });
}

/**
 * The in-page banner lives in a closed shadow root, invisible to page scripts. The
 * DevTools protocol can still pierce it, which is how its text is read here.
 */
async function readBanner(page) {
  const hosts = await page.evaluate(() => [...document.querySelectorAll('scamsense-banner')].map((host) => ({ scriptVisibleRoot: host.shadowRoot !== null })));
  if (hosts.length === 0) return { present: false };
  const session = await page.createCDPSession();
  try {
    const { root } = await session.send('DOM.getDocument', { depth: -1, pierce: true });
    const texts = [];
    let shadowRootType = null;
    const walk = (node, inBanner, parentName) => {
      const isHost = node.localName === 'scamsense-banner';
      if (isHost && node.shadowRoots?.[0]) shadowRootType = node.shadowRoots[0].shadowRootType;
      if (inBanner && node.nodeType === 3 && parentName !== 'style' && node.nodeValue.trim() !== '') texts.push(node.nodeValue.trim());
      for (const child of [...(node.shadowRoots ?? []), ...(node.children ?? [])]) walk(child, inBanner || isHost, node.localName);
    };
    walk(root, false, '');
    return { present: true, count: hosts.length, scriptVisibleRoot: hosts[0].scriptVisibleRoot, shadowRootType, texts };
  } finally {
    await session.detach().catch(() => {});
  }
}

// ---- the run ----------------------------------------------------------------------

async function run(options) {
  const results = [];
  const siteRows = [];
  const latency = {};
  const screenshots = [];
  const frames = [];
  const hostMap = loadHostMap();
  const sites = Object.fromEntries(hostMap.sites.map((site) => [site.code, site]));

  const record = (area, name, ok, detail = '', known = false) => results.push({ area, name, ok, known, detail: String(detail) });
  async function check(area, name, body, { known = false } = {}) {
    try {
      const detail = await body();
      record(area, name, true, detail ?? '', known);
      return true;
    } catch (error) {
      record(area, name, false, error?.message ?? String(error), known);
      return false;
    }
  }
  /** A check of a reported product bug: shown in the summary, but not counted as a failure. */
  const knownIssue = (area, name, body) => check(area, name, body, { known: true });

  const demo = await startDemoServer({ port: 0, hostMap, log: () => {} });
  const stub = await startStubBackend({ port: 0 });
  let chrome = null;
  const meta = { demoUrl: `http://127.0.0.1:${demo.port}`, stubUrl: stub.url, runs: options.runs, headless: options.headless };
  try {
    chrome = await launchChrome({ extensionDir: path.join(ROOT, 'extension'), headless: options.headless, profileRoot: options.profileRoot });
    meta.chrome = chrome.version;
    meta.extensionId = chrome.extensionId;
    const { browser } = chrome;
    const driver = await createDriver({ browser, extensionId: chrome.extensionId, demoPort: demo.port });
    const extension = (await browser.extensions()).get(chrome.extensionId);

    async function saveShot(page, name) {
      if (!options.screenshots) return;
      mkdirSync(options.screenshots, { recursive: true });
      const file = path.join(options.screenshots, name);
      const buffer = Buffer.from(await page.screenshot({ type: 'png' }));
      writeFileSync(file, buffer);
      screenshots.push({ file, size: pngSize(buffer) });
    }

    async function saveFrame(page, name, caption, seconds) {
      if (!options.frames) return;
      mkdirSync(options.frames, { recursive: true });
      writeFileSync(path.join(options.frames, name), Buffer.from(await page.screenshot({ type: 'png' })));
      frames.push({ file: name, caption, seconds });
    }

    /** Opens a new tab on a demo page and waits for ScamSense's verdict. */
    async function visit(site, { page = null } = {}) {
      const tab = page ?? (await driver.newPage());
      const tabId = await driver.tabIdOf(tab);
      await tab.bringToFront();
      const url = demo.url(site.host);
      const t0 = Date.now();
      const navigation = tab.goto(url, { waitUntil: 'domcontentloaded', timeout: 20_000 }).catch((error) => error);
      const ready = await waitForVerdict(tab, tabId, t0, isReady);
      await settle(navigation);
      return { page: tab, tabId, url, t0, ready };
    }

    /** Polls SS_GET_TAB_VERDICT (and the tab URL) every 10 ms until `until` holds. */
    function waitForVerdict(page, tabId, t0, until, timeoutMs = 15_000) {
      return waitFor(async () => {
        const response = await driver.tabVerdict(tabId);
        const onWarning = response?.skip === 'warning_page' || driver.isWarningUrl(page.url());
        return until({ response, onWarning }) ? { ...response, onWarning, ms: Date.now() - t0 } : null;
      }, { timeoutMs, intervalMs: 10, what: 'ScamSense 的判斷結果' });
    }

    // ---- setup through the real options page -----------------------------------------
    const setupOk = await check('設定', '在設定頁開啟示範模式、設定信譽服務網址並同步 165 清單', async () => {
      const page = driver.options;
      await page.bringToFront();
      await page.waitForSelector('input[data-setting="demoMode"]');
      if (!(await page.$eval('input[data-setting="demoMode"]', (input) => input.checked))) {
        await page.click('input[data-setting="demoMode"]');
        await waitFor(() => page.$eval('#op-settings-status', (node) => node.textContent.includes('已儲存設定')), { what: '「已儲存設定。」' });
      }
      await page.click('#op-backend-url', { count: 3 });
      await page.keyboard.press('Backspace');
      await page.type('#op-backend-url', stub.url);
      await page.click('#op-backend-form button[type="submit"]');
      await waitFor(() => page.$eval('#op-backend-status', (node) => node.textContent.includes('已儲存設定')), { what: '信譽服務網址儲存完成' });
      await page.click('#op-sync');
      const syncText = await waitFor(() => page.$eval('#op-backend-status', (node) => /同步完成|已是最新版本/.test(node.textContent) && node.textContent), { what: '165 清單同步完成' });
      const status = await driver.status();
      expect(status.settings.demoMode === true, '示範模式沒有開啟');
      expect(status.settings.backendUrl === stub.url, `信譽服務網址是 ${status.settings.backendUrl}`);
      expect(status.blocklist.count === stub.blocklist.count, `165 清單筆數 ${status.blocklist.count}，應為 ${stub.blocklist.count}`);
      await page.evaluate(() => window.scrollTo(0, 0));
      await saveShot(page, 'options.png');
      return `${syncText.trim()}；清單 ${status.blocklist.count} 筆`;
    });
    if (!setupOk) return { results, siteRows, latency, screenshots, frames, meta };

    // ---- every demo page -------------------------------------------------------------
    const visits = {};
    for (const site of hostMap.sites) {
      const offline = site.blocklisted
        ? demoVerdict(site, { withSignals: false, localBlocklist: { listed: true, sources: ['165_local'] } })
        : demoVerdict(site);
      const row = { code: site.code, host: site.host, expected: site.expectedLevel, actual: '—', score: '—', offline: offline.score, ui: '—', badge: '—', ms: '—', ok: false, detail: '' };
      siteRows.push(row);
      const ok = await check('示範頁', `${site.code} ${site.host}`, async () => {
        const visited = await visit(site);
        visits[site.code] = visited;
        const { page, tabId, ready } = visited;
        row.ms = ready.ms;
        if (site.expectedLevel === 'high') {
          const shown = ready.onWarning ? ready : await waitForVerdict(page, tabId, visited.t0, isWarning);
          row.ms = `${ready.ms}（警告頁 ${shown.ms}）`;
          await waitFor(() => driver.isWarningUrl(page.url()), { what: '分頁切換到警告頁' });
          const warning = await readWarning(page);
          visited.warning = warning;
          row.actual = warning.level;
          row.score = scoreOf(warning.score);
          row.ui = '警告頁';
          const badge = await driver.badge(tabId);
          row.badge = badge.text;
          expect(warning.error === '', `警告頁顯示錯誤：${warning.error}`);
          expect(warning.level === LEVEL_TEXT.high, `警告頁等級是「${warning.level}」`);
          expect(warning.domain === (site.unicodeHost ?? site.analysedAs), `警告頁網域是「${warning.domain}」`);
          expect(warning.visited.includes(site.host), `沒有顯示實際開啟的主機：${warning.visited}`);
          if (site.unicodeHost) expect(warning.punycode.includes(site.analysedAs), `沒有顯示 Punycode：${warning.punycode}`);
          expect(warning.reasons.length > 0, '警告頁沒有列出原因');
          for (const reason of warning.reasons) {
            expect(HAN.test(reason) && !SIMPLIFIED.test(reason), `原因不是繁體中文：${reason}`);
          }
          const offlineTitles = offline.findings.map((finding) => finding.title);
          for (const title of warning.reasonTitles) expect(offlineTitles.some((known) => title.startsWith(known)), `原因「${title}」不在引擎的判斷結果中`);
          if (site.blocklisted) expect(warning.elapsed.includes('165 清單'), `應由 165 清單在載入前攔截：${warning.elapsed}`);
          expect(badge.text === BADGES.high.text && hexColor(badge.color) === BADGES.high.color, `徽章是「${badge.text}」${hexColor(badge.color)}`);
          return `${warning.level} ${warning.score}；${warning.elapsed}；原因：${warning.reasonTitles.join('、')}`;
        }

        // medium / low / safe: no warning page, banner only for medium
        expect(isFullVerdict(ready), `沒有完整的判斷結果：${JSON.stringify(ready)}`);
        await sleep(SETTLE_MS);
        expect(!driver.isWarningUrl(page.url()) && page.url() === visited.url, `頁面被導向 ${page.url()}`);
        const verdict = ready.verdict;
        row.actual = LEVEL_TEXT[verdict.level];
        row.score = verdict.score;
        expect(verdict.level === site.expectedLevel, `等級是 ${verdict.level}（${verdict.score} 分），預期 ${site.expectedLevel}`);
        const banner = await readBanner(page);
        visited.banner = banner;
        const badge = await driver.badge(tabId);
        row.badge = badge.text || '（無）';
        const official = verdict.level === 'safe' && verdict.officialBrand;
        const expectedBadge = BADGES[official ? 'official' : verdict.level];
        expect(badge.text === expectedBadge.text, `徽章文字是「${badge.text}」，應為「${expectedBadge.text}」`);
        if (expectedBadge.color) expect(hexColor(badge.color) === expectedBadge.color, `徽章顏色是 ${hexColor(badge.color)}，應為 ${expectedBadge.color}`);
        if (site.expectedLevel === 'medium') {
          row.ui = '提醒橫幅';
          expect(banner.present, '中風險頁面沒有顯示提醒橫幅');
          expect(banner.count === 1, `橫幅數量 ${banner.count}`);
          expect(banner.scriptVisibleRoot === false && banner.shadowRootType === 'closed', `橫幅不是 closed shadow root（${banner.shadowRootType}）`);
          expect(banner.texts.some((text) => text.includes('ScamSense 提醒')), `橫幅文字：${banner.texts.join('／')}`);
          expect(await page.$('::-p-aria([name="查看原因"][role="button"])'), '無障礙樹中找不到「查看原因」按鈕');
          expect(await page.$('::-p-aria([name="關閉 ScamSense 提醒"][role="button"])'), '無障礙樹中找不到關閉按鈕');
          return `${LEVEL_TEXT[verdict.level]} ${verdict.score} 分；橫幅：${banner.texts[0]}`;
        }
        row.ui = '不打擾';
        expect(!banner.present, `良性頁面出現了橫幅：${(banner.texts ?? []).join('／')}`);
        return `${LEVEL_TEXT[verdict.level]} ${verdict.score} 分${official ? `；✓ ${verdict.officialBrand.name}` : ''}`;
      });
      row.ok = ok;
      row.detail = results.at(-1).detail;
    }

    // Screenshots of the two in-page states.
    if (visits.A?.warning) {
      await visits.A.page.bringToFront();
      await visits.A.page.evaluate(() => window.scrollTo(0, 0));
      await saveShot(visits.A.page, 'warning.png');
    }
    if (visits.D?.banner?.present) {
      const page = visits.D.page;
      await page.bringToFront();
      const toggle = await page.$('::-p-aria([name="查看原因"][role="button"])');
      if (toggle) await toggle.click();
      await sleep(300);
      await saveShot(page, 'banner.png');
    }

    // ---- behaviour around the warning page --------------------------------------------
    const tokenOf = (visited) => (visited?.page && driver.isWarningUrl(visited.page.url()) ? new URL(visited.page.url()).hash.slice(1) : null);
    const liveToken = tokenOf(visits.E);

    await check('警告頁', '網頁無法自行開啟警告頁（location 導向與點擊連結都被 Chrome 擋下）', async () => {
      expect(liveToken, '缺少可用的警告頁代碼（E 頁未顯示警告頁）');
      expect(visits.H, '缺少 H 頁');
      const page = visits.H.page;
      await page.bringToFront();
      const target = driver.warningUrl(liveToken);
      await page.evaluate((url) => { location.href = url; }, target);
      await sleep(1500);
      const afterScript = page.url();
      expect(!driver.isWarningUrl(afterScript), `網頁腳本導向到了警告頁：${afterScript}`);
      await page.goto(visits.H.url, { waitUntil: 'domcontentloaded' });
      await page.evaluate((url) => {
        const link = document.createElement('a');
        link.id = 'e2e-warning-link';
        link.href = url;
        link.textContent = '測試連結';
        document.body.prepend(link);
      }, target);
      await page.click('#e2e-warning-link');
      await sleep(1500);
      const afterClick = page.url();
      expect(!driver.isWarningUrl(afterClick), `點擊連結開啟了警告頁：${afterClick}`);
      return `腳本導向後：${afterScript}；點擊連結後：${afterClick}`;
    });

    await check('警告頁', '偽造、格式錯誤與其他分頁的代碼都只顯示錯誤訊息', async () => {
      const cases = [
        ['偽造代碼', randomBytes(16).toString('hex'), '此警告頁已失效或已使用過'],
        ['格式錯誤', 'not-a-token', '這個警告頁的網址不完整'],
        ['其他分頁的代碼', liveToken, '此警告頁已失效或已使用過'],
      ];
      const seen = [];
      for (const [label, token, message] of cases) {
        expect(token, `缺少${label}`);
        const page = await driver.newPage();
        await page.goto(driver.warningUrl(token), { waitUntil: 'domcontentloaded' });
        const warning = await readWarning(page);
        expect(warning.error.includes(message), `${label}：顯示「${warning.error || warning.domain}」`);
        expect(warning.domain === '' && warning.reasons.length === 0, `${label}：洩漏了網站資訊 ${warning.domain}`);
        seen.push(`${label} → ${warning.error}`);
        await page.close();
      }
      return seen.join('；');
    });

    await check('警告頁', '「仍要前往」需先勾選確認，前往後同一網站本次瀏覽不再攔截', async () => {
      const visited = visits.A;
      expect(visited?.warning, '缺少 A 頁的警告頁');
      const { page, tabId, url } = visited;
      await page.bringToFront();
      expect(await page.$eval('#ss-proceed', (button) => button.disabled), '未勾選前「仍要前往」就能按');
      await page.click('#ss-understand');
      expect(!(await page.$eval('#ss-proceed', (button) => button.disabled)), '勾選後「仍要前往」仍無法按');
      const t0 = Date.now();
      await page.click('#ss-proceed');
      await waitFor(() => page.url() === url, { what: '回到原本的網站' });
      const analysed = await waitForVerdict(page, tabId, t0, hasFullVerdict);
      await sleep(SETTLE_MS * 2);
      expect(page.url() === url, `前往後又被導向 ${page.url()}`);
      const banner = await readBanner(page);
      expect(!banner.present, '已選擇前往的網站仍顯示橫幅');
      await saveFrame(page, '01-fake-bank.png', '假冒國泰世華的網路銀行登入頁（模擬網頁）', 2);
      // Same page again in the same session: no interception.
      await page.goto('about:blank');
      const t1 = Date.now();
      const navigation = page.goto(url, { waitUntil: 'domcontentloaded' }).catch((error) => error);
      const again = await waitForVerdict(page, tabId, t1, isReady);
      await settle(navigation);
      await sleep(SETTLE_MS * 2);
      expect(!again.onWarning && page.url() === url, `再次開啟時又被攔截：${page.url()}`);
      return `前往後判定 ${LEVEL_TEXT[analysed.verdict.level]}（已信任，未再攔截）；再次開啟仍未攔截`;
    });

    await check('警告頁', '「離開此網站」會離開可疑網站', async () => {
      const visited = visits.C;
      expect(visited?.warning, '缺少 C 頁的警告頁');
      const { page, url } = visited;
      await page.bringToFront();
      await page.click('#ss-leave');
      const after = await waitFor(() => (!driver.isWarningUrl(page.url()) && page.url() !== url ? page.url() : null), { what: '離開警告頁' });
      expect(/^chrome:\/\/new/.test(after), `離開後的網址是 ${after}`);
      return `離開後：${after}`;
    });

    // ---- popup --------------------------------------------------------------------------
    async function openPopup(page, selector = '#pp-verdict .verdict') {
      await page.bringToFront();
      const before = new Set(browser.targets());
      await page.triggerExtensionAction(extension);
      const target = await browser.waitForTarget((candidate) => !before.has(candidate) && candidate.type() === 'page' && candidate.url().startsWith(driver.popupUrl), { timeout: 10_000 });
      const popup = await target.asPage();
      await popup.waitForSelector(selector, { timeout: 10_000 });
      const content = await popup.evaluate(() => ({
        text: document.getElementById('pp-verdict')?.textContent.trim() ?? '',
        chip: document.querySelector('#pp-verdict .chip')?.textContent.trim() ?? '',
        domain: document.querySelector('#pp-verdict .domain')?.textContent.trim() ?? '',
        official: document.querySelector('#pp-verdict .official')?.textContent.trim() ?? '',
        reasons: [...document.querySelectorAll('#pp-verdict .reasons li strong')].map((node) => node.textContent.trim()),
      }));
      return { popup, content };
    }

    await check('彈出視窗', '中風險頁面（D）：彈出視窗顯示等級、網域與原因', async () => {
      expect(visits.D, '缺少 D 頁');
      const { popup, content } = await openPopup(visits.D.page);
      try {
        expect(content.chip === LEVEL_TEXT.medium, `等級是「${content.chip}」`);
        expect(content.domain === sites.D.analysedAs, `網域是「${content.domain}」`);
        expect(content.reasons.length > 0, '沒有列出原因');
        if (options.screenshots) {
          const background = Buffer.from(await visits.D.page.screenshot({ type: 'png' }));
          const foreground = Buffer.from(await popup.screenshot({ type: 'png' }));
          await composePopupShot(driver, background, foreground, path.join(options.screenshots, 'popup.png'), screenshots);
        }
        return `${content.chip}；${content.domain}；${content.reasons.join('、')}`;
      } finally {
        await popup.close().catch(() => {});
      }
    });

    await check('彈出視窗', '官方網域（J）：彈出視窗顯示「✓ 官方網站」', async () => {
      expect(visits.J, '缺少 J 頁');
      const { popup, content } = await openPopup(visits.J.page);
      await popup.close().catch(() => {});
      expect(content.chip === LEVEL_TEXT.safe, `等級是「${content.chip}」`);
      expect(content.official.startsWith('✓ 官方網站'), `官方標示是「${content.official}」`);
      return `${content.chip}；${content.official}`;
    });

    await check('橫幅', '中風險頁面（D）點選密碼欄位時跳出一次性提醒', async () => {
      expect(visits.D?.banner?.present, '缺少顯示橫幅的 D 頁');
      const page = visits.D.page;
      await page.bringToFront();
      await page.click('#password');
      const banner = await waitFor(async () => {
        const state = await readBanner(page);
        return state.texts?.some((text) => text.includes('請小心')) ? state : null;
      }, { what: '密碼欄位提醒' });
      const dismiss = await page.$('::-p-aria([name="我知道了"][role="button"])');
      expect(dismiss, '無障礙樹中找不到「我知道了」按鈕');
      await dismiss.click();
      await waitFor(async () => !(await readBanner(page)).texts?.some((text) => text.includes('請小心')), { what: '提醒關閉' });
      return banner.texts.find((text) => text.includes('請小心'));
    });

    // ---- link warnings on hover (page L) ------------------------------------------------
    for (const site of hostMap.sites.filter((entry) => entry.hoverLinks.length > 0)) {
      await check('連結標示', `${site.code} 進入頁面後，可疑連結不用滑鼠停留就有紅色波浪底線`, async () => {
        expect(visits[site.code], `缺少 ${site.code} 頁`);
        const page = visits[site.code].page;
        const risky = site.hoverLinks.filter((link) => link.expectedLevel === 'medium' || link.expectedLevel === 'high');
        const readMarks = () => page.evaluate(() => [...document.querySelectorAll('a[data-hover-check]')].map((anchor) => {
          const style = getComputedStyle(anchor);
          return { href: anchor.getAttribute('href'), risk: anchor.getAttribute('data-scamsense-risk'), color: style.textDecorationColor, line: style.textDecorationLine, wavy: style.textDecorationStyle };
        }));
        const marks = await waitFor(async () => {
          const state = await readMarks();
          return state.filter((mark) => mark.risk).length >= risky.length ? state : null;
        }, { what: '可疑連結的紅色底線' });
        for (const link of site.hoverLinks) {
          const mark = marks.find((entry) => entry.href === link.href);
          const shouldMark = risky.includes(link);
          if (shouldMark) {
            expect(mark.risk === link.expectedLevel, `${link.href} 的標示是 ${mark.risk}，應為 ${link.expectedLevel}`);
            expect(mark.color === 'rgb(217, 48, 37)' && mark.wavy === 'wavy' && mark.line.includes('underline'), `${link.href} 的底線是 ${mark.line} ${mark.wavy} ${mark.color}`);
          } else {
            expect(!mark.risk && mark.color !== 'rgb(217, 48, 37)', `安全連結 ${link.href} 被標示了`);
          }
        }
        if (options.screenshots) await saveShot(page, 'link-marks.png');
        return `紅色底線 ${marks.filter((mark) => mark.risk).length} 個：${marks.filter((mark) => mark.risk).map((mark) => new URL(mark.href).host).join('、')}`;
      });

      for (const link of site.hoverLinks) {
        const warns = link.expectedLevel === 'medium' || link.expectedLevel === 'high';
        await check('連結停留', `${site.code} 滑鼠停在 ${link.href} 上：${warns ? `跳出${LEVEL_TEXT[link.expectedLevel]}提示框` : '不跳提示'}`, async () => {
          expect(visits[site.code], `缺少 ${site.code} 頁`);
          const page = visits[site.code].page;
          await page.bringToFront();
          await page.mouse.move(5, 5);
          await waitFor(async () => !(await readBanner(page)).present, { what: '先前的提示框消失' });
          await page.hover(`a[data-hover-check][href="${link.href}"]`);
          if (!warns) {
            await sleep(800);
            const state = await readBanner(page);
            expect(!state.present, `安全連結跳出了提示框：${(state.texts ?? []).join('／')}`);
            return '沒有提示框';
          }
          const tip = await waitFor(async () => {
            const state = await readBanner(page);
            return state.texts?.some((text) => text.includes('這個連結')) ? state : null;
          }, { what: '連結提示框' });
          expect(tip.shadowRootType === 'closed', `提示框不是 closed shadow root（${tip.shadowRootType}）`);
          expect(tip.texts.some((text) => text.includes(LEVEL_TEXT[link.expectedLevel])), `提示框等級不是${LEVEL_TEXT[link.expectedLevel]}：${tip.texts.join('／')}`);
          expect(tip.texts.some((text) => text.includes('165')), '提示框沒有 165 專線');
          if (link === site.hoverLinks[0]) {
            await saveShot(page, 'link-hover.png');
            await saveFrame(page, 'frame-link-hover.png', '滑鼠停在詐騙連結上：還沒點就先警告', 3);
          }
          return tip.texts.find((text) => text.includes('風險分數'));
        });
      }

      await check('連結停留', `${site.code} 點擊真實詐騙連結會被示範頁擋下，停留時也沒有送出任何網域`, async () => {
        expect(visits[site.code], `缺少 ${site.code} 頁`);
        const page = visits[site.code].page;
        const before = page.url();
        await page.click(`a[data-hover-check][href="${site.hoverLinks[0].href}"]`);
        await sleep(500);
        expect(page.url() === before, `頁面被導向 ${page.url()}`);
        const lookups = stub.requests.filter((request) => request.path === '/api/v1/reputation');
        expect(lookups.length === 0, `信譽查詢 ${lookups.length} 次`);
        return '仍停留在示範頁；信譽查詢 0 次';
      });
    }

    await check('彈出視窗', '分頁停在警告頁時，彈出視窗說明「這是 ScamSense 的警告頁面。」', async () => {
      expect(visits.F && driver.isWarningUrl(visits.F.page.url()), '缺少停在警告頁的分頁（F）');
      const { popup, content } = await openPopup(visits.F.page, '#pp-verdict > *');
      await popup.close().catch(() => {});
      expect(content.text.includes('這是 ScamSense 的警告頁面'), `彈出視窗顯示「${content.text}」（SS_GET_TAB_VERDICT 回報 unavailable）`);
      return content.text;
    });

    // ---- backend path ---------------------------------------------------------------------
    await check('信譽服務', '瀏覽示範頁時沒有把任何網域送到信譽服務', async () => {
      const lookups = stub.requests.filter((request) => request.path === '/api/v1/reputation');
      expect(lookups.length === 0, `信譽服務收到 ${lookups.length} 次查詢：${lookups.map((request) => request.domain).join(', ')}`);
      const syncs = stub.requests.filter((request) => request.path === '/api/v1/blocklist').length;
      return `信譽查詢 0 次；165 清單下載 ${syncs} 次`;
    });

    await check('信譽服務', '手動檢查 cathaybk-login.com 時只送出網域，並採用網域註冊時間', async () => {
      const before = stub.requests.length;
      const response = await driver.checkUrl('cathaybk-login.com');
      expect(response.verdict, `手動檢查失敗：${JSON.stringify(response)}`);
      const lookups = stub.requests.slice(before).filter((request) => request.path === '/api/v1/reputation');
      expect(lookups.length === 1 && lookups[0].domain === 'cathaybk-login.com', `信譽服務收到：${JSON.stringify(lookups)}`);
      expect(lookups[0].body === JSON.stringify({ domain: 'cathaybk-login.com' }), `送出的內容：${lookups[0].body}`);
      const ids = response.verdict.findings.map((finding) => finding.id);
      expect(ids.includes('young_domain'), `沒有「網域剛註冊不久」：${ids.join(', ')}`);
      return `${LEVEL_TEXT[response.verdict.level]} ${response.verdict.score} 分；${response.verdict.findings.map((finding) => finding.title).join('、')}`;
    });

    // ---- latency --------------------------------------------------------------------------
    const latencySite = sites.B;
    await check('延遲', `首次與再次造訪 ${latencySite.host} 的偵測時間（${options.runs} 次）`, async () => {
      const page = await driver.newPage();
      const tabId = await driver.tabIdOf(page);
      await page.bringToFront();
      const url = demo.url(latencySite.host);
      const samples = { firstVerdict: [], firstWarning: [], cachedWarning: [], cachedReported: [] };
      for (let i = 0; i < options.runs; i++) {
        await driver.clearCaches();
        await page.goto('about:blank');
        let t0 = Date.now();
        let navigation = page.goto(url, { waitUntil: 'domcontentloaded', timeout: 20_000 }).catch((error) => error);
        const ready = await waitForVerdict(page, tabId, t0, isReady);
        const warned = ready.onWarning ? ready : await waitForVerdict(page, tabId, t0, isWarning);
        samples.firstVerdict.push(ready.ms);
        samples.firstWarning.push(warned.ms);
        await settle(navigation);
        await waitFor(() => driver.isWarningUrl(page.url()), { what: '首次造訪的警告頁' });

        await page.goto('about:blank');
        t0 = Date.now();
        navigation = page.goto(url, { waitUntil: 'domcontentloaded', timeout: 20_000 }).catch((error) => error);
        const cached = await waitForVerdict(page, tabId, t0, isWarning);
        samples.cachedWarning.push(cached.ms);
        await settle(navigation);
        await waitFor(() => driver.isWarningUrl(page.url()), { what: '再次造訪的警告頁' });
        const warning = await readWarning(page);
        expect(warning.elapsed.includes('快取'), `再次造訪不是由快取攔截：${warning.elapsed}`);
        samples.cachedReported.push(msOf(warning.elapsed));
      }
      await page.close();
      for (const [key, values] of Object.entries(samples)) latency[key] = { ...summarize(values), values };
      expect(latency.cachedWarning.p95 <= CACHED_P95_LIMIT_MS, `再次造訪 p95 ${latency.cachedWarning.p95} 毫秒，超過 ${CACHED_P95_LIMIT_MS} 毫秒`);
      return `首次 p50 ${latency.firstVerdict.p50}／p95 ${latency.firstVerdict.p95} 毫秒；快取 p50 ${latency.cachedWarning.p50}／p95 ${latency.cachedWarning.p95} 毫秒`;
    });

    // ---- frames for docs/images/demo-flow.gif --------------------------------------------
    if (options.frames) {
      await check('動畫', '錄製示範流程畫面（假銀行 → 警告 → 原因 → 離開；網店結帳不打擾）', async () => {
        await driver.clearCaches();
        const page = await driver.newPage();
        const tabId = await driver.tabIdOf(page);
        await page.bringToFront();
        const t0 = Date.now();
        const navigation = page.goto(demo.url(sites.A.host), { waitUntil: 'domcontentloaded' }).catch((error) => error);
        await waitForVerdict(page, tabId, t0, isWarning);
        await settle(navigation);
        await waitFor(() => driver.isWarningUrl(page.url()), { what: '警告頁' });
        await readWarning(page);
        await saveFrame(page, '02-warning.png', 'ScamSense 在輸入任何資料前就先攔截', 2);
        await page.evaluate(() => document.getElementById('ss-why').scrollIntoView({ block: 'start' }));
        await sleep(200);
        await saveFrame(page, '03-reasons.png', '用繁體中文說明為什麼可疑', 3);
        await page.evaluate(() => window.scrollTo(0, 0));
        await page.click('#ss-leave');
        await waitFor(() => /^chrome:\/\/new/.test(page.url()), { what: '新分頁' });
        await sleep(500);
        await saveFrame(page, '04-left.png', '按「離開此網站」，回到新分頁', 2);
        const checkout = await visit(sites.H, { page });
        await sleep(SETTLE_MS);
        await saveFrame(checkout.page, '05-checkout.png', `一般網店結帳頁：${LEVEL_TEXT[checkout.ready.verdict.level]}，不跳警告`, 3);
        writeFileSync(path.join(options.frames, 'frames.json'), `${JSON.stringify(frames, null, 2)}\n`);
        return `${frames.length} 張畫面 → ${options.frames}`;
      });
    }

    if (options.screenshots) {
      await check('截圖', 'docs/images 截圖皆為 1280×800 PNG', async () => {
        expect(screenshots.length === 6, `產生了 ${screenshots.length} 張截圖，應為 6 張`);
        for (const shot of screenshots) {
          expect(shot.size?.width === 1280 && shot.size?.height === 800, `${path.basename(shot.file)} 是 ${shot.size?.width}×${shot.size?.height}`);
        }
        return screenshots.map((shot) => path.relative(ROOT, shot.file)).join('、');
      });
    }
  } finally {
    await chrome?.close();
    await demo.close();
    await stub.close();
  }
  return { results, siteRows, latency, screenshots, frames, meta };
}

/**
 * popup.png: the extension popup over the page it describes, at 1280×800. The two
 * screenshots are combined in a blank Chrome page (DOM APIs only, data: URLs).
 */
async function composePopupShot(driver, background, foreground, file, screenshots) {
  const canvas = await driver.newPage();
  try {
    await canvas.evaluate((bg, fg) => {
      document.body.style.cssText = 'margin:0;width:1280px;height:800px;overflow:hidden;position:relative;background:#fff';
      const page = document.createElement('img');
      page.src = `data:image/png;base64,${bg}`;
      page.style.cssText = 'position:absolute;inset:0;width:1280px;height:800px';
      const popup = document.createElement('img');
      popup.src = `data:image/png;base64,${fg}`;
      popup.style.cssText = 'position:absolute;top:12px;right:16px;border:1px solid #dadce0;border-radius:8px;box-shadow:0 8px 24px rgba(0,0,0,.28)';
      document.body.append(page, popup);
    }, background.toString('base64'), foreground.toString('base64'));
    await canvas.waitForFunction(() => [...document.images].every((image) => image.complete && image.naturalWidth > 0));
    const buffer = Buffer.from(await canvas.screenshot({ type: 'png' }));
    writeFileSync(file, buffer);
    screenshots.push({ file, size: pngSize(buffer) });
  } finally {
    await canvas.close();
  }
}

const mark = (result) => (result.ok ? '✓' : result.known ? '⚠' : '✗');

function printSummary({ results, siteRows, latency, meta }) {
  const lines = [];
  lines.push('', `ScamSense 端對端測試結果（${meta.chrome ?? 'Chrome 未啟動'}，${meta.headless ? 'headless' : '有視窗'}）`);
  lines.push(`示範伺服器 ${meta.demoUrl}；測試用信譽服務 ${meta.stubUrl}`, '');
  if (siteRows.length > 0) {
    lines.push('示範頁：');
    lines.push(table(
      ['代號', '主機', '預期', '瀏覽器結果', '分數（瀏覽器／離線引擎）', '呈現', '徽章', '判斷耗時（毫秒）', '通過'],
      siteRows.map((row) => [row.code, row.host, LEVEL_TEXT[row.expected], row.actual, `${row.score}／${row.offline}`, row.ui, row.badge, row.ms, row.ok ? '✓' : '✗']),
    ), '');
  }
  const others = results.filter((result) => result.area !== '示範頁');
  if (others.length > 0) {
    lines.push('其他檢查：');
    lines.push(table(['類別', '項目', '通過', '說明'], others.map((result) => [result.area, result.name, mark(result), result.detail.slice(0, 160)])), '');
  }
  if (latency.firstVerdict) {
    lines.push(`延遲（${latency.firstVerdict.n} 次，從發出導覽到 SS_GET_TAB_VERDICT 回報結果，每 10 毫秒查詢一次）：`);
    const rows = [
      ['首次造訪：取得判斷結果', latency.firstVerdict],
      ['首次造訪：顯示警告頁', latency.firstWarning],
      ['再次造訪（快取）：顯示警告頁', latency.cachedWarning],
      ['再次造訪：擴充功能記錄的偵測耗時', latency.cachedReported],
    ];
    lines.push(table(['量測', 'p50', 'p95', '最小', '最大'], rows.map(([name, stats]) => [name, stats.p50, stats.p95, stats.min, stats.max])), '');
  }
  const failed = results.filter((result) => !result.ok && !result.known);
  const known = results.filter((result) => !result.ok && result.known);
  for (const failure of failed) lines.push(`✗ ${failure.area}／${failure.name}：${failure.detail}`);
  for (const issue of known) lines.push(`⚠ 已知問題（已回報，不計入失敗）：${issue.name}：${issue.detail}`);
  lines.push(`總計：通過 ${results.length - failed.length - known.length} 項，失敗 ${failed.length} 項，已知問題 ${known.length} 項。`, '');
  process.stdout.write(lines.join('\n'));
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n${USAGE}\n`);
    return 2;
  }
  if (options.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let report;
  try {
    report = await run(options);
  } catch (error) {
    process.stderr.write(`端對端測試無法執行：${error?.stack ?? error}\n`);
    return 2;
  }
  printSummary(report);
  if (options.json) {
    writeFileSync(options.json, `${JSON.stringify({ ...report.meta, sites: report.siteRows, checks: report.results, latency: report.latency }, null, 2)}\n`);
  }
  return report.results.length > 0 && report.results.every((result) => result.ok || result.known) ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then((code) => process.exit(code));
}
