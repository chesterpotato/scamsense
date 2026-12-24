/**
 * Benign-site crawler used by evaluation/crawl.mjs (design spec §7).
 *
 * Opens the HOMEPAGE of popular benign sites in headless Chrome (puppeteer-core with
 * the locally installed Chrome, fresh temporary profile) and runs the extension's
 * real collector (extension/src/content/collector.js) in an isolated world, the
 * same way Chrome runs a content script, so that the page's own scripts cannot see
 * or modify it. Nothing is clicked, typed or submitted; downloads and pop-ups are
 * refused; images, media and fonts are not downloaded (the collector only reads
 * their URLs from the DOM).
 *
 * SAFETY: this module must never be given scam / phishing data. crawl.mjs refuses
 * such input files, `buildTargets` drops every target whose host appears in a scam
 * dataset, and every page aborts any request (navigation, redirect or sub-resource)
 * to a host that is, or is a subdomain of, a host or domain listed in a scam dataset
 * (defence in depth). Network prediction (DNS prefetch / preconnect) is disabled in
 * the fresh profile.
 */
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { COLLECTOR_PATH } from './paths.mjs';

export const DEFAULTS = Object.freeze({
  concurrency: 6,
  timeoutMs: 20_000,
  settleMs: 1_500,
  collectTimeoutMs: 10_000,
  /** Hard limit per site (navigation + settle + collection + fallback). */
  siteBudgetMs: 60_000,
  viewport: Object.freeze({ width: 1366, height: 900 }),
  acceptLanguage: 'zh-TW,zh;q=0.9,en-US;q=0.6,en;q=0.5',
});

const CHROME_CANDIDATES = [
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
];

const BLOCKED_RESOURCE_TYPES = new Set(['image', 'media', 'font']);
const HTML_TYPES = /^(?:text\/html|application\/xhtml\+xml)\b/i;

/** Path of an installed Chrome / Chromium, or null. */
export function findChrome(explicit = process.env.CHROME_PATH) {
  if (explicit) return existsSync(explicit) ? explicit : null;
  return CHROME_CANDIDATES.find((candidate) => existsSync(candidate)) ?? null;
}

/** Lower-case host without a leading "www." or a trailing dot. */
function bareHost(host) {
  return String(host).toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
}

/**
 * True when `host` or one of its parent domains (at least two labels) is in the set
 * of scam-list hosts / domains.
 * @param {string} host
 * @param {Set<string>} scamHosts  bare hosts and registrable domains of scam rows
 */
export function isListedHost(host, scamHosts) {
  if (!scamHosts || scamHosts.size === 0) return false;
  const labels = bareHost(host).split('.');
  for (let i = 0; i <= labels.length - 2; i += 1) {
    if (scamHosts.has(labels.slice(i).join('.'))) return true;
  }
  return false;
}

/** isListedHost() for a URL string; non-network URLs (data:, blob:) are never listed. */
export function isListedUrl(url, scamHosts) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:' && parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') return false;
  return isListedHost(parsed.hostname, scamHosts);
}

/**
 * Crawl targets of benign dataset rows, minus hosts that appear in a scam dataset.
 * @param {Array<{dataset: string, rows: object[]}>} benign
 * @param {Set<string>} scamHosts  bare hosts (no "www.") of all scam / phishing rows
 * @param {(row: object) => string} urlForRow
 * @returns {{targets: Array<{dataset: string, domain: string, url: string}>, excluded: Array<{dataset: string, domain: string}>}}
 */
export function buildTargets(benign, scamHosts, urlForRow) {
  const targets = [];
  const excluded = [];
  const seen = new Set();
  for (const { dataset, rows } of benign) {
    for (const row of rows) {
      const domain = String(row.domain ?? '').toLowerCase();
      if (domain === '' || seen.has(`${dataset}\t${domain}`)) continue;
      seen.add(`${dataset}\t${domain}`);
      const url = urlForRow(row);
      let host;
      try {
        host = new URL(url).hostname;
      } catch {
        continue;
      }
      if (isListedHost(domain, scamHosts) || isListedHost(host, scamHosts)) {
        excluded.push({ dataset, domain });
        continue;
      }
      targets.push({ dataset, domain, url });
    }
  }
  return { targets, excluded };
}

/** Failures caused by the crawling machine's own network, not by the site. */
export const LOCAL_NETWORK_ERRORS = /ERR_INTERNET_DISCONNECTED|ERR_NETWORK_CHANGED|ERR_NETWORK_IO_SUSPENDED|ERR_NAME_RESOLUTION_FAILED/;

/** True when a crawl record failed only because the local network was down. */
export function failedOnLocalNetwork(record) {
  if (record.signals !== null && record.signals !== undefined) return false;
  return [record.error, ...(record.attempts ?? []).map((a) => a.error)].some((message) => LOCAL_NETWORK_ERRORS.test(String(message ?? '')));
}

/** Maps a navigation error to a short failure kind. */
export function classifyError(error) {
  const message = String(error?.message ?? error);
  if (error?.name === 'TimeoutError' || /timeout|timed out/i.test(message)) return 'timeout';
  if (/ERR_NAME_NOT_RESOLVED|ERR_NAME_RESOLUTION_FAILED|DNS/i.test(message)) return 'dns';
  if (/ERR_CERT|ERR_SSL|SSL_PROTOCOL|ERR_BAD_SSL/i.test(message)) return 'tls';
  if (/ERR_BLOCKED_BY_CLIENT/i.test(message)) return 'blocked';
  if (/ERR_CONNECTION|ERR_ADDRESS_UNREACHABLE|ERR_EMPTY_RESPONSE|ERR_SOCKET|ERR_TUNNEL|ERR_NETWORK|ERR_INTERNET/i.test(message)) return 'connection';
  if (/ERR_ABORTED|ERR_BLOCKED|ERR_INVALID_RESPONSE|ERR_TOO_MANY_REDIRECTS|ERR_HTTP2|ERR_FAILED/i.test(message)) return 'aborted';
  return 'other';
}

function shortMessage(error) {
  return String(error?.message ?? error).split('\n')[0].slice(0, 200);
}

/** Expression evaluated in the isolated world: defines the collector and returns JSON. */
export function collectorExpression(source = readFileSync(COLLECTOR_PATH, 'utf8')) {
  return `${source}\n;JSON.stringify(globalThis.ScamSenseCollector.collectPageSignals(document, window));`;
}

/**
 * Runs the collector in a fresh isolated world of the page's main frame.
 * @returns {Promise<object>} PageSignals
 */
export async function collectInIsolatedWorld(page, expression, timeoutMs) {
  const client = await page.createCDPSession();
  try {
    const { frameTree } = await client.send('Page.getFrameTree');
    const { executionContextId } = await client.send('Page.createIsolatedWorld', {
      frameId: frameTree.frame.id,
      worldName: 'scamsense-eval-collector',
      grantUniveralAccess: false,
    });
    const { result, exceptionDetails } = await client.send('Runtime.evaluate', {
      expression,
      contextId: executionContextId,
      returnByValue: true,
      awaitPromise: false,
      timeout: timeoutMs,
    });
    if (exceptionDetails) throw new Error(`collector threw: ${exceptionDetails.exception?.description ?? exceptionDetails.text}`.slice(0, 200));
    if (typeof result?.value !== 'string') throw new Error('collector returned no data');
    return JSON.parse(result.value);
  } finally {
    await client.detach().catch(() => {});
  }
}

function withTimeout(promise, ms, label) {
  let timer;
  return Promise.race([
    promise.finally(() => clearTimeout(timer)),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(`${label} exceeded ${ms} ms`), { name: 'TimeoutError' })), ms);
    }),
  ]);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Starts headless Chrome with a fresh temporary profile.
 * @param {object} puppeteer  the puppeteer-core module
 * @param {{chromePath: string, profileRoot: string}} options
 * @returns {Promise<{browser: object, userAgent: string, profileDir: string, close: () => Promise<void>}>}
 */
export async function launchBrowser(puppeteer, { chromePath, profileRoot, extraArgs = [] }) {
  const profileDir = await mkdtemp(path.join(profileRoot, 'scamsense-crawl-'));
  // "Preload pages" off: no DNS prefetch / preconnect for links on visited pages.
  await mkdir(path.join(profileDir, 'Default'), { recursive: true });
  await writeFile(path.join(profileDir, 'Default', 'Preferences'), JSON.stringify({ net: { network_prediction_options: 2 } }), 'utf8');
  let browser = null;
  const close = async () => {
    if (browser !== null) await browser.close().catch(() => {});
    browser = null;
    await rm(profileDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 200 });
  };
  try {
    browser = await puppeteer.launch({
      executablePath: chromePath,
      headless: true,
      pipe: true,
      userDataDir: profileDir,
      args: ['--no-first-run', '--no-default-browser-check', '--use-mock-keychain', '--disable-extensions', '--disable-sync', '--disable-notifications', '--mute-audio', ...extraArgs],
    });
    const cdp = await browser.target().createCDPSession();
    await cdp.send('Browser.setDownloadBehavior', { behavior: 'deny' });
    const userAgent = (await browser.userAgent()).replace(/HeadlessChrome/g, 'Chrome');
    return { browser, userAgent, profileDir, close };
  } catch (error) {
    await close();
    throw error;
  }
}

/**
 * A new tab with the crawl settings. Requests to scam-list hosts are aborted and
 * counted in `guard` ({scamHosts, blockedRequests, mainFrameBlocked}).
 */
async function preparePage(browser, userAgent, guard) {
  const page = await browser.newPage();
  await page.setUserAgent(userAgent);
  await page.setViewport(DEFAULTS.viewport);
  await page.setExtraHTTPHeaders({ 'Accept-Language': DEFAULTS.acceptLanguage });
  page.on('dialog', (dialog) => dialog.dismiss().catch(() => {}));
  page.on('popup', (popup) => popup?.close().catch(() => {}));
  await page.setRequestInterception(true);
  page.on('request', (request) => {
    if (request.isInterceptResolutionHandled()) return;
    if (guard.blockRequest?.(request.url())) {
      guard.blockedRequests += 1;
      request.abort('blockedbyclient').catch(() => {});
    } else if (isListedUrl(request.url(), guard.scamHosts)) {
      guard.blockedRequests += 1;
      if (request.isNavigationRequest() && request.frame() === page.mainFrame()) guard.mainFrameBlocked = true;
      request.abort('blockedbyclient').catch(() => {});
    } else if ((guard.blockedResourceTypes ?? BLOCKED_RESOURCE_TYPES).has(request.resourceType())) {
      request.abort('blockedbyclient').catch(() => {});
    } else {
      request.continue().catch(() => {});
    }
  });
  return page;
}

/**
 * Visits one homepage and collects its PageSignals.
 * @param {object} browser
 * @param {string} userAgent
 * @param {{dataset: string, domain: string, url: string}} target
 * @param {object} [options]
 * @param {Set<string>} [options.scamHosts]  hosts / domains never to be requested
 * @param {Set<string>} [options.blockedResourceTypes]  default: images, media, fonts
 * @param {(url: string) => boolean} [options.blockRequest]  extra requests to abort
 * @param {boolean} [options.httpFallback]  also try http:// when https:// cannot connect
 * @param {(page: object, record: object) => Promise<void>} [options.afterCollect]  runs once signals were collected (live study: screenshot)
 * @returns {Promise<object>} crawl record {dataset, domain, url, finalUrl, status, contentType, timedOut, signals, error, errorKind, attempts, blockedRequests, elapsedMs}
 */
export async function crawlOne(browser, userAgent, target, { timeoutMs = DEFAULTS.timeoutMs, settleMs = DEFAULTS.settleMs, collectTimeoutMs = DEFAULTS.collectTimeoutMs, expression, scamHosts = new Set(), state = {}, blockedResourceTypes, blockRequest, httpFallback = false, afterCollect } = {}) {
  const started = Date.now();
  const record = { dataset: target.dataset, domain: target.domain, url: target.url, finalUrl: null, status: null, contentType: null, timedOut: false, signals: null, error: null, errorKind: null, attempts: [], blockedRequests: 0 };
  if (isListedUrl(target.url, scamHosts)) {
    return { ...record, error: 'listed host', errorKind: 'listed_host', elapsedMs: 0 };
  }
  const candidates = [target.url];
  const { hostname } = new URL(target.url);
  if (!hostname.startsWith('www.') && new URL(target.url).pathname === '/') candidates.push(`https://www.${hostname}/`);
  if (httpFallback && target.url.startsWith('https:')) candidates.push(target.url.replace(/^https:/, 'http:'));

  let page = null;
  const guard = { scamHosts, blockedRequests: 0, mainFrameBlocked: false, blockedResourceTypes, blockRequest };
  try {
    for (const url of candidates) {
      if (page !== null) await page.close().catch(() => {});
      guard.mainFrameBlocked = false;
      page = await preparePage(browser, userAgent, guard);
      state.page = page; // lets the caller close it when the site budget runs out
      let response = null;
      let navError = null;
      try {
        response = await page.goto(url, { waitUntil: 'load', timeout: timeoutMs });
      } catch (error) {
        navError = error;
      }
      const kind = guard.mainFrameBlocked ? 'listed_host' : navError === null ? null : classifyError(navError);
      record.attempts.push({ url, error: navError === null ? null : shortMessage(navError), errorKind: kind });
      if (kind === 'listed_host') {
        // The site redirected to a scam-list host: the request was aborted, nothing is collected.
        record.error = 'redirected to a listed host (aborted)';
        record.errorKind = kind;
        break;
      }
      if (navError !== null && kind !== 'timeout') {
        record.error = shortMessage(navError);
        record.errorKind = kind;
        if (kind === 'dns' || kind === 'connection' || kind === 'tls') continue; // try the www. host
        break;
      }
      // Loaded, or timed out while loading: collect what is there.
      record.error = null;
      record.errorKind = null;
      record.timedOut = kind === 'timeout';
      await sleep(settleMs);
      record.finalUrl = page.url();
      record.status = response?.status() ?? null;
      record.contentType = response?.headers()['content-type'] ?? null;
      if (!/^https?:/.test(record.finalUrl)) {
        record.error = 'page did not load';
        record.errorKind = record.timedOut ? 'timeout' : 'aborted';
        break;
      }
      if (record.contentType !== null && !HTML_TYPES.test(record.contentType)) {
        record.error = `non-HTML response (${record.contentType.slice(0, 60)})`;
        record.errorKind = 'non_html';
        break;
      }
      try {
        record.signals = await collectInIsolatedWorld(page, expression, collectTimeoutMs);
        if (afterCollect) await afterCollect(page, record);
      } catch (error) {
        record.error = shortMessage(error);
        record.errorKind = record.timedOut ? 'timeout' : 'collector';
      }
      if (guard.mainFrameBlocked) {
        // A later client-side navigation to a listed host was aborted: discard the page.
        record.signals = null;
        record.error = 'navigated to a listed host (aborted)';
        record.errorKind = 'listed_host';
      }
      break;
    }
  } finally {
    if (page !== null) await page.close().catch(() => {});
  }
  record.blockedRequests = guard.blockedRequests; // across all attempts
  record.elapsedMs = Date.now() - started;
  return record;
}

/**
 * Crawls targets with a fixed-size worker pool.
 * @param {object} browser
 * @param {string} userAgent
 * @param {Array<object>} targets
 * @param {object} options
 * @param {number} [options.concurrency]
 * @param {(record: object) => void} options.onRecord  called once per target (in completion order)
 * @param {() => boolean} [options.shouldStop]
 */
export async function crawlAll(browser, userAgent, targets, { concurrency = DEFAULTS.concurrency, onRecord, shouldStop = () => false, ...siteOptions }) {
  const expression = siteOptions.expression ?? collectorExpression();
  let next = 0;
  const budget = siteOptions.siteBudgetMs ?? DEFAULTS.siteBudgetMs;
  const worker = async () => {
    while (next < targets.length && !shouldStop()) {
      const target = targets[next++];
      const state = { page: null };
      let record;
      try {
        record = await withTimeout(crawlOne(browser, userAgent, target, { ...siteOptions, expression, state }), budget, 'site budget');
      } catch (error) {
        await state.page?.close().catch(() => {});
        record = { dataset: target.dataset, domain: target.domain, url: target.url, finalUrl: null, status: null, contentType: null, timedOut: true, signals: null, error: shortMessage(error), errorKind: classifyError(error), attempts: [], blockedRequests: 0, elapsedMs: budget };
      }
      onRecord(record);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, targets.length)) }, worker));
}
