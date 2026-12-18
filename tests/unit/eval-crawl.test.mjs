/**
 * Safety and plumbing of the benign-site crawler (evaluation/crawl.mjs,
 * evaluation/lib/crawler.mjs) WITHOUT starting Chrome or touching the network:
 * scam lists are refused, listed hosts are never targeted, every request to a listed
 * host (redirect or sub-resource) is aborted, the temporary profile is created with
 * network prediction off and deleted afterwards. Browser and pages are fakes.
 *
 * Run: node --test tests/unit/eval-crawl.test.mjs
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { CrawlInputError, loadScamHosts, readDone, resolveInputs } from '../../evaluation/crawl.mjs';
import { buildTargets, classifyError, collectorExpression, crawlOne, failedOnLocalNetwork, isListedHost, isListedUrl, launchBrowser } from '../../evaluation/lib/crawler.mjs';
import { DATASET_COLUMNS, urlForRow } from '../../evaluation/lib/datasets.mjs';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const tmp = mkdtempSync(path.join(os.tmpdir(), 'scamsense-crawltest-'));
after(() => rmSync(tmp, { recursive: true, force: true }));

const csv = (rows) => [DATASET_COLUMNS.join(','), ...rows.map((r) => DATASET_COLUMNS.map((c) => r[c] ?? '').join(','))].join('\n') + '\n';
writeFileSync(path.join(tmp, 'tranco_top1000.csv'), csv([{ domain: 'good.example', host: 'good.example', rank: '1' }, { domain: 'scam-a.example', host: 'scam-a.example', rank: '2' }]));
writeFileSync(path.join(tmp, '165_dns_suspended.csv'), csv([{ domain: 'scam-a.example', host: 'www.scam-a.example', listed_date: '2026-10-01' }, { domain: 'platform.example', host: 'evil.platform.example' }]));

describe('input guard', () => {
  test('scam and phishing lists are refused by name, whatever they contain', () => {
    for (const name of ['165_dns_suspended', '165_fake_investment', 'moda_fraud_urls', 'openphish', 'phishtank']) {
      assert.throws(() => resolveInputs({ datasets: [name], inputs: [], datasetsDir: tmp }), CrawlInputError, name);
    }
    for (const file of [path.join(tmp, 'x165.csv'), path.join(tmp, 'MODA-copy.csv'), path.join(tmp, 'my_openphish.csv'), path.join(tmp, 'PhishTank.csv')]) {
      assert.throws(() => resolveInputs({ datasets: [], inputs: [file], datasetsDir: tmp }), /拒絕爬取詐騙／釣魚清單/, file);
    }
    assert.throws(() => resolveInputs({ datasets: ['nope'], inputs: [], datasetsDir: tmp }), /未知的資料集/);
  });

  test('benign lists are accepted; custom files need a domain column', () => {
    const [tranco] = resolveInputs({ datasets: ['tranco_top1000'], inputs: [], datasetsDir: tmp });
    assert.equal(tranco.rows.length, 2);
    writeFileSync(path.join(tmp, 'mine.csv'), 'domain\nexample.org\n');
    writeFileSync(path.join(tmp, 'bad.csv'), 'site\nexample.org\n');
    assert.deepEqual(resolveInputs({ datasets: [], inputs: [path.join(tmp, 'mine.csv')], datasetsDir: tmp })[0], { dataset: 'mine', rows: [{ domain: 'example.org' }] });
    assert.throws(() => resolveInputs({ datasets: [], inputs: [path.join(tmp, 'bad.csv')], datasetsDir: tmp }), /缺少 domain/);
  });

  test('the CLI exits with code 2 on a scam list (before any browser is started)', () => {
    for (const args of [['--datasets', 'moda_fraud_urls', '--dry-run'], ['--input', path.join(tmp, 'x165.csv'), '--dry-run']]) {
      const run = spawnSync(process.execPath, [path.join(ROOT, 'evaluation', 'crawl.mjs'), ...args], { encoding: 'utf8', timeout: 60_000 });
      assert.equal(run.status, 2, run.stderr);
      assert.match(run.stderr, /拒絕/);
    }
  });
});

describe('listed hosts', () => {
  const scamHosts = loadScamHosts({ datasetsDir: tmp });

  test('scam hosts are read as bare strings from the scam datasets present', () => {
    assert.deepEqual([...scamHosts].sort(), ['evil.platform.example', 'platform.example', 'scam-a.example']);
  });

  test('a host is listed when it or a parent domain is listed', () => {
    assert.equal(isListedHost('www.scam-a.example', scamHosts), true);
    assert.equal(isListedHost('cdn.platform.example', scamHosts), true);
    assert.equal(isListedHost('SCAM-A.EXAMPLE.', scamHosts), true);
    assert.equal(isListedHost('scam-a.example.good.example', scamHosts), false);
    assert.equal(isListedHost('notscam-a.example', scamHosts), false);
    assert.equal(isListedHost('example', new Set(['example'])), false);
    assert.equal(isListedHost('anything.example', new Set()), false);
    assert.equal(isListedUrl('https://www.scam-a.example/x', scamHosts), true);
    assert.equal(isListedUrl('wss://platform.example/socket', scamHosts), true);
    assert.equal(isListedUrl('data:text/html,scam-a.example', scamHosts), false);
    assert.equal(isListedUrl('not a url', scamHosts), false);
  });

  test('buildTargets leaves out listed domains and listed URL hosts', () => {
    const benign = [{ dataset: 'd', rows: [{ domain: 'good.example' }, { domain: 'good.example' }, { domain: 'scam-a.example' }, { domain: 'sub.platform.example' }, { domain: 'other.example', url: 'https://www.scam-a.example/' }] }];
    const { targets, excluded } = buildTargets(benign, scamHosts, urlForRow);
    assert.deepEqual(targets, [{ dataset: 'd', domain: 'good.example', url: 'https://good.example/' }]);
    assert.deepEqual(excluded.map((e) => e.domain), ['scam-a.example', 'sub.platform.example', 'other.example']);
  });
});

describe('resume', () => {
  test('sites with a record are skipped; local network failures can be retried', () => {
    const file = path.join(tmp, 'resume.jsonl');
    const lines = [
      { domain: 'a.example', signals: { v: 1 }, error: null, attempts: [] },
      { domain: 'b.example', signals: null, error: 'net::ERR_NAME_NOT_RESOLVED at https://b.example/', attempts: [] },
      { domain: 'c.example', signals: null, error: 'net::ERR_INTERNET_DISCONNECTED at https://c.example/', attempts: [] },
      { domain: 'd.example', signals: null, error: 'net::ERR_INTERNET_DISCONNECTED at https://d.example/', attempts: [] },
      { domain: 'd.example', signals: { v: 1 }, error: null, attempts: [] }, // retried later: done
    ];
    writeFileSync(path.join(tmp, 'resume.jsonl'), `${lines.map((l) => JSON.stringify(l)).join('\n')}\n{"cut`);
    assert.deepEqual([...readDone(file)].sort(), ['a.example', 'b.example', 'c.example', 'd.example']);
    assert.deepEqual([...readDone(file, { retryNetworkErrors: true })].sort(), ['a.example', 'b.example', 'd.example']);
    assert.equal(readDone(path.join(tmp, 'missing.jsonl')).size, 0);
    assert.equal(failedOnLocalNetwork({ signals: null, error: 'x', attempts: [{ error: 'net::ERR_NETWORK_CHANGED' }] }), true);
    assert.equal(failedOnLocalNetwork({ signals: { v: 1 }, error: 'net::ERR_NETWORK_CHANGED', attempts: [] }), false);
  });
});

describe('navigation errors', () => {
  test('are mapped to short kinds', () => {
    assert.equal(classifyError(Object.assign(new Error('x'), { name: 'TimeoutError' })), 'timeout');
    assert.equal(classifyError(new Error('net::ERR_NAME_NOT_RESOLVED at https://a.example/')), 'dns');
    assert.equal(classifyError(new Error('net::ERR_CERT_DATE_INVALID at https://a.example/')), 'tls');
    assert.equal(classifyError(new Error('net::ERR_BLOCKED_BY_CLIENT at https://a.example/')), 'blocked');
    assert.equal(classifyError(new Error('net::ERR_CONNECTION_REFUSED at https://a.example/')), 'connection');
    assert.equal(classifyError(new Error('net::ERR_ADDRESS_UNREACHABLE at https://a.example/')), 'connection');
    assert.equal(classifyError(new Error('net::ERR_ABORTED at https://a.example/')), 'aborted');
    assert.equal(classifyError(new Error('something else')), 'other');
  });

  test('the collector expression wraps the real collector and returns JSON', () => {
    const expression = collectorExpression();
    assert.ok(expression.startsWith(readFileSync(path.join(ROOT, 'extension', 'src', 'content', 'collector.js'), 'utf8')));
    assert.match(expression, /JSON\.stringify\(globalThis\.ScamSenseCollector\.collectPageSignals\(document, window\)\);$/);
  });
});

/** A fake puppeteer page: `script(emit)` plays requests during goto(). */
function fakeBrowser(script) {
  const log = { pages: 0, aborted: [], continued: [] };
  const browser = {
    async newPage() {
      log.pages += 1;
      const handlers = {};
      const mainFrame = { id: 'main' };
      let current = 'about:blank';
      const page = {
        setUserAgent: async () => {},
        setViewport: async () => {},
        setExtraHTTPHeaders: async () => {},
        setRequestInterception: async () => {},
        on: (event, handler) => {
          handlers[event] = handler;
        },
        mainFrame: () => mainFrame,
        url: () => current,
        close: async () => {},
        async goto(url) {
          const emit = (requestUrl, { navigation = false, type = 'document' } = {}) => {
            let handled = false;
            handlers.request({
              url: () => requestUrl,
              isNavigationRequest: () => navigation,
              frame: () => mainFrame,
              resourceType: () => type,
              isInterceptResolutionHandled: () => handled,
              abort: async () => {
                handled = true;
                log.aborted.push(requestUrl);
              },
              continue: async () => {
                handled = true;
                log.continued.push(requestUrl);
              },
            });
          };
          current = url;
          return script(emit, url);
        },
        createCDPSession: async () => ({
          send: async (method) => {
            if (method === 'Page.getFrameTree') return { frameTree: { frame: { id: 'main' } } };
            if (method === 'Page.createIsolatedWorld') return { executionContextId: 7 };
            if (method === 'Runtime.evaluate') return { result: { value: JSON.stringify({ collected: true }) } };
            return {};
          },
          detach: async () => {},
        }),
      };
      return page;
    },
  };
  return { browser, log };
}

describe('crawlOne request guard (fake browser)', () => {
  const scamHosts = new Set(['google.example', 'tagmanager.example']);
  const options = { settleMs: 0, timeoutMs: 1000, expression: '1', scamHosts };
  const html = { status: () => 200, headers: () => ({ 'content-type': 'text/html; charset=utf-8' }) };

  test('a homepage that redirects to a listed host is aborted and not collected', async () => {
    const { browser, log } = fakeBrowser(async (emit, url) => {
      emit(url, { navigation: true });
      emit('https://www.google.example/?zx=1', { navigation: true });
      throw new Error('net::ERR_BLOCKED_BY_CLIENT at https://www.google.example/?zx=1');
    });
    const record = await crawlOne(browser, 'UA', { dataset: 'd', domain: 'redirector.example', url: 'https://redirector.example/' }, options);
    assert.equal(record.errorKind, 'listed_host');
    assert.equal(record.signals, null);
    assert.equal(record.blockedRequests, 1);
    assert.equal(log.pages, 1, 'no www. fallback after a listed redirect');
    assert.deepEqual(log.aborted, ['https://www.google.example/?zx=1']);
  });

  test('sub-resources on listed hosts are aborted, the page is still collected', async () => {
    const { browser, log } = fakeBrowser(async (emit, url) => {
      emit(url, { navigation: true });
      emit('https://tagmanager.example/gtm.js', { type: 'script' });
      emit('https://cdn.good.example/logo.png', { type: 'image' });
      emit('https://cdn.good.example/app.js', { type: 'script' });
      return html;
    });
    const record = await crawlOne(browser, 'UA', { dataset: 'd', domain: 'good.example', url: 'https://good.example/' }, options);
    assert.equal(record.errorKind, null);
    assert.deepEqual(record.signals, { collected: true });
    assert.equal(record.blockedRequests, 1);
    assert.deepEqual(log.aborted, ['https://tagmanager.example/gtm.js', 'https://cdn.good.example/logo.png']);
    assert.deepEqual(log.continued, ['https://good.example/', 'https://cdn.good.example/app.js']);
  });

  test('a listed target is never opened', async () => {
    const { browser, log } = fakeBrowser(async () => html);
    const record = await crawlOne(browser, 'UA', { dataset: 'd', domain: 'google.example', url: 'https://www.google.example/' }, options);
    assert.equal(record.errorKind, 'listed_host');
    assert.equal(log.pages, 0);
  });
});

describe('temporary profile', () => {
  test('is created with network prediction off, downloads denied, and deleted on close', async () => {
    const sent = [];
    let launchOptions = null;
    const fakePuppeteer = {
      async launch(opts) {
        launchOptions = opts;
        return {
          target: () => ({ createCDPSession: async () => ({ send: async (method, params) => sent.push([method, params]) }) }),
          userAgent: async () => 'Mozilla/5.0 HeadlessChrome/140.0.0.0 Safari/537.36',
          close: async () => {},
        };
      },
    };
    const session = await launchBrowser(fakePuppeteer, { chromePath: '/nonexistent/chrome', profileRoot: tmp });
    assert.equal(launchOptions.userDataDir, session.profileDir);
    assert.equal(launchOptions.headless, true);
    assert.ok(launchOptions.args.includes('--disable-extensions'));
    assert.deepEqual(JSON.parse(readFileSync(path.join(session.profileDir, 'Default', 'Preferences'), 'utf8')), { net: { network_prediction_options: 2 } });
    assert.deepEqual(sent, [['Browser.setDownloadBehavior', { behavior: 'deny' }]]);
    assert.doesNotMatch(session.userAgent, /Headless/);
    await session.close();
    assert.equal(existsSync(session.profileDir), false);
  });
});
