#!/usr/bin/env node
/**
 * 真實詐騙網站實測（安裝與操作步驟：docs/live-study.md）
 *
 *   在平常的電腦上（不會連線到任何詐騙網站）
 *     node evaluation/live-study.mjs sample [--n 500] [--since 2026-11-01] [--seed TEXT]
 *     node evaluation/live-study.mjs pack
 *     node evaluation/live-study.mjs label [--port 8799]
 *     node evaluation/live-study.mjs report
 *     node evaluation/live-study.mjs selftest          只連本機示範頁
 *     node evaluation/live-study.mjs share [--people N [--workstation | --redo 第幾位]] 產生給組員的標記檔（--workstation：放工作站，用 SSH 連）
 *     node evaluation/live-study.mjs merge             合併 live-study/team/ 裡的標記檔
 *   只能在隔離的虛擬機裡
 *     node evaluation/live-study.mjs check
 *     node evaluation/live-study.mjs visit --isolated-vm [--limit N] [--concurrency 3]
 *
 * `visit` never clicks, types, submits or downloads. It keeps the collector's PageSignals
 * and one JPEG per page, and refuses to start when the isolation checks fail.
 */
import { execFile, spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

import { crawlAll, findChrome, launchBrowser } from './lib/crawler.mjs';
import { parseCsvObjects } from './lib/csv.mjs';
import { DATASET_COLUMNS, datasetByName, loadDataset, urlForRow } from './lib/datasets.mjs';
import { createEngines, ENGINE_VERSION, loadEngineData } from './lib/engine-setup.mjs';
import { LABELS, buildReport, isPrivateUrl, hostCandidates, isolationProblems, parseGateway, pickSample, probeTcp, reportMarkdown, shotName } from './lib/live-study.mjs';
import { SHARED, assignment, mergeLabels, teamPage } from './lib/live-team.mjs';
import { defang } from './lib/markdown.mjs';
import { readJsonl } from './lib/page-eval.mjs';
import { EVALUATION_DIR, REPO_ROOT, RESULTS_DIR } from './lib/paths.mjs';

const STUDY_DIR = path.join(EVALUATION_DIR, 'live-study');
const inDir = (dir) => ({
  sample: path.join(dir, 'sample.csv'),
  meta: path.join(dir, 'sample.json'),
  records: path.join(dir, 'records.jsonl'),
  shots: path.join(dir, 'shots'),
  labels: path.join(dir, 'labels.json'),
});
const files = inDir(STUDY_DIR);

class StudyError extends Error {}

const readJson = (file, fallback) => (existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : fallback);
const readRecords = (file) => (existsSync(file) ? readJsonl(file) : []);
function readSample() {
  if (!existsSync(files.sample)) throw new StudyError('找不到樣本，請先執行 sample。');
  return parseCsvObjects(readFileSync(files.sample, 'utf8'), { expectedColumns: DATASET_COLUMNS }).rows;
}
function intOption(value, name, min, max) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new StudyError(`--${name} 必須是 ${min} 到 ${max} 的整數。`);
  return n;
}
function writeAtomic(file, text) {
  writeFileSync(`${file}.tmp`, text);
  renameSync(`${file}.tmp`, file);
}

function sampleCommand({ n = '500', since = '2026-11-01', seed = 'scamsense-live-2026-12-22' }) {
  if (existsSync(files.sample)) throw new StudyError('樣本已存在。為避免看了結果再挑樣本，不會覆蓋；若尚未開始連線，請自行刪除 evaluation/live-study/ 再重抽。');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(since)) throw new StudyError('--since 格式為 YYYY-MM-DD。');
  const { rows } = loadDataset(datasetByName('165_dns_suspended'));
  const picked = pickSample(rows, { n: intOption(n, 'n', 1, 5000), seed, since });
  mkdirSync(STUDY_DIR, { recursive: true });
  const quote = (v) => (/[",\n\r]/.test(v) ? `"${v.replaceAll('"', '""')}"` : v);
  writeFileSync(files.sample, `${[DATASET_COLUMNS.join(','), ...picked.rows.map((r) => DATASET_COLUMNS.map((c) => quote(String(r[c] ?? ''))).join(','))].join('\n')}\n`);
  writeFileSync(files.meta, `${JSON.stringify({ seed, since, poolSize: picked.poolSize, n: picked.rows.length, sampledAt: new Date().toISOString(), engineVersion: ENGINE_VERSION }, null, 2)}\n`);
  console.log(`已從 ${picked.poolSize} 個測試期網域（${since} 起列管）抽出 ${picked.rows.length} 個。沒有連線到任何網站。`);
}

function packCommand() {
  readSample();
  const out = path.join(STUDY_DIR, 'scamsense-live.tar.gz');
  const items = ['package.json', 'package-lock.json', 'extension', 'demo', 'evaluation/lib', 'evaluation/live', 'evaluation/live-study.mjs', 'evaluation/live-study/sample.csv', 'evaluation/live-study/sample.json'];
  const run = spawnSync('tar', ['--exclude', '__pycache__', '--exclude', '.DS_Store', '-czf', out, ...items], { cwd: REPO_ROOT, env: { ...process.env, COPYFILE_DISABLE: '1' }, encoding: 'utf8' });
  if (run.status !== 0) throw new StudyError(`打包失敗：${run.stderr}`);
  console.log('已產生 evaluation/live-study/scamsense-live.tar.gz，用 scp 傳進 VM。');
}

/** A host that drops TCP probes silently still answers ping; without ping nothing is proven. */
function probePing(host) {
  return new Promise((resolve) => {
    execFile('ping', ['-n', '-c', '1', '-W', '2', host], { timeout: 5_000 }, (error) => {
      if (!error) resolve('open');
      else resolve(error.code === 'ENOENT' ? 'no-ping' : 'blocked');
    });
  });
}

async function checkIsolation() {
  const linux = process.platform === 'linux';
  const read = (file) => { try { return readFileSync(file, 'utf8'); } catch { return ''; } };
  const gateway = linux ? parseGateway(read('/proc/net/route')) : null;
  return isolationProblems({
    platform: process.platform,
    uid: process.getuid?.() ?? null,
    virt: linux ? String(spawnSync('systemd-detect-virt', ['--vm'], { encoding: 'utf8' }).stdout ?? '').trim() : '',
    mounts: linux ? read('/proc/mounts') : '',
    gateway,
    gatewayProbes: gateway ? await Promise.all(hostCandidates(gateway).flatMap((host) => [probePing(host), ...[22, 80, 5000].map((port) => probeTcp(host, port))])) : [],
  });
}

async function requireIsolation() {
  const problems = await checkIsolation();
  if (problems.length > 0) throw new StudyError(`隔離檢查未通過：\n- ${problems.join('\n- ')}`);
  console.log('隔離檢查通過。');
}

async function visitTargets(targets, dir, { concurrency, extraArgs = [], blockRequest, httpFallback, settleMs = 5_000 }) {
  const chromePath = findChrome();
  if (!chromePath) throw new StudyError('找不到 Chrome／Chromium，可用環境變數 CHROME_PATH 指定。');
  const { default: puppeteer } = await import('puppeteer-core');
  const out = inDir(dir);
  mkdirSync(out.shots, { recursive: true });
  // One browser per worker: Chrome stops drawing background tabs, so with several tabs in
  // one browser a screenshot can wait forever (seen in a VM without GPU acceleration).
  const browsers = [];
  const connected = () => browsers.every((b) => b.browser.connected);
  let stopping = false;
  const onSignal = () => { stopping = true; console.log('\n正在停止：處理完目前的頁面後結束，之後重跑會接續。'); };
  process.once('SIGINT', onSignal);
  let done = 0;
  try {
    for (let i = 0; i < Math.min(concurrency, targets.length); i += 1) {
      browsers.push(await launchBrowser(puppeteer, { chromePath, profileRoot: os.tmpdir(), extraArgs: ['--disable-gpu', ...extraArgs] }));
    }
    await Promise.all(browsers.map(({ browser, userAgent }, worker) => crawlAll(browser, userAgent, targets.filter((_, i) => i % browsers.length === worker), {
      concurrency: 1,
      timeoutMs: 25_000,
      settleMs,
      siteBudgetMs: 120_000,
      blockedResourceTypes: new Set(['media']),
      blockRequest,
      httpFallback,
      shouldStop: () => stopping || !connected(),
      afterCollect: async (page, record) => {
        try {
          // Not page.screenshot(): it has no time limit and would cost the collected signals.
          const client = await page.createCDPSession();
          const { data } = await client.send('Page.captureScreenshot', { format: 'jpeg', quality: 60 }, { timeout: 20_000 });
          writeFileSync(path.join(out.shots, shotName(record.domain)), Buffer.from(data, 'base64'));
          record.shot = true;
        } catch {
          record.shot = false; // a page without a screenshot is shown as such in `label`
        }
      },
      onRecord: (record) => {
        // A crashed browser says nothing about the site: leave it for the next run.
        // The same goes for the VM losing its own network.
        if (!record.signals && (!browser.connected || /ERR_INTERNET_DISCONNECTED|ERR_NETWORK_CHANGED/.test(JSON.stringify(record.attempts)))) return;
        appendFileSync(out.records, `${JSON.stringify({ ...record, visitedAt: new Date().toISOString() })}\n`);
        done += 1;
        console.log(`${done}/${targets.length} ${defang(record.domain)} ${record.signals ? '已載入' : `失敗（${record.errorKind}）`}${record.signals && !record.shot ? '，沒有截圖' : ''}（${Math.round(record.elapsedMs / 1000)} 秒）`);
      },
    })));
    if (!connected()) throw new StudyError('瀏覽器意外結束，請重跑同一個指令接續。');
  } finally {
    process.off('SIGINT', onSignal);
    await Promise.all(browsers.map((b) => b.close()));
  }
}

async function visitCommand(options) {
  if (!options['isolated-vm']) throw new StudyError('這個指令會連線到真實詐騙網站，只能在隔離的 VM 裡執行。確認後請加上 --isolated-vm。');
  await requireIsolation();
  const sample = readSample();
  const done = new Set(readRecords(files.records).map((r) => r.domain));
  let targets = sample.filter((r) => !done.has(r.domain)).map((r) => ({ dataset: 'live', domain: r.domain, url: urlForRow(r) }));
  if (options.limit !== undefined) targets = targets.slice(0, intOption(options.limit, 'limit', 1, 5000));
  console.log(`已完成 ${done.size}，這次處理 ${targets.length}。按 Ctrl+C 可中斷，之後會接續。`);
  if (targets.length > 0) {
    await visitTargets(targets, STUDY_DIR, { concurrency: intOption(options.concurrency ?? '3', 'concurrency', 1, 8), blockRequest: isPrivateUrl, httpFallback: true });
  }
  console.log('完成。把 records.jsonl 和 shots/ 傳回主機後執行 label。');
}

const LABEL_PAGE = `<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><title>實測標記</title>
<style>body{font:16px/1.5 system-ui;margin:24px auto;max-width:1100px;padding:0 16px}img{max-width:100%;max-height:68vh;border:1px solid #888;display:block}
button{font:inherit;padding:8px 14px;margin:8px 8px 8px 0}button[aria-pressed=true]{outline:3px solid #06c}p{margin:8px 0}</style>
<h1>實測標記</h1><p id="info" role="status"></p><div id="buttons"></div><img id="shot" alt="網站截圖">
<p>快速鍵：1–4 標記，← → 切換。判斷標準見 docs/live-study.md。</p><script src="/app.js"></script></html>`;
const LABEL_APP = `(async()=>{const s=await(await fetch('/items')).json();const $=id=>document.getElementById(id);const keys=Object.keys(s.names);
let i=Math.max(0,s.items.findIndex(x=>!x.label));if(!s.items.length){$('info').textContent='沒有可標記的頁面。';return;}
const buttons=keys.map((k,n)=>{const b=document.createElement('button');b.textContent=(n+1)+'. '+s.names[k];b.onclick=()=>save(k);$('buttons').append(b);return b;});
function show(){const x=s.items[i];$('info').textContent=(i+1)+' / '+s.items.length+'　已標記 '+s.items.filter(y=>y.label).length+'　'+x.name+(x.shot?'':'（沒有截圖，請選無法判斷）');
$('shot').hidden=!x.shot;if(x.shot)$('shot').src='/shot/'+i;buttons.forEach((b,n)=>b.setAttribute('aria-pressed',String(x.label===keys[n])));}
async function save(label){const at=i;const r=await fetch('/label',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({index:at,label})});
if(!r.ok){alert('儲存失敗');return;}s.items[at].label=label;if(i<s.items.length-1)i++;show();}
addEventListener('keydown',e=>{if(e.repeat)return;if(e.key==='ArrowLeft'&&i>0){i--;show();}else if(e.key==='ArrowRight'&&i<s.items.length-1){i++;show();}else if(keys[Number(e.key)-1])save(keys[Number(e.key)-1]);});show();})();`;

/** Local labelling page. Shows screenshots only, never the pages, scores or findings. */
export function createLabelServer(dir = STUDY_DIR) {
  const paths = inDir(dir);
  const items = readRecords(paths.records).filter((r) => r.signals);
  const labels = readJson(paths.labels, {});
  return http.createServer((req, res) => {
    const port = req.socket.localPort;
    const send = (status, body, type = 'text/plain; charset=utf-8') => {
      res.writeHead(status, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'" });
      res.end(body);
    };
    // Host check: another site cannot reach this server through DNS rebinding.
    if (req.headers.host !== `127.0.0.1:${port}`) return send(403, 'forbidden');
    if (req.method === 'GET' && req.url === '/') return send(200, LABEL_PAGE, 'text/html; charset=utf-8');
    if (req.method === 'GET' && req.url === '/app.js') return send(200, LABEL_APP, 'text/javascript; charset=utf-8');
    if (req.method === 'GET' && req.url === '/items') {
      return send(200, JSON.stringify({ names: LABELS, items: items.map((r) => ({ name: defang(r.domain), label: labels[r.domain] ?? null, shot: existsSync(path.join(paths.shots, shotName(r.domain))) })) }), 'application/json');
    }
    const shot = /^\/shot\/(\d{1,5})$/.exec(req.url);
    if (req.method === 'GET' && shot && items[Number(shot[1])]) {
      const file = path.join(paths.shots, shotName(items[Number(shot[1])].domain));
      return existsSync(file) ? send(200, readFileSync(file), 'image/jpeg') : send(404, 'not found');
    }
    if (req.method === 'POST' && req.url === '/label' && req.headers['content-type'] === 'application/json') {
      let body = '';
      req.on('data', (chunk) => { body += chunk; if (body.length > 1_000) req.destroy(); });
      req.on('end', () => {
        try {
          const { index, label } = JSON.parse(body);
          if (!Number.isInteger(index) || !items[index] || !Object.hasOwn(LABELS, label)) return send(400, 'bad request');
          labels[items[index].domain] = label;
          writeAtomic(paths.labels, `${JSON.stringify(labels, null, 2)}\n`);
          return send(200, 'ok');
        } catch {
          return send(400, 'bad request');
        }
      });
      return undefined;
    }
    return send(404, 'not found');
  });
}

function labelCommand({ port = '8799' }) {
  if (!existsSync(files.records)) throw new StudyError('找不到 records.jsonl，請先把 VM 的結果傳回 evaluation/live-study/。');
  const p = intOption(port, 'port', 1024, 65535);
  createLabelServer().listen(p, '127.0.0.1', () => console.log(`標記頁：http://127.0.0.1:${p}/（按 Ctrl+C 結束，標記會自動儲存）`));
}

const STUDY = '2026-12';
const loadedRecords = () => readRecords(files.records).filter((r) => r.signals);

/** Bundle for a shared workstation: pages, tokens and the server, reached through `ssh -L`. */
function packWorkstation(items, people) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'scamsense-label-'));
  try {
    const target = path.join(dir, 'scamsense-label');
    mkdirSync(target, { mode: 0o700 });
    const pages = Array.from({ length: people }, (_, i) => ({ who: i + 1, token: randomBytes(16).toString('hex'), ids: assignment(items.length, people, i + 1, SHARED).map((n) => items[n].id) }));
    for (const { who } of pages) writeFileSync(path.join(target, `page-${who}.html`), teamPage({ study: STUDY, items, people, who, remote: true }), { mode: 0o600 });
    writeFileSync(path.join(target, 'config.json'), JSON.stringify({ study: STUDY, people, port: 28799, pages }), { mode: 0o600 });
    copyFileSync(path.join(EVALUATION_DIR, 'live', 'label_server.py'), path.join(target, 'scamsense-label_server.py'));
    copyFileSync(path.join(EVALUATION_DIR, 'live', 'label.sh'), path.join(target, 'label.sh'));
    const run = spawnSync('tar', ['-czf', path.join(STUDY_DIR, 'scamsense-label.tar.gz'), '-C', dir, 'scamsense-label'], { env: { ...process.env, COPYFILE_DISABLE: '1' }, encoding: 'utf8' });
    if (run.status !== 0) throw new StudyError(`打包失敗：${run.stderr}`);
    writeFileSync(path.join(STUDY_DIR, 'label-links.txt'), pages.map((p) => `第 ${p.who} 位（${p.ids.length} 張）：http://127.0.0.1:8800/${p.token}/\n`).join(''), { mode: 0o600 });
    console.log(`已產生 scamsense-label.tar.gz 和 label-links.txt（${items.length} 張截圖，${people} 人）。`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function shareCommand({ people, workstation, redo }) {
  // Sorted by hash: an order unrelated to how fast or in which order the sites answered.
  const items = loadedRecords().map((r) => ({ shot: shotName(r.domain), name: defang(r.domain) }))
    .filter((x) => existsSync(path.join(files.shots, x.shot))).sort((a, b) => (a.shot < b.shot ? -1 : 1))
    .map((x) => ({ id: x.shot.replace('.jpg', ''), name: x.name, src: `data:image/jpeg;base64,${readFileSync(path.join(files.shots, x.shot)).toString('base64')}` }));
  if (items.length === 0) throw new StudyError('沒有可標記的截圖。');
  if (workstation) {
    // local-only.json: screenshots that must not be stored on a shared machine.
    const localOnly = new Set(readJson(path.join(STUDY_DIR, 'local-only.json'), []));
    packWorkstation(items.filter((x) => !localOnly.has(x.id)), intOption(people, 'people', 1, 20));
    return;
  }
  if (people !== undefined) {
    const total = intOption(people, 'people', 1, 20);
    if (redo !== undefined) {
      const who = intOption(redo, 'redo', 1, total);
      writeFileSync(path.join(STUDY_DIR, `scamsense-label-${who}-of-${total}-redo.html`), teamPage({ study: STUDY, items, people: total, who, redo: true }));
      console.log(`已產生第 ${who} 位的重標檔。`);
      return;
    }
    for (let who = 1; who <= total; who += 1) {
      // Labels this person already gave on the workstation are carried over.
      const saved = readJson(path.join(STUDY_DIR, `workstation-labels-${who}.json`), null);
      const initial = saved?.who === who && saved.people === total && saved.study === STUDY ? saved.labels : {};
      writeFileSync(path.join(STUDY_DIR, `scamsense-label-${who}-of-${total}.html`), teamPage({ study: STUDY, items, people: total, who, initial }));
    }
    console.log(`已產生 ${total} 個檔案：evaluation/live-study/scamsense-label-N-of-${total}.html。`);
    return;
  }
  writeFileSync(path.join(STUDY_DIR, 'scamsense-label.html'), teamPage({ study: STUDY, items }));
  console.log(`已產生 evaluation/live-study/scamsense-label.html（${items.length} 張截圖）。`);
}

async function mergeCommand() {
  // A running label page keeps its own copy and would overwrite the merged file.
  if (await probeTcp('127.0.0.1', 8799) === 'open') throw new StudyError('請先關閉標記頁（在它的分頁按 Ctrl+C）再合併。');
  const dir = path.join(STUDY_DIR, 'team');
  const names = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.json')) : [];
  if (names.length === 0) throw new StudyError('請把組員的 labels-*.json 放進 evaluation/live-study/team/。');
  const ids = new Map(loadedRecords().map((r) => [shotName(r.domain).replace('.jpg', ''), r.domain]));
  let merged;
  let firstRound = null;
  let decided = 0;
  try {
    const team = names.map((f) => readJson(path.join(dir, f)));
    // final-review.json: answers the team lead settled after seeing the disagreements.
    const review = readJson(path.join(STUDY_DIR, 'final-review.json'), null);
    const settled = review ? mergeLabels([review], ids).labels : {};
    decided = Object.keys(settled).length;
    merged = mergeLabels(team, ids, { ...settled, ...readJson(files.labels, {}) });
    // round1/: first files of people who labelled again, kept to report the first agreement too.
    const early = path.join(STUDY_DIR, 'round1');
    const old = existsSync(early) ? readdirSync(early).filter((f) => f.endsWith('.json')).map((f) => readJson(path.join(early, f))) : [];
    if (old.length) firstRound = mergeLabels([...team.filter((t) => !old.some((o) => o.who === t.who)), ...old], ids).agreement;
  } catch (error) {
    throw new StudyError(error.message);
  }
  writeAtomic(files.labels, `${JSON.stringify(merged.labels, null, 2)}\n`);
  const { compared, pairs, agreed } = merged.agreement;
  writeAtomic(path.join(STUDY_DIR, 'agreement.json'), `${JSON.stringify({ people: merged.people, revised: merged.revised, decided, firstRound, ...merged.agreement, conflicts: merged.conflicts.map(defang) }, null, 2)}\n`);
  console.log(`合併 ${names.length} 個檔案。共同標記 ${compared} 張，兩兩一致 ${agreed}/${pairs}${pairs ? `（${(100 * agreed / pairs).toFixed(1)}%）` : ''}。意見不同 ${merged.conflicts.length} 張，尚未標記共 ${merged.unlabelled} 張；請用 label 補完。`);
}

function reportCommand() {
  const sample = readSample();
  const engine = createEngines(loadEngineData()).withModel;
  const report = buildReport({ engine, sample, records: readRecords(files.records), labels: readJson(files.labels, {}), meta: { ...readJson(files.meta, {}), reportEngineVersion: ENGINE_VERSION }, agreement: readJson(path.join(STUDY_DIR, 'agreement.json'), null) });
  mkdirSync(RESULTS_DIR, { recursive: true });
  writeFileSync(path.join(RESULTS_DIR, 'live-study.json'), `${JSON.stringify({ ...report, missed: report.missed.map((m) => ({ ...m, domain: defang(m.domain) })) }, null, 2)}\n`);
  writeFileSync(path.join(RESULTS_DIR, 'live-study-summary.md'), reportMarkdown(report));
  console.log(`已寫入 evaluation/results/live-study-summary.md（已連線 ${report.visited}／${report.sampled}，未標記 ${report.labels.unlabelled}）`);
}

/** The same visit, label data and report code on the local demo pages only. */
async function selftestCommand() {
  const { startDemoServer } = await import('../demo/lib/demo-server.mjs');
  const { sites } = JSON.parse(readFileSync(path.join(REPO_ROOT, 'demo', 'sites', 'hosts.json'), 'utf8'));
  const dir = mkdtempSync(path.join(os.tmpdir(), 'scamsense-live-selftest-'));
  const demo = await startDemoServer({ port: 0, log: () => {} });
  try {
    const targets = sites.map((s) => ({ dataset: 'selftest', domain: s.analysedAs, url: demo.url(s.host) }));
    await visitTargets(targets, dir, { concurrency: 3, settleMs: 500, httpFallback: false, extraArgs: ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE *.localhost, EXCLUDE 127.0.0.1'] });
    const out = inDir(dir);
    // The engine sees the demo hosts without ".localhost", as in the extension's demo mode.
    const strip = (url) => { const u = new URL(url); return `https://${u.hostname.replace(/\.localhost$/, '')}${u.pathname}`; };
    const records = readRecords(out.records).map((r) => ({ ...r, url: strip(r.url), finalUrl: r.finalUrl && strip(r.finalUrl) }));
    const labels = Object.fromEntries(sites.map((s) => [s.analysedAs, s.kind === 'scam' ? 'scam' : 'other']));
    const report = buildReport({ engine: createEngines(loadEngineData()).withModel, sample: targets, records, labels });
    const scams = sites.filter((s) => s.kind === 'scam').length;
    const shots = records.filter((r) => existsSync(path.join(out.shots, shotName(r.domain)))).length;
    const ok = report.loaded === sites.length && shots === sites.length && report.scam.page.medium.n === scams && report.scam.page.medium.k === scams;
    console.log(`自我測試：載入 ${report.loaded}/${sites.length}，截圖 ${shots}/${sites.length}，示範詐騙頁達中風險 ${report.scam.page.medium.k}/${scams}`);
    if (!ok) throw new StudyError('自我測試未通過。');
    console.log('自我測試通過（只連線到本機示範頁）。');
  } finally {
    await demo.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

async function main(argv) {
  const [command, ...rest] = argv;
  const { values } = parseArgs({ args: rest, options: { n: { type: 'string' }, since: { type: 'string' }, seed: { type: 'string' }, limit: { type: 'string' }, people: { type: 'string' }, workstation: { type: 'boolean' }, redo: { type: 'string' }, concurrency: { type: 'string' }, port: { type: 'string' }, 'isolated-vm': { type: 'boolean' } } });
  const commands = { sample: sampleCommand, pack: packCommand, check: requireIsolation, visit: visitCommand, label: labelCommand, share: shareCommand, merge: mergeCommand, report: reportCommand, selftest: selftestCommand };
  if (!Object.hasOwn(commands, command ?? '')) throw new StudyError(`用法：node evaluation/live-study.mjs <${Object.keys(commands).join('|')}>，步驟見 docs/live-study.md`);
  await commands[command](values);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error instanceof StudyError ? error.message : error);
    process.exitCode = 1;
  });
}
