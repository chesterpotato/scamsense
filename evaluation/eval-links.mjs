#!/usr/bin/env node
/**
 * Reproducible offline evaluation of ScamSense v1.1.0 pre-click link warnings
 * (`extension/src/core/link-analyzer.js` + bundled 165 index).
 *
 * All URLs are handled strictly as strings; no network request is ever made.
 * Outputs:
 *   evaluation/results/v1.1/link-eval.json
 *   evaluation/results/v1.1/link-eval.md
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { JSDOM } from 'jsdom';

import { openIndex } from '../extension/src/background/offline-index.js';
import { analyzeLink } from '../extension/src/core/link-analyzer.js';
import { datasetByName, loadDataset } from './lib/datasets.mjs';
import { createEngine, ENGINE_VERSION, loadEngineData } from './lib/engine-setup.mjs';
import { EXTENSION_DATA_DIR, REPO_ROOT } from './lib/paths.mjs';
import { proportion, summarizeLatency } from './lib/stats.mjs';

const DEFAULT_OUT_DIR = path.join(REPO_ROOT, 'evaluation', 'results', 'v1.1');
const LOCAL_BLOCKLIST_HIT = Object.freeze({ listed: true, sources: Object.freeze(['165_local']) });
const FIXED_NOW = Date.parse('2026-12-18T00:00:00Z');

function pct(prop) {
  if (!prop || prop.rate === null) return '—';
  const r = (prop.rate * 100).toFixed(1);
  const [lo, hi] = prop.ci95.map((v) => (v * 100).toFixed(1));
  return `${r}%（${lo}–${hi}%）`;
}

/**
 * Evaluates a single link item `{ host, label, context, userinfo?, decoy? }` using the
 * exact same pipeline as `background.js#checkLinks`.
 */
export async function evaluateSingleLink(engine, has165, rawItem, { sensitivity = 'balanced', demoMode = false } = {}) {
  const item = {
    host: rawItem.host.toLowerCase(),
    label: rawItem.label ?? '',
    context: rawItem.context ?? '',
    userinfo: Boolean(rawItem.userinfo),
    decoy: Boolean(rawItem.decoy),
  };
  const url = `https://${item.host}/`;
  const parsed = engine.parseHost(url, { demoMode });
  if (parsed.skip) return null;
  const started = performance.now();
  const listed = has165 ? await has165(parsed.hostname) : false;
  const base = engine.analyze({
    url,
    signals: null,
    reputation: null,
    context: {
      sensitivity,
      demoMode,
      userAllowlisted: false,
      localBlocklist: listed ? LOCAL_BLOCKLIST_HIT : null,
      now: FIXED_NOW,
    },
  });
  const verdict = analyzeLink(engine, item, base, listed, sensitivity);
  const elapsedMs = performance.now() - started;
  return { verdict, elapsedMs };
}

function extractBenignDemoLinks() {
  const hostsJson = JSON.parse(readFileSync(path.join(REPO_ROOT, 'demo', 'sites', 'hosts.json'), 'utf8'));
  const benignSites = hostsJson.sites.filter((s) => s.kind === 'benign');
  const items = [];
  for (const site of benignSites) {
    const htmlPath = path.join(REPO_ROOT, 'demo', 'sites', site.site, 'index.html');
    const dom = new JSDOM(readFileSync(htmlPath, 'utf8'), { url: `http://${site.host}/` });
    for (const a of dom.window.document.querySelectorAll('a[href]')) {
      const rawHref = a.getAttribute('href') ?? '';
      if (!rawHref || rawHref.startsWith('#') || rawHref.startsWith('javascript:')) continue;
      let parsed;
      try {
        parsed = new URL(rawHref, `http://${site.host}/`);
      } catch {
        continue;
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
      const host = parsed.hostname.endsWith('.localhost')
        ? parsed.hostname.slice(0, -'.localhost'.length)
        : parsed.hostname;
      if (!host.includes('.')) continue;
      const label = (a.textContent ?? '').replace(/\s+/g, ' ').trim().slice(0, 350);
      const block = a.closest('p, li, td, article, section, div') ?? a;
      const context = (block.textContent ?? '').replace(/\s+/g, ' ').trim().slice(0, 400);
      items.push({ id: `demo:${site.code}:${host}:${items.length}`, host, label, context });
    }
  }
  return items;
}

export async function runLinkEvaluation({ dataDir = EXTENSION_DATA_DIR } = {}) {
  const data = loadEngineData({ dataDir });
  const engine = createEngine(data);
  const meta165 = JSON.parse(readFileSync(path.join(dataDir, '165.json'), 'utf8'));
  const bin165 = readFileSync(path.join(dataDir, '165.bin'));
  const has165 = await openIndex(bin165, meta165);

  const brandByDomain = new Map();
  for (const b of data.brands.brands) {
    for (const d of [...b.domains, ...(b.infraDomains ?? [])]) brandByDomain.set(d, b);
  }

  // ---- Benign link slices ----
  const trancoRows = loadDataset(datasetByName('tranco_top1000')).rows;
  const trancoLinks = trancoRows.map((row, idx) => {
    const host = row.host || row.domain;
    const brand = brandByDomain.get(row.domain);
    const label = idx % 2 === 0 ? host : (brand ? `${brand.name} 官方網站` : '前往網站查看詳情');
    const context = brand ? `相關連結：${brand.name} 官方服務首頁` : '參考資料與延伸閱讀連結';
    return { id: `tranco:${row.domain}`, host, label, context };
  });

  const twRows = loadDataset(datasetByName('tw_sites')).rows;
  const twLinks = twRows.map((row, idx) => {
    const host = row.host || row.domain;
    const brand = brandByDomain.get(row.domain);
    const isGov = row.domain.endsWith('.gov.tw');
    const label = brand
      ? `${brand.name}`
      : isGov
        ? '政府機關公開資訊查詢'
        : idx % 2 === 0
          ? `www.${row.domain}`
          : '查看最新公告與服務說明';
    const context = brand
      ? `前往 ${brand.name} 官方網站辦理線上業務`
      : isGov
        ? '機關網站與便民服務連結'
        : '台灣常用網站導覽連結';
    return { id: `tw:${row.domain}`, host, label, context };
  });

  const brandOfficialLinks = data.brands.brands.map((b) => ({
    id: `brand_official:${b.id}`,
    host: `www.${b.domains[0]}`,
    label: `${b.name} 網路服務登入`,
    context: `請至 ${b.name} 官方網站登入查詢帳戶資訊。`,
  }));

  const dottedAndSocialLinks = [
    { id: 'edge:efingo', host: 'www.esunbank.com.tw', label: 'e.Fingo', context: '玉山銀行 e.Fingo 數位會員權益說明' },
    { id: 'edge:nodejs', host: 'nodejs.org', label: 'Node.js', context: '下載 Node.js LTS 執行環境' },
    { id: 'edge:vuejs', host: 'vuejs.org', label: 'Vue.js', context: '前端框架 Vue.js 官方文件' },
    { id: 'edge:nextjs', host: 'nextjs.org', label: 'Next.js', context: 'React 框架 Next.js 教學' },
    { id: 'edge:chartjs', host: 'www.chartjs.org', label: 'Chart.js', context: '資料視覺化圖表庫 Chart.js' },
    { id: 'edge:nuxtjs', host: 'nuxt.com', label: 'Nuxt.js', context: '全端開發工具 Nuxt.js' },
    { id: 'edge:threejs', host: 'threejs.org', label: 'Three.js', context: 'WebGL 3D 繪圖函式庫 Three.js' },
    { id: 'edge:yt-npa', host: 'www.youtube.com', label: '內政部警政署宣導影片', context: '觀看 165 反詐騙宣導短片' },
    { id: 'edge:fb-cathay', host: 'www.facebook.com', label: '國泰世華銀行粉絲專頁', context: '追蹤官方社群最新活動資訊' },
    { id: 'edge:ig-shopee', host: 'www.instagram.com', label: '蝦皮購物官方 IG', context: '官方社群穿搭與優惠分享' },
    { id: 'edge:pinkoi', host: 'www.pinkoi.com', label: 'Pinkoi 設計館', context: '逛逛台灣原創設計商品' },
    { id: 'edge:104', host: 'www.104.com.tw', label: '104人力銀行', context: '查詢最新職缺與履歷投遞' },
    { id: 'edge:1111', host: 'www.1111.com.tw', label: '1111人力銀行', context: '找工作與職涯專區' },
    { id: 'edge:metro', host: 'web.metro.taipei', label: '台北捷運路網圖', context: '查詢台北捷運首末班車時間' },
    ...extractBenignDemoLinks(),
  ];

  // ---- Scam / Phishing link slices ----
  const twReports = JSON.parse(readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'tw-reports.json'), 'utf8')).reportedLinks;
  const cofactsLinks = twReports.map((c) => {
    const u = new URL(c.href);
    return {
      id: `cofacts:${c.id}`,
      host: u.hostname,
      label: c.label,
      context: c.snippet,
      userinfo: u.username !== '' || u.password !== '',
      decoy: u.username.includes('.'),
    };
  });

  const twPairs = JSON.parse(readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'tw-pairs.json'), 'utf8'));
  const twPairRiskLinks = twPairs.map(([id, title, risk]) => ({
    id: `tw_pair_risk:${id}`,
    host: 'verify-center-tw.org',
    label: '立即前往辦理',
    context: `${title}：${risk}`,
  }));
  const twPairBenignLinks = twPairs.map(([id, , , control]) => ({
    id: `tw_pair_control:${id}`,
    host: 'info-portal.org.tw',
    label: '查看詳細說明',
    context: control,
  }));

  const brandPhishLinks = [];
  for (const b of data.brands.brands) {
    brandPhishLinks.push({
      id: `impersonate_signin:${b.id}`,
      host: 'account-verify-portal.org',
      label: `${b.name} 帳戶安全驗證`,
      context: `【${b.name}】您的帳戶異常即將凍結，請立即登入驗證帳戶以解除限制。`,
    });
    brandPhishLinks.push({
      id: `deceptive_shown_url:${b.id}`,
      host: 'redirect-auth-check.net',
      label: `https://www.${b.domains[0]}/login`,
      context: `請點擊 ${b.name} 官方網址完成登入驗證`,
    });
  }

  async function runSlice(name, label, kind, items) {
    const latencies = [];
    let reviewOrHigh = 0; // >= 40 (yellow dashed or red wavy)
    let highOnly = 0;     // >= 70 (red wavy + click confirmation modal)
    const examples = [];
    const reasonCounts = new Map();

    for (const entry of items) {
      const res = await evaluateSingleLink(engine, has165, entry);
      if (!res) continue;
      latencies.push(res.elapsedMs);
      const { verdict } = res;
      const isFlagged = verdict.level === 'review' || verdict.level === 'high';
      const isHigh = verdict.level === 'high';
      if (isFlagged) {
        reviewOrHigh += 1;
        for (const r of verdict.reasons) {
          reasonCounts.set(r.code, (reasonCounts.get(r.code) ?? 0) + 1);
        }
        if (kind === 'benign' && examples.length < 15) {
          examples.push({
            id: entry.id,
            host: entry.host,
            label: entry.label,
            score: verdict.score,
            level: verdict.level,
            reasons: verdict.reasons.map((r) => `${r.code}(+${r.points}): ${r.label}`),
          });
        }
      } else if (kind === 'scam' && examples.length < 15) {
        examples.push({
          id: entry.id,
          host: entry.host,
          label: entry.label,
          score: verdict.score,
          level: verdict.level,
        });
      }
      if (isHigh) highOnly += 1;
    }
    const n = latencies.length;
    return {
      name,
      label,
      kind,
      n,
      flaggedReviewOrHigh: proportion(reviewOrHigh, n),
      flaggedHigh: proportion(highOnly, n),
      latencyMs: summarizeLatency(latencies),
      topReasons: Object.fromEntries([...reasonCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10)),
      examples,
    };
  }

  const benignAll = [...trancoLinks, ...twLinks, ...brandOfficialLinks, ...dottedAndSocialLinks, ...twPairBenignLinks];
  const slices = {
    benign_all: await runSlice('benign_all', '全部正常連結（綜合）', 'benign', benignAll),
    benign_tranco: await runSlice('benign_tranco', 'Tranco 熱門網站連結', 'benign', trancoLinks),
    benign_tw: await runSlice('benign_tw', '台灣常用與政府／金融網站連結', 'benign', twLinks),
    benign_official_brands: await runSlice('benign_official_brands', '152 個品牌官方登入連結', 'benign', brandOfficialLinks),
    benign_edge_cases: await runSlice('benign_edge_cases', '帶點號產品名（e.Fingo／Node.js）、社群與示範良性頁連結', 'benign', [...dottedAndSocialLinks, ...twPairBenignLinks]),
    scam_cofacts: await runSlice('scam_cofacts', 'Cofacts 台灣真實通報釣魚連結', 'scam', cofactsLinks),
    scam_tw_pairs: await runSlice('scam_tw_pairs', '台灣 12 類常見詐騙短訊連結', 'scam', twPairRiskLinks),
    scam_brand_lures: await runSlice('scam_brand_lures', '152 品牌冒名登入與偽裝顯示網址連結', 'scam', brandPhishLinks),
  };

  return {
    format: 'scamsense-link-eval',
    formatVersion: 1,
    engineVersion: ENGINE_VERSION,
    evaluatedAt: '2026-12-20',
    sensitivity: 'balanced',
    slices,
  };
}

export function renderLinkEvalMarkdown(report) {
  const s = report.slices;
  const lines = [
    '# ScamSense v1.1.0 點擊前連結預警（`analyzeLink`）離線評估',
    '',
    '> 由 `node evaluation/eval-links.mjs` 自動產生（平衡靈敏度：40–69 分顯示黃色虛線提醒 `review`、≥ 70 分顯示紅色波浪線並於點擊時彈出確認視窗 `high`）。所有網址僅作字串分析，從未連線。括號內為 Wilson 95% 信賴區間。',
    '',
    '## 1. 正常網頁超連結誤標率（False-Positive Rate）',
    '',
    '| 測試子集 | 連結數 n | 黃標以上（≥ 40 分） | 紅標攔截（≥ 70 分） | 單筆耗時 p50 / p95 |',
    '| --- | ---: | ---: | ---: | ---: |',
  ];
  for (const key of ['benign_all', 'benign_tranco', 'benign_tw', 'benign_official_brands', 'benign_edge_cases']) {
    const row = s[key];
    lines.push(`| ${row.label} | ${row.n.toLocaleString('en-US')} | ${pct(row.flaggedReviewOrHigh)} | ${pct(row.flaggedHigh)} | ${row.latencyMs.p50} / ${row.latencyMs.p95} ms |`);
  }

  lines.push(
    '',
    '## 2. 詐騙／釣魚超連結點擊前預警率（Detection Rate）',
    '',
    '| 測試子集 | 連結數 n | 黃標以上（≥ 40 分） | 紅標攔截（≥ 70 分） | 單筆耗時 p50 / p95 |',
    '| --- | ---: | ---: | ---: | ---: |',
  );
  for (const key of ['scam_cofacts', 'scam_tw_pairs', 'scam_brand_lures']) {
    const row = s[key];
    lines.push(`| ${row.label} | ${row.n.toLocaleString('en-US')} | ${pct(row.flaggedReviewOrHigh)} | ${pct(row.flaggedHigh)} | ${row.latencyMs.p50} / ${row.latencyMs.p95} ms |`);
  }

  if (s.benign_all.examples.length > 0) {
    lines.push('', '## 3. 正常連結被標示之樣本明細（供後續調校檢視）', '', '| 樣本 ID | 目的主機 | 連結文字 | 分數 | 等級 | 觸發原因 |', '| --- | --- | --- | ---: | --- | --- |');
    for (const ex of s.benign_all.examples) {
      lines.push(`| \`${ex.id}\` | \`${ex.host}\` | ${ex.label} | ${ex.score} | ${ex.level} | ${ex.reasons.join('；')} |`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

async function main(argv) {
  const { values } = parseArgs({
    args: argv,
    options: { 'out-dir': { type: 'string', default: DEFAULT_OUT_DIR } },
  });
  const report = await runLinkEvaluation();
  mkdirSync(values['out-dir'], { recursive: true });
  const jsonPath = path.join(values['out-dir'], 'link-eval.json');
  const mdPath = path.join(values['out-dir'], 'link-eval.md');
  writeFileSync(jsonPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  writeFileSync(mdPath, renderLinkEvalMarkdown(report), 'utf8');
  const b = report.slices.benign_all;
  console.log(`正常連結 n=${b.n}: 黃標以上 ${pct(b.flaggedReviewOrHigh)}, 紅標攔截 ${pct(b.flaggedHigh)}`);
  console.log(`已寫入 ${mdPath}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
