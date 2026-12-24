/**
 * Live study of recently listed 165 domains: sampling, isolation checks and statistics.
 * Pure or injectable functions only; evaluation/live-study.mjs is the command line.
 * The 165 list itself is never an input of the verdicts here: every sampled domain is on
 * it, so using it would measure the list and not the detection.
 */
import { createHash } from 'node:crypto';
import net from 'node:net';

import { atLeast, reasonsOf } from './evaluator.mjs';
import { defang, rateWithCi, table } from './markdown.mjs';
import { createRng } from './prng.mjs';
import { proportion } from './stats.mjs';

export const LABELS = Object.freeze({
  scam: '仍有詐騙或高度可疑的內容',
  gone: '已失效（空白、錯誤、停放、待售、攔截頁）',
  other: '有內容，但看起來是正常網站',
  unsure: '無法判斷',
});

export const shotName = (domain) => `${createHash('sha256').update(domain).digest('hex').slice(0, 16)}.jpg`;

/** Seeded sample of the held-out test half, listed on or after `since`. Fixed before any visit. */
export function pickSample(rows, { n, seed, since }) {
  const pool = rows
    .filter((r) => r.ml_split === 'test' && r.eval_split === 'test' && r.listed_date >= since)
    .sort((a, b) => (a.domain < b.domain ? -1 : 1));
  const rng = createRng(seed);
  for (let i = pool.length - 1; i > 0; i--) {
    const j = rng.int(i + 1);
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  return { poolSize: pool.length, rows: pool.slice(0, n) };
}

/** Literal private, loopback and link-local hosts; DNS names are left to the VM firewall. */
export function isPrivateUrl(url) {
  let host;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return true;
  if (host.startsWith('[')) return true; // the VM has no IPv6
  const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(host);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168);
}

/** Default gateway from /proc/net/route, or null. */
export function parseGateway(routeText) {
  for (const line of String(routeText).split('\n').slice(1)) {
    const [, destination, gateway] = line.trim().split(/\s+/);
    if (destination === '00000000' && /^[0-9A-F]{8}$/i.test(gateway ?? '') && gateway !== '00000000') {
      return gateway.match(/../g).reverse().map((hex) => parseInt(hex, 16)).join('.');
    }
  }
  return null;
}

/**
 * Addresses that may be the host: the gateway (UTM's Emulated VLAN) and the .1 and .2 of
 * its /24 (Parallels' Shared network answers on both).
 */
export function hostCandidates(gateway) {
  const net24 = gateway.split('.').slice(0, 3).join('.');
  return [...new Set([gateway, `${net24}.1`, `${net24}.2`])];
}

/** 'open' | 'refused' mean the host answered; 'blocked' means nothing came back. */
export function probeTcp(host, port, timeoutMs = 2_000) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const done = (result) => { socket.destroy(); resolve(result); };
    socket.setTimeout(timeoutMs, () => done('blocked'));
    socket.once('connect', () => done('open'));
    socket.once('error', (error) => done(['ECONNREFUSED', 'ECONNRESET'].includes(error.code) ? 'refused' : 'blocked'));
  });
}

/** Reasons not to start. Empty only on a virtual, unprivileged, firewalled Linux guest without host shares. */
export function isolationProblems({ platform, uid, virt, mounts, gateway, gatewayProbes }) {
  if (platform !== 'linux') return ['這不是 Linux 虛擬機。實測只能在隔離的 VM 裡執行，不能在平常使用的電腦上執行。'];
  const problems = [];
  if (!virt || ['none', 'wsl', 'docker', 'podman', 'lxc'].includes(virt)) problems.push('偵測不到虛擬機（systemd-detect-virt --vm）。');
  if (uid === 0) problems.push('請用一般使用者執行，不要用 root 或 sudo。');
  if (/\s(?:9p|virtiofs|vboxsf|fuse\.davfs|davfs|fuse\.vmhgfs-fuse|prl_fs|fuse\.prl_fsd)\s/.test(mounts)) problems.push('偵測到與主機共用的資料夾，請先卸載，並在虛擬機軟體關閉共用。');
  if (!gateway) problems.push('找不到預設閘道，無法確認防火牆。');
  else if (gatewayProbes.some((p) => p !== 'blocked')) problems.push(`VM 仍可連到主機（${gateway}）。請重新執行 evaluation/live/setup-vm.sh 設定防火牆。`);
  return problems;
}

function pageUrl(engine, record) {
  for (const url of [record.finalUrl, record.url]) {
    if (typeof url === 'string' && /^https?:/.test(url) && !engine.parseHost(url).skip) return url;
  }
  return null;
}

/** URL-only verdict of the listed address and URL + page verdict of what was shown. */
export function judge(engine, record) {
  const context = { now: Date.parse(record.visitedAt) };
  const url = engine.analyze({ url: record.url, signals: null, reputation: null, context });
  const shown = pageUrl(engine, record);
  const page = engine.analyze({ url: shown ?? record.url, signals: record.signals, reputation: null, context });
  return { url, page };
}

/**
 * @param {{engine: object, sample: object[], records: object[], labels: Record<string, string>}} input
 */
export function buildReport({ engine, sample, records, labels, meta = {}, agreement = null }) {
  const wanted = new Map(sample.map((r) => [r.domain, r]));
  const byDomain = new Map(records.filter((r) => wanted.has(r.domain)).map((r) => [r.domain, r]));
  const visited = [...byDomain.values()];
  const loaded = visited.filter((r) => r.signals);
  const failures = {};
  for (const r of visited) if (!r.signals) failures[r.errorKind ?? 'other'] = (failures[r.errorKind ?? 'other'] ?? 0) + 1;
  const counts = Object.fromEntries([...Object.keys(LABELS), 'unlabelled'].map((k) => [k, 0]));
  const judged = loaded.map((record) => {
    const label = Object.hasOwn(LABELS, labels[record.domain] ?? '') ? labels[record.domain] : 'unlabelled';
    counts[label] += 1;
    return { record, label, category: wanted.get(record.domain).category, ...judge(engine, record) };
  });
  const rates = (rows) => Object.fromEntries(['url', 'page'].map((kind) => [kind, Object.fromEntries(
    ['low', 'medium', 'high'].map((t) => [t, proportion(rows.filter((r) => atLeast(r[kind].level, t)).length, rows.length)]),
  )]));
  const scam = judged.filter((r) => r.label === 'scam');
  const byCategory = {};
  for (const row of scam) (byCategory[row.category || '未分類'] ??= []).push(row);
  const findings = {};
  for (const row of scam) for (const f of reasonsOf(row.page, 50)) findings[f.id] = (findings[f.id] ?? 0) + 1;
  return {
    meta,
    agreement,
    sampled: sample.length,
    visited: visited.length,
    loaded: loaded.length,
    failures,
    labels: counts,
    scam: rates(scam),
    scamOrUnsure: rates(judged.filter((r) => r.label === 'scam' || r.label === 'unsure')),
    byCategory: Object.fromEntries(Object.entries(byCategory).map(([k, rows]) => [k, rates(rows).page.medium])),
    findings: Object.fromEntries(Object.entries(findings).sort((a, b) => b[1] - a[1])),
    missed: scam.filter((r) => !atLeast(r.page.level, 'medium')).map((r) => ({ domain: r.record.domain, score: r.page.score })),
  };
}

function agreementMarkdown(a) {
  if (!a) return '';
  const rate = (x) => `${x.agreed}/${x.pairs}（${(100 * x.agreed / x.pairs).toFixed(1)}%）`;
  return `## 人工標記

- ${a.people} 人分工，其中 ${a.compared} 張由所有人各自標記，用來計算兩兩一致率：${a.firstRound ? `第一輪 ${rate(a.firstRound)}；有成員誤解規則，補充說明後重標，重標後 ` : ''}${rate(a)}。
- AI 對照截圖和標記規則檢查後，標記者自行修改 ${a.revised} 張；另有 ${a.decided} 張（意見不同或疑似不符規則）由組長看過 AI 建議後親自決定。檢查與修改都在計算偵測結果之前完成，一致率以修改前的答案計算。

`;
}

export function reportMarkdown(r) {
  const row = (name, x) => [name, String(x.page.medium.n), rateWithCi(x.url.medium), rateWithCi(x.page.medium), rateWithCi(x.page.high), rateWithCi(x.page.low)];
  const complete = r.visited === r.sampled && r.labels.unlabelled === 0;
  return `# 真實詐騙網站實測結果

> 由 \`node evaluation/live-study.mjs report\` 產生。樣本在連線前以固定種子抽出；判定時**沒有使用** 165 清單、Safe Browsing 或網域年齡。「偵測」指風險等級達「中」以上，括號為 Wilson 95% 信賴區間。
${complete ? '' : `\n> **尚未完成，不可引用：** 已連線 ${r.visited}／${r.sampled}，尚未標記 ${r.labels.unlabelled} 頁。\n`}
## 主要結果

${table(['分母', 'n', '只看網址 ≥中', '網址＋頁面 ≥中', '網址＋頁面 ≥高', '網址＋頁面 ≥低'], [
    row('人工確認仍有詐騙內容', r.scam),
    row('再加上「無法判斷」', r.scamOrUnsure),
  ])}

## 樣本流向

${table(['階段', '數量'], [
    ['抽樣網域', String(r.sampled)],
    ['已連線', String(r.visited)],
    ['有載入頁面', String(r.loaded)],
    ...Object.entries(r.failures).map(([k, v]) => [`連線失敗：${k}`, String(v)]),
    ...Object.entries(LABELS).map(([k, v]) => [`人工標記：${v}`, String(r.labels[k])]),
  ])}

## 依 165 分類（網址＋頁面 ≥中）

${table(['分類', 'n', '偵測率'], Object.entries(r.byCategory).map(([k, p]) => [k, String(p.n), rateWithCi(p)]))}

## 觸發的規則（人工確認為詐騙的頁面）

${table(['規則', '頁數'], Object.entries(r.findings).slice(0, 20).map(([k, v]) => [k, String(v)]))}

## 漏判（最多 30 筆）

${table(['網域', '分數'], r.missed.slice(0, 30).map((m) => [defang(m.domain), String(m.score)]))}

${agreementMarkdown(r.agreement)}## 必須揭露的限制

- 看起來正常的商店也標為「詐騙」，因為這些網域都列在 165 名單上；所以標記有一部分以 165 名單為依據，不是完全獨立的判斷。
- 只涵蓋列管後仍存活的網站，不能代表剛出現的詐騙網站。
- 網站可能依裝置、地區或來源顯示不同內容；本測試用桌面版自動化瀏覽器，且只看首頁。
- 使用和擴充功能相同的頁面擷取程式與偵測引擎，但不是透過安裝好的擴充功能操作。
- 是否為詐騙由組員依截圖判斷，標記時看不到系統分數。
`;
}
