/**
 * Writes evaluation/results/summary.md (zh-TW) from the result JSON files of
 * run-eval.mjs. Pure function of its inputs: no clock, no file access.
 *
 * Scam domains and URLs are defanged inside code spans; every other cell goes through
 * markdown.cell() (see markdown.mjs), because finding details can quote page text.
 */
import { code, defang, ms, num, rateWithCi, table } from './markdown.mjs';
import { AGE_BUCKET_ORDER } from './url-eval.mjs';

const AGE_BUCKET_LABEL = Object.freeze({
  negative: '創建日晚於通報日',
  '<30d': '未滿 30 天',
  '30-89d': '30–89 天',
  '90-179d': '90–179 天',
  '180-364d': '180–364 天',
  '1-2y': '1–2 年',
  '>=2y': '2 年以上',
});
const TARGET_DETECTION_165 = 0.85;
const TARGET_FP_BENIGN = 0.03;
const TARGET_SYNTHETIC = 0.8;
const TARGET_CACHED_MS = 1000;

const SLICE_LABEL = {
  all: '全部',
  headline: '★ 測試期新網域（eval_split=test，主要指標）',
  test_new_dev: '測試期新網域（dev 切分，可用於調整）',
  test_relisted: '測試期再次列管（截止日前已列管過）',
  test_period: '測試期全部列管',
  before_test: '測試期前列管（模型訓練或驗證期間）',
  eval_test: 'eval_split=test',
  eval_dev: 'eval_split=dev',
  lookalike: '★ 6 種仿冒網址（主要指標）',
  unbranded: '網址不含品牌（只有頁面自稱品牌）',
  status_2xx: 'HTTP 2xx',
  status_other: '其他狀態碼',
  timed_out: '載入逾時但仍收集',
};

const VARIANT_LABEL = {
  typo: '拼字錯誤 typo',
  homoglyph: '同形字 homoglyph',
  combo: '品牌＋字詞 combo',
  subdomain: '子網域 subdomain',
  tld_swap: '換網域結尾 tld_swap',
  free_hosting: '免費架站子網域',
  unbranded: '不含品牌 unbranded',
  official: '官方網域',
};

const TEMPLATE_LABEL = {
  bank_login_otp: '銀行登入＋簡訊驗證碼',
  installment_cancel: '解除分期付款',
  fake_investment_line: '假投資＋LINE',
  etc_fine_payment: 'ETC／罰單／帳單',
  parcel_fee: '包裹補運費',
  crypto_wallet_connect: '加密錢包／空投',
  generic_shop: '一般網店',
  news_awareness: '新聞／防詐宣導',
  finance_blog: '理財部落格',
};

const GROUP_LABEL = { official: '官方網域（同範本）', generic_shop: '無品牌一般網店', news_awareness: '新聞／防詐宣導文章', finance_blog: '個人理財部落格（含 LINE）' };

function sliceLabel(key) {
  if (SLICE_LABEL[key]) return SLICE_LABEL[key];
  if (key.startsWith('source:')) return `來源：${key.slice(7)}`;
  if (key.startsWith('dataset:')) return key.slice(8);
  return key;
}

function rate(slice, threshold = 'medium') {
  return slice?.flagged?.[threshold] ?? null;
}

function verdictOf(p, target, { lowerIsBetter = false, minN = 1 } = {}) {
  if (!p || p.rate === null || p.n < minN) return '無法測量';
  const met = lowerIsBetter ? p.rate <= target : p.rate >= target;
  // The CI decides when the point estimate is met but the interval crosses the target.
  const lo = p.ci95?.[0] ?? p.rate;
  const hi = p.ci95?.[1] ?? p.rate;
  if (met && (lowerIsBetter ? hi <= target : lo >= target)) return '達成';
  if (met) return '達成（信賴區間跨越目標）';
  return '未達成';
}

/** Rows "slice | n | ≥中 | ≥高 | ≥低" for one result and slice keys. */
function sliceRows(result, keys, { labelFn = sliceLabel } = {}) {
  return keys
    .filter((key) => result?.slices?.[key])
    .map((key) => {
      const s = result.slices[key];
      return [labelFn(key), num(s.n), rateWithCi(rate(s, 'medium')), rateWithCi(rate(s, 'high')), rateWithCi(rate(s, 'low'))];
    });
}

const RATE_HEADERS = ['子集', 'n', '≥中（主要）', '≥高', '≥低'];
const RATE_ALIGN = ['l', 'r', 'r', 'r', 'r'];

function configTable(urlResults, datasetName, keys, configIds) {
  const rows = [];
  for (const id of configIds) {
    const result = urlResults[id]?.datasets?.[datasetName];
    if (!result) continue;
    for (const row of sliceRows(result, keys)) rows.push([id, ...row]);
  }
  return rows.length === 0 ? '（無資料）' : table(['設定', ...RATE_HEADERS], rows, ['l', ...RATE_ALIGN]);
}

function topRules(slice, max = 12) {
  return Object.entries(slice?.ruleHits ?? {}).slice(0, max).map(([id, k]) => `${code(id)} ${num(k)}`).join('、') || '—';
}

function reasonsText(reasons, max = 3) {
  return (reasons ?? []).slice(0, max).map((r) => `${r.title}（+${r.points}）`).join('；') || '—';
}

function fpTable(list, { keyLabel = '網域', keyOf = (item) => item.registrableDomain ?? item.key, max = 20, defangKeys = false } = {}) {
  if (!list || list.length === 0) return '（沒有達到「低」以上的項目）';
  const rows = list.slice(0, max).map((item, i) => [
    String(i + 1),
    { raw: code(defangKeys ? defang(keyOf(item)) : keyOf(item)) },
    String(item.score),
    item.level,
    reasonsText(item.reasons),
    (item.reasons?.[0]?.detail ?? '').slice(0, 160),
  ]);
  return table(['#', keyLabel, '分數', '等級', '主要原因（引擎 zh-TW 標題）', '第一個原因的說明'], rows, ['r', 'l', 'r', 'l', 'l', 'l']);
}

function missedTable(list, { keyOf = (item) => item.url ?? item.key, max = 15, extra = () => '' } = {}) {
  if (!list || list.length === 0) return '（無）';
  const rows = list.slice(0, max).map((item, i) => [String(i + 1), { raw: code(defang(keyOf(item))) }, String(item.score), item.level, reasonsText(item.reasons), extra(item)]);
  return table(['#', '網址（已去連結化）', '分數', '等級', '引擎找到的原因', '備註'], rows, ['r', 'l', 'r', 'l', 'l', 'l']);
}

// ---------------------------------------------------------------------------


function sectionTargets({ urlResults, synthetic, pages, latency }) {
  const c1 = urlResults.C1?.datasets ?? {};
  const headline = c1['165_dns_suspended']?.slices?.headline;
  const headlineC2 = urlResults.C2?.datasets?.['165_dns_suspended']?.slices?.headline;
  const full = urlResults.C2?.fullListReference?.['165_dns_suspended']?.slices?.headline;
  const crawlTranco = pages?.page?.slices?.['dataset:tranco_top1000'];
  const crawlAll = pages?.page?.slices?.all;
  const urlTranco = c1.tranco_top1000?.slices?.all;
  const syn = synthetic?.page?.scam?.slices?.lookalike;
  const engineP95 = c1.tranco_top1000?.latencyMs?.p95;
  const lookupP95 = latency?.blocklistLookupMs?.p95;
  const rows = [
    [
      '165 開放資料 ≥200 筆，偵測率 ≥85%',
      '176455 停止解析清單中「測試期才首次列管」的網域（模型與截止日清單都沒看過），eval_split=test；C1 規則＋模型，≥中',
      headline ? `${rateWithCi(rate(headline))}，n=${num(headline.n)}` : '—',
      verdictOf(rate(headline), TARGET_DETECTION_165, { minN: 200 }),
    ],
    [
      '（同上，加清單）',
      'C2：再加截止日前的 165／數位部清單（測試期新網域依定義不在清單內）',
      headlineC2 ? `${rateWithCi(rate(headlineC2))}，n=${num(headlineC2.n)}` : '—',
      verdictOf(rate(headlineC2), TARGET_DETECTION_165, { minN: 200 }),
    ],
    [
      '（循環參考，不可當成偵測能力）',
      '用「現在完整的 165 清單」檢查同一批已列管網域',
      full ? `${rateWithCi(rate(full))}，n=${num(full.n)}` : '—',
      '僅供參考',
    ],
    [
      '1,000 個正常網站誤報 ≤3%',
      'Tranco 前 1,000 實際爬取首頁（頁面層級，C1，≥中）',
      crawlTranco ? `${rateWithCi(rate(crawlTranco))}，n=${num(crawlTranco.n)}` : '尚未爬取',
      verdictOf(rate(crawlTranco), TARGET_FP_BENIGN, { lowerIsBetter: true }),
    ],
    [
      '（同上，全部爬取網站）',
      'Tranco 前 1,000＋台灣網站首頁（頁面層級，C1，≥中）',
      crawlAll ? `${rateWithCi(rate(crawlAll))}，n=${num(crawlAll.n)}` : '尚未爬取',
      verdictOf(rate(crawlAll), TARGET_FP_BENIGN, { lowerIsBetter: true }),
    ],
    [
      '（同上，只看網址）',
      'Tranco 前 1,000 網址字串（C1，≥中）',
      urlTranco ? `${rateWithCi(rate(urlTranco))}，n=${num(urlTranco.n)}` : '—',
      verdictOf(rate(urlTranco), TARGET_FP_BENIGN, { lowerIsBetter: true }),
    ],
    [
      '自建未列管假網頁偵測率 ≥80%',
      '合成測試集 6 種仿冒網址 × 6 種範本（頁面層級，C1，≥中）',
      syn ? `${rateWithCi(rate(syn))}，n=${num(syn.n)}` : '尚未產生',
      verdictOf(rate(syn), TARGET_SYNTHETIC),
    ],
    [
      '已快取網域檢查 ≤1 秒',
      'Node 中量測的元件：引擎單次網址分析 p95＋本機 165 清單前綴查詢 p95；瀏覽器內端到端時間由使用者研究的 cachedCheckMs 直方圖量測',
      Number.isFinite(engineP95) && Number.isFinite(lookupP95) ? `引擎 p95 ${ms(engineP95)}；清單查詢 p95 ${ms(lookupP95)}` : '—',
      Number.isFinite(engineP95) && Number.isFinite(lookupP95) ? (engineP95 + lookupP95 <= TARGET_CACHED_MS ? '元件層級達成；端到端待使用者研究' : '未達成') : '無法測量',
    ],
  ];
  return ['## 0. 計畫書目標對照', '', table(['目標', '測量方式', '結果（Wilson 95% CI）', '判定'], rows, ['l', 'l', 'l', 'l'])].join('\n');
}

function sectionSetup({ meta, urlResults }) {
  const configs = meta.configs ?? [];
  const temporal = meta.temporal ?? {};
  const list = urlResults.C2?.blocklist;
  const out = [
    '## 1. 評估設定',
    '',
    table(['設定', '說明'], configs.map((c) => [c.label, c.description]), ['l', 'l']),
    '',
    `- 網域模型時間切分（evaluation/results/domain-model-metrics.json）：訓練 ${temporal.periods?.train ?? '—'}、驗證 ${temporal.periods?.val ?? '—'}、測試 ${temporal.periods?.test ?? '—'}；測試期從 ${temporal.testStart ?? '—'} 開始。`,
    '- 「測試期新網域」= 在三份台灣清單中最早列管日落在測試期（ml_split=test）；主要數字只用 eval_split=test 的一半，dev 一半保留給調整。',
    '- 所有網址只當字串交給引擎分析，從未連線；評估時鐘固定為 2026-12-18（資料下載日）。',
    `- 引擎版本 ${meta.engineVersion ?? '—'}；資料版本 ${Object.entries(meta.dataVersions ?? {}).map(([k, v]) => `${k} ${v}`).join('、')}；Node ${meta.environment?.node ?? '—'}（${meta.environment?.platform ?? '—'}）。`,
  ];
  if (list) {
    out.push(
      `- C2 清單：截止日 ${list.cutoffExclusive}（不含）前列管的網域共 ${num(list.domainsAtCutoff)} 個（${Object.entries(list.domainsAtCutoffBySource ?? {}).map(([s, k]) => `${s} ${num(k)}`).join('、')}）；完整清單 ${num(list.domainsFullList)} 個。`,
    );
    for (const [name, r] of Object.entries(list.testPeriodRowsAlreadyListed ?? {})) {
      out.push(`  - ${name}：測試期列管 ${num(r.testPeriodRows)} 筆，其中 ${num(r.inListAtCutoff)} 筆在截止日清單內（測試期開始日清單內 ${num(r.inListAtTestStart)} 筆；主要指標子集內 ${num(r.headlineInListAtCutoff)} 筆）。`);
    }
    for (const [name, r] of Object.entries(list.benignOverlap ?? {})) {
      out.push(`  - 正常網站 ${name}：${num(r.listedAtCutoff)} 個網域在截止日清單內、${num(r.prefixCollisions)} 個與清單的 32 位元前綴碰撞。`);
    }
    out.push(`  - ${list.note}`);
  }
  if ((meta.missingDatasets ?? []).length > 0) {
    out.push('', '**缺少的選用資料集**：');
    for (const m of meta.missingDatasets) out.push(`- ${m.name}：${m.hint ?? '檔案不存在'}`);
  }
  return out.join('\n');
}

function section165({ urlResults }) {
  const keys = ['headline', 'test_new_dev', 'test_relisted', 'before_test', 'all'];
  const out = ['## 2. 165 開放資料：時間測試期（啟發式偵測能力）', ''];
  out.push('### 2.1 176455 遭停止解析涉詐網站', '', configTable(urlResults, '165_dns_suspended', keys, ['C0', 'C1', 'C2']), '');
  const full = urlResults.C2?.fullListReference?.['165_dns_suspended'];
  if (full) {
    out.push('循環參考（用現在完整清單，C2 引擎）：', '', table(RATE_HEADERS, sliceRows(full, ['headline', 'all']), RATE_ALIGN), '');
    out.push('> 用完整清單檢查已列管的網域，偵測率接近 100% 是循環論證，只代表「清單同步正常時，已列管網域一定會被擋」，不能代表對新詐騙網站的偵測能力。', '');
  }
  const c1 = urlResults.C1?.datasets?.['165_dns_suspended'];
  if (c1) {
    const months = Object.keys(c1.slices).filter((k) => k.startsWith('headline_month:')).sort();
    if (months.length > 0) {
      out.push('主要指標子集逐月（C1）：', '', table(RATE_HEADERS, sliceRows(c1, months, { labelFn: (k) => k.slice(15) }), RATE_ALIGN), '');
    }
    const cats = Object.keys(c1.slices).filter((k) => k.startsWith('headline_cat:')).sort((a, b) => c1.slices[b].n - c1.slices[a].n).slice(0, 12);
    if (cats.length > 0) {
      out.push('主要指標子集依 165 分類（C1，前 12 類）：', '', table(RATE_HEADERS, sliceRows(c1, cats, { labelFn: (k) => k.slice(13) }), RATE_ALIGN), '');
    }
    out.push(`主要指標子集的規則命中（C1）：${topRules(c1.slices.headline)}`, '');
  }
  out.push('### 2.2 160055 假投資（博弈）網站', '');
  const inv = urlResults.C1?.datasets?.['165_fake_investment'];
  if (inv) {
    if (!inv.slices.headline) out.push('此清單最後列管日早於模型測試期，沒有測試期資料；下表皆為模型訓練／驗證期間的網域，模型數字偏樂觀。', '');
    out.push('C2 的截止日清單已包含此清單的全部網域（列管日都早於截止日），所以 C2 約 100% 是循環參考，不代表偵測能力。', '');
    out.push(configTable(urlResults, '165_fake_investment', ['all', 'eval_test'], ['C0', 'C1', 'C2']), '');
  }
  return out.join('\n');
}

function sectionModa({ urlResults }) {
  const out = ['## 3. 數位產業署詐騙網址（含 C3 模擬網域年齡）', ''];
  out.push(configTable(urlResults, 'moda_fraud_urls', ['headline', 'test_period', 'before_test', 'all'], ['C0', 'C1', 'C2', 'C3']), '');
  const sim = urlResults.C3?.datasets?.moda_fraud_urls?.ageSimulation;
  if (sim) {
    out.push(
      `C3 的網域年齡是**模擬值**：年齡 = 接獲通報日期 − 詐騙網站創建日期（資料集欄位），評估時鐘設為通報日，不是即時 RDAP 查詢。${num(sim.withAge)}／${num(sim.rows)} 筆有日期；引擎因共用主機等原因未採用年齡的有 ${num(sim.rejected)} 筆。`,
      '',
      table(['年齡區間', '筆數'], AGE_BUCKET_ORDER.filter((k) => sim.ageBuckets[k]).map((k) => [AGE_BUCKET_LABEL[k] ?? k, num(sim.ageBuckets[k])]), ['l', 'r']),
      '',
    );
  }
  return out.join('\n');
}

function sectionGlobal({ urlResults, meta }) {
  const out = ['## 4. 國際釣魚清單（PhishTank／OpenPhish）', ''];
  for (const name of ['phishtank', 'openphish']) {
    const missing = (meta.missingDatasets ?? []).find((m) => m.name === name);
    out.push(`### ${name}`, '');
    if (missing) {
      out.push(`未評估：${missing.hint ?? '檔案不存在'}`, '');
      continue;
    }
    out.push(configTable(urlResults, name, ['eval_test', 'all'], ['C0', 'C1', 'C2']), '');
    const c1 = urlResults.C1?.datasets?.[name];
    if (c1) out.push(`規則命中（C1，全部）：${topRules(c1.slices.all)}`, '');
  }
  out.push('> 國際清單以英文、全球品牌為主，ScamSense 的品牌與詞庫針對台灣，模型也只用台灣清單訓練，偵測率預期較低。', '');
  return out.join('\n');
}

function sectionBenignUrl({ urlResults, meta }) {
  const out = ['## 5. 正常網站：網址層級誤報', ''];
  const sets = ['tranco_top1000', 'tw_sites', 'tranco_longtail_test'];
  for (const name of sets) {
    if (!urlResults.C1?.datasets?.[name]) continue;
    const def = meta.datasets?.[name];
    out.push(`### ${def?.label ?? name}`, '');
    if (def?.note) out.push(`> ${def.note}`, '');
    const sources = Object.keys(urlResults.C1.datasets[name].slices).filter((k) => k.startsWith('source:')).sort();
    out.push(configTable(urlResults, name, ['all', 'eval_test', ...sources], ['C0', 'C1', 'C2']), '');
    if (name !== 'tranco_longtail_test') {
      out.push(`C1 誤報（分數最高的前 20 個，≥低）：`, '', fpTable(urlResults.C1.datasets[name].topFalsePositives), '');
    }
  }
  return out.join('\n');
}

function sectionSynthetic({ synthetic }) {
  const out = ['## 6. 合成測試集：自建未列管假網頁（頁面層級，C1）', ''];
  if (!synthetic) return [...out, '尚未產生（執行 `node evaluation/build-synthetic.mjs`）。'].join('\n');
  const { page, urlOnly, manifest } = synthetic;
  out.push(
    `詐騙頁 ${num(synthetic.counts.scam)} 個、正常頁 ${num(synthetic.counts.benign)} 個；產生方式與保留（hold-out）原則見 evaluation/data/synthetic/README.md。範本 SHA-256：${code((manifest?.generator?.['lib/synthetic-pages.mjs'] ?? '').slice(0, 16))}…`,
    '',
  );
  const variants = ['typo', 'homoglyph', 'combo', 'subdomain', 'tld_swap', 'free_hosting'];
  const rows = [];
  for (const key of ['lookalike', ...variants.map((v) => `variant:${v}`), 'unbranded']) {
    const p = page.scam.slices[key];
    const u = urlOnly.scam.slices[key];
    if (!p) continue;
    const label = key.startsWith('variant:') ? VARIANT_LABEL[key.slice(8)] : sliceLabel(key);
    rows.push([label, num(p.n), rateWithCi(rate(p)), rateWithCi(rate(p, 'high')), rateWithCi(rate(p, 'low')), rateWithCi(rate(u))]);
  }
  out.push('### 6.1 偵測率（依網址變形）', '', table(['變形', 'n', '頁面 ≥中', '頁面 ≥高', '頁面 ≥低', '只看網址 ≥中'], rows, ['l', 'r', 'r', 'r', 'r', 'r']), '');
  const trows = [];
  for (const key of Object.keys(page.scam.slices).filter((k) => k.startsWith('lookalike_template:')).sort()) {
    const p = page.scam.slices[key];
    const t = key.slice('lookalike_template:'.length);
    trows.push([TEMPLATE_LABEL[t] ?? t, num(p.n), rateWithCi(rate(p)), rateWithCi(rate(p, 'high')), rateWithCi(rate(urlOnly.scam.slices[key]))]);
  }
  out.push('### 6.2 偵測率（6 種仿冒網址，依頁面範本）', '', table(['範本', 'n', '頁面 ≥中', '頁面 ≥高', '只看網址 ≥中'], trows, ['l', 'r', 'r', 'r', 'r']), '');
  const brows = [];
  for (const key of ['all', ...Object.keys(page.benign.slices).filter((k) => k.startsWith('group:')).sort()]) {
    const p = page.benign.slices[key];
    const label = key === 'all' ? '全部正常頁' : GROUP_LABEL[key.slice(6)] ?? key;
    brows.push([label, num(p.n), rateWithCi(rate(p)), rateWithCi(rate(p, 'high')), rateWithCi(rate(p, 'low'))]);
  }
  out.push('### 6.3 正常對照頁誤報', '', table(['群組', 'n', '≥中', '≥高', '≥低'], brows, ['l', 'r', 'r', 'r', 'r']), '');
  out.push('誤報（分數最高的前 20 個）：', '', fpTable(page.benign.topFalsePositives, { keyLabel: '樣本', keyOf: (i) => `${i.key} ${i.url}` }), '');
  out.push('### 6.4 漏判樣本（6 種仿冒網址，未達「中」，依雜湊抽樣）', '', missedTable(page.scam.missedSample, { extra: (i) => `${TEMPLATE_LABEL[i.template] ?? i.template}／${VARIANT_LABEL[i.variant] ?? i.variant}` }), '');
  out.push(`頁面層級規則命中（6 種仿冒網址）：${topRules(page.scam.slices.lookalike, 16)}`, '');
  out.push(`正常對照頁規則命中：${topRules(page.benign.slices.all, 12)}`, '');
  return out.join('\n');
}

function sectionPages({ pages, meta }) {
  const out = ['## 7. 實際爬取的正常網站首頁（頁面層級，C1）', ''];
  if (!pages) return [...out, '尚未爬取（執行 `node evaluation/crawl.mjs`，再執行 `node evaluation/run-eval.mjs --pages`）。'].join('\n');
  const c = pages.crawl;
  out.push(
    `以 headless Chrome（全新暫存設定檔、桌面版 UA、只開首頁、不點擊不送出）開啟 ${num(c.attempted)} 個首頁，成功收集 ${num(c.collected)} 個；失敗：${Object.entries(c.failures).map(([k, v]) => `${k} ${num(v)}`).join('、') || '無'}。` +
      `載入逾時但仍收集 ${num(c.timedOutButCollected)} 個；轉址到其他網站 ${num(c.redirectedToOtherSite)} 個。` +
      (c.excludedAsListed !== null ? `另有 ${num(c.excludedAsListed)} 個網域因出現在詐騙／釣魚資料集（多為被濫用的平台，例如短網址、雲端表單）而依安全規則不開啟。` : '') +
      (c.blockedListedRequests !== null && c.blockedListedRequests !== undefined
        ? `瀏覽器內也攔下所有前往詐騙清單主機（含其子網域；清單中有不少被濫用的大型平台）的請求，共 ${num(c.blockedListedRequests)} 次、涉及 ${num(c.sitesWithBlockedRequests)} 個網站；首頁本身轉址到這類主機的網站列為失敗（listed_host），不收集。`
        : '') +
      (c.localNetworkFailures ? `另有 ${num(c.localNetworkFailures)} 個網站因爬取端網路中斷而失敗（不是網站本身的問題）。` : '') +
      (c.recrawledSites ? `${num(c.recrawledSites)} 個網站有多筆爬取紀錄（續跑，或爬取端網路中斷後以 \`--retry-network-errors\` 重爬），只採用最後一筆。` : ''),
    '',
  );
  const datasets = Object.keys(pages.page.slices).filter((k) => k.startsWith('dataset:')).sort();
  const sources = Object.keys(pages.page.slices).filter((k) => k.startsWith('source:')).sort();
  const rows = [];
  for (const key of ['all', ...datasets, ...sources, 'status_2xx']) {
    const p = pages.page.slices[key];
    if (!p) continue;
    rows.push([sliceLabel(key), num(p.n), rateWithCi(rate(p)), rateWithCi(rate(p, 'high')), rateWithCi(rate(p, 'low')), rateWithCi(rate(pages.urlOnly.slices[key]))]);
  }
  out.push(table(['子集', 'n', '頁面 ≥中', '頁面 ≥高', '頁面 ≥低', '只看網址 ≥中'], rows, ['l', 'r', 'r', 'r', 'r', 'r']), '');
  const note = meta.datasets?.tw_sites?.note;
  if (note) out.push(`> tw_sites：${note}`, '');
  out.push('誤報（分數最高的前 20 個，≥低）：', '', fpTable(pages.page.topFalsePositives, { keyOf: (i) => `${i.dataset}:${i.domain}` }), '');
  out.push(`頁面層級規則命中（全部）：${topRules(pages.page.slices.all, 16)}`, '');
  return out.join('\n');
}

function sectionLatency({ urlResults, synthetic, pages, latency }) {
  const rows = [];
  for (const [name, result] of Object.entries(urlResults.C1?.datasets ?? {})) {
    const l = result.latencyMs;
    rows.push([`網址：${name}`, num(l.n), ms(l.p50), ms(l.p95), ms(l.p99), ms(l.max)]);
  }
  if (synthetic) {
    for (const [kind, result] of Object.entries(synthetic.page)) rows.push([`頁面：合成 ${kind}`, num(result.latencyMs.n), ms(result.latencyMs.p50), ms(result.latencyMs.p95), ms(result.latencyMs.p99), ms(result.latencyMs.max)]);
  }
  if (pages) rows.push(['頁面：爬取首頁', num(pages.page.latencyMs.n), ms(pages.page.latencyMs.p50), ms(pages.page.latencyMs.p95), ms(pages.page.latencyMs.p99), ms(pages.page.latencyMs.max)]);
  if (latency?.blocklistLookupMs) {
    const l = latency.blocklistLookupMs;
    rows.push([`本機 165 清單前綴查詢（${num(latency.prefixes)} 個前綴）`, num(l.n), ms(l.p50), ms(l.p95), ms(l.p99), ms(l.max)]);
  }
  return [
    '## 8. 延遲（Node，單執行緒，暖機後）',
    '',
    table(['項目', 'n', 'p50', 'p95', 'p99', '最大'], rows, ['l', 'r', 'r', 'r', 'r', 'r']),
    '',
    '> 引擎延遲為 `engine.analyze()` 單次呼叫（C1）；清單查詢使用擴充功能 `extension/src/background/blocklist.js` 的 `domainPrefix()`＋`containsPrefix()`（WebCrypto SHA-256＋二分搜尋）。瀏覽器內的端到端時間（訊息傳遞、快取讀取）不在此量測，由使用者研究匯出的 analysisMs／cachedCheckMs 直方圖提供。',
  ].join('\n');
}

function sectionWeaknesses({ urlResults }) {
  const out = ['## 9. 漏判樣本：165 測試期新網域（C1，未達「中」，依雜湊抽樣）', ''];
  const c1 = urlResults.C1?.datasets?.['165_dns_suspended'];
  out.push(missedTable(c1?.missedSample, { extra: (i) => [i.category, i.listedDate].filter(Boolean).join('／') }), '');
  const moda = urlResults.C3?.datasets?.moda_fraud_urls;
  if (moda?.missedSample?.length) out.push('數位部清單（C3）漏判樣本：', '', missedTable(moda.missedSample, { max: 10, extra: (i) => i.listedDate ?? '' }), '');
  return out.join('\n');
}

function sectionReproduce() {
  return [
    '## 10. 重現步驟',
    '',
    '```sh',
    'npm run eval:fetch        # 下載並正規化資料集（含 git 忽略的 openphish.csv）',
    'npm run eval:synthetic    # 產生合成測試集（固定種子，可用 --check 驗證）',
    'npm run eval:crawl        # 爬取正常網站首頁（約 15–30 分鐘，結果在 evaluation/data/cache/crawl/）',
    'node evaluation/crawl.mjs --retry-network-errors   # 只重爬因爬取端網路中斷而失敗的網站',
    'npm run eval              # 網址層級 C0–C3＋合成頁＋爬取頁，寫入 evaluation/results/',
    'node evaluation/run-eval.mjs --pages   # 只重算爬取頁',
    '```',
  ].join('\n');
}

/**
 * Builds the whole summary.
 * @param {object} input
 * @param {Record<string, object>} input.urlResults  config id -> {datasets, blocklist?, fullListReference?}
 * @param {object|null} input.synthetic   eval-synthetic.json content
 * @param {object|null} input.pages       eval-pages.json content
 * @param {object|null} input.latency     {blocklistLookupMs, prefixes}
 * @param {object} input.meta             {configs, temporal, engineVersion, dataVersions, environment, datasets, missingDatasets}
 * @returns {string}
 */
export function buildSummary(input) {
  const ctx = { urlResults: input.urlResults ?? {}, synthetic: input.synthetic ?? null, pages: input.pages ?? null, latency: input.latency ?? null, meta: input.meta ?? {} };
  return [
    '# ScamSense 評估結果摘要',
    '',
    '> 本檔由 `node evaluation/run-eval.mjs` 自動產生，請勿手動編輯。「偵測」與「誤報」都指風險等級達到門檻：主要門檻為「中」以上（會顯示橫幅或整頁警告），並另列「高」與「低」以上；括號內為 Wilson 95% 信賴區間。詐騙網域一律去連結化（例如 example[.]com）。',
    '',
    sectionTargets(ctx),
    '',
    sectionSetup(ctx),
    '',
    section165(ctx),
    '',
    sectionModa(ctx),
    '',
    sectionGlobal(ctx),
    '',
    sectionBenignUrl(ctx),
    '',
    sectionSynthetic(ctx),
    '',
    sectionPages(ctx),
    '',
    sectionLatency(ctx),
    '',
    sectionWeaknesses(ctx),
    '',
    sectionReproduce(),
    '',
  ].join('\n');
}

