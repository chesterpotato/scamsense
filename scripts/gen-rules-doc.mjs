#!/usr/bin/env node
// Generates docs/detection-rules.md from the engine's real configuration, so the
// published rule table can never drift from the code:
//   points and severities  <- extension/src/core/config.js (DEFAULT_CONFIG)
//   zh-TW finding titles    <- extension/src/core/messages.js
//   lexicon weights         <- extension/data/lexicon.json
//   TLD tiers, model cutoffs <- extension/data/tlds.json, domain-model.json
// Only the plain-language trigger conditions below are written by hand; a unit
// test (tests/unit/docs-rules.test.mjs) fails when a rule has no condition or
// when the committed document is out of date.
//
//   node scripts/gen-rules-doc.mjs          write docs/detection-rules.md
//   node scripts/gen-rules-doc.mjs --check  exit 1 if the file is stale
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_CONFIG } from '../extension/src/core/config.js';
import { LEVEL_LABELS, msg } from '../extension/src/core/messages.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA = path.join(ROOT, 'extension', 'data');
export const OUTPUT = path.join(ROOT, 'docs', 'detection-rules.md');

const SEVERITY_LABELS = { critical: '極高', high: '高', medium: '中', low: '低', info: '參考' };

/** Plain-language trigger conditions (zh-TW), one per rule id in DEFAULT_CONFIG.rules. */
export const CONDITIONS = {
  // URL layer
  lookalike_homoglyph: '網域轉成 Unicode 後，把外觀相似的字元（西里爾字母 а、數字 0、rn 等）換回原字後，與品牌官方名稱相同，但實際字元不同；官方名稱至少 4 個字元。',
  lookalike_typo: '與品牌官方名稱只差 1 個字元（官方名稱 ≥ 5 字元）或 2 個字元（≥ 10 字元），也會去掉連字號再比一次。官方名稱是通用字（如 books、family）、列在品牌的 noTypo、或網域名稱是停用字時不比。',
  lookalike_tld_swap: '名稱與官方完全相同、只有網域結尾不同（例：cathaybk.com.tw → cathaybk.top）。名稱 ≥ 5 字元、不是通用字；在各國有大量合法網域的國際品牌（tldSwap: false）不適用。',
  lookalike_combo: '網域名稱含有品牌代表字（≥ 5 字元，例：cathaybk-login）卻不是官方網域；4 個字元的代表字必須是被連字號或數字隔開的完整片段。',
  lookalike_combo_typo: '網域名稱中被連字號或數字隔開的片段，與品牌代表字（≥ 6 字元）只差 1 個字元。',
  lookalike_subdomain: '子網域含有品牌代表字、官方名稱、同形字變體，或整個官方網域（例：cathaybk.com.tw.verify-account.top）。',
  brand_in_path: '網址路徑含有品牌代表字（≥ 5 字元），但網站不是該品牌的官方網域。',
  idn_mixed_script: '同一段網域混用拉丁字母與西里爾、希臘或亞美尼亞字母。',
  punycode_domain: '網域含有 xn-- 國際化網域（合法的中文網域也會觸發，因此只給很低的分數）。',
  ip_host: '網址直接使用公開 IP 位址，而不是網域名稱。',
  userinfo_in_url: '網址含有「@」前的使用者名稱，例如 https://bank.com@evil.com 實際連往 evil.com。',
  suspicious_tld: '網域結尾在 tlds.json 的可疑清單中；分數依該結尾在 165 詐騙網域與一般熱門網站中的出現比例分級（見下表）。',
  free_hosting: '網站是免費架站服務底下的子網域（tlds.json 的 freeHostingSuffixes，例如 *.wixsite.com、*.netlify.app）。',
  deep_subdomain: '主機名稱有 4 層以上子網域。',
  long_hostname: '主機名稱超過 50 個字元。',
  many_hyphens: '網域名稱含有 3 個以上連字號。',
  digit_heavy: '網域名稱含有 4 個以上數字且 3 個以上字母。',
  nonstandard_port: '網址指定 80、443 以外的連接埠（示範模式不計）。',
  domain_pattern_model: '網域模式模型（字元 n-gram 邏輯斯迴歸，以 165 詐騙網域與熱門網站訓練）算出的機率超過門檻；官方品牌網域不計。',
  // Page layer
  brand_impersonation_form: '網頁在標題、og 標籤、前幾個標題或標誌圖片中自稱某品牌（最多 2 個品牌；僅藏在不可見 og 標籤的多餘品牌不會抵銷可見品牌宣稱），但不是該品牌官網，且要求輸入密碼、信用卡號、簡訊驗證碼、身分證字號或銀行帳號。',
  brand_claim_unofficial: '網頁自稱某品牌（最多 2 個品牌）但不是官網，且沒有機敏欄位。',
  brand_mention_sensitive: '品牌只出現在內文（最多 2 個品牌），且頁面有機敏欄位。',
  lookalike_and_claim: '網址仿冒品牌 B，網頁內容也自稱或提到 B。',
  brand_resource_hotlink: '網站圖示直接取自品牌官網，或有 2 張以上圖片取自品牌官網。',
  sensitive_card: '有信用卡號欄位。',
  sensitive_card_full: '信用卡號之外還要求安全碼或有效期限。',
  sensitive_otp: '有簡訊驗證碼／一次性密碼欄位（一般的圖形驗證碼不算）。',
  sensitive_id: '有身分證字號欄位。',
  sensitive_password: '有密碼欄位。',
  sensitive_combo: '同一頁要求信用卡號、簡訊驗證碼、身分證字號、銀行帳號、密碼中的 3 種以上。',
  cross_domain_form: '含機敏欄位的表單送往另一個可註冊網域；送往官方金流或銀行網域者除外。',
  insecure_sensitive_form: '未加密的 http: 網頁卻有機敏欄位（示範模式不計）。',
  scam_phrases: '每個話術類別依命中的不同說法數計分：第 1 個給「首個」分、之後每個加「每個」分，最多到「上限」（見下表）。',
  scam_phrases_multi: '命中 3 個以上話術類別（「催促時限」不算）。',
  contact_push: '有 LINE／Telegram／WhatsApp 連結，且出現 2 個以上投資、博弈或打工刷單用語。',
  apk_download: '有 .apk 下載連結，且出現任何詐騙話術。',
  null_links: '有機敏欄位，且 10 個以上連結中一半以上點了不會前往任何頁面。',
  meta_refresh_external: '網頁設定自動跳轉到另一個可註冊網域。',
  taiwan_action: '短文中的台灣詐騙話術同時要求具體操作或交付敏感資料。頁面層只加到 70 分，避免與同一段話重複計分。',
  awareness_context: '在可見標題或內文出現 3 個以上新聞或防詐宣導用語（lexicon.json 的 awarenessTerms；不可見 meta 標籤不計），例如新聞報導詐騙案例時，降低分數。',
  // Reputation layer
  blocklist_165: '網域在 165 詐騙網站清單中（本機雜湊比對，或後端查詢確認）。',
  safe_browsing: 'Google 安全瀏覽將網域列為危險網站。',
  young_domain: 'RDAP 查到的註冊日期距今很近（見下表）。',
  domain_on_hold: 'RDAP 狀態為 client hold 或 server hold（註冊機構已暫停解析）。',
  old_domain: '網域已註冊多年（見下表），降低分數。',
  // Overrides
  official_domain: '網域是 brands.json 中某品牌的官方網域（含 infraDomains）：分數歸零，除非同時被 165 或安全瀏覽列管。',
  user_allowlisted: '使用者已把網域加入允許清單：分數歸零，除非同時被 165 或安全瀏覽列管。',
};

const LAYERS = [
  {
    title: '網址層（只看網址字串，不需要網路）',
    ids: ['lookalike_homoglyph', 'lookalike_typo', 'lookalike_tld_swap', 'lookalike_combo', 'lookalike_combo_typo', 'lookalike_subdomain', 'brand_in_path', 'idn_mixed_script', 'punycode_domain', 'ip_host', 'userinfo_in_url', 'suspicious_tld', 'free_hosting', 'deep_subdomain', 'long_hostname', 'many_hyphens', 'digit_heavy', 'nonstandard_port', 'domain_pattern_model'],
  },
  {
    title: '頁面層（內容腳本擷取的頁面特徵，只在本機分析）',
    ids: ['brand_impersonation_form', 'brand_claim_unofficial', 'brand_mention_sensitive', 'lookalike_and_claim', 'brand_resource_hotlink', 'sensitive_card', 'sensitive_card_full', 'sensitive_otp', 'sensitive_id', 'sensitive_password', 'sensitive_combo', 'cross_domain_form', 'insecure_sensitive_form', 'scam_phrases', 'scam_phrases_multi', 'contact_push', 'apk_download', 'null_links', 'meta_refresh_external', 'taiwan_action', 'awareness_context'],
  },
  {
    title: '信譽層（只把網域送到後端查詢，且只在網站已可疑時）',
    ids: ['blocklist_165', 'safe_browsing', 'young_domain', 'domain_on_hold', 'old_domain'],
  },
  { title: '直接判定安全', ids: ['official_domain', 'user_allowlisted'] },
];

const readJson = (name) => JSON.parse(readFileSync(path.join(DATA, name), 'utf8'));
const cell = (text) => String(text).replaceAll('|', '\\|').replaceAll('\n', ' ');

function pointsOf(id, rule) {
  if (Array.isArray(rule.tiers)) {
    const values = rule.tiers.map((tier) => tier.points);
    return `${Math.min(...values)}～${Math.max(...values)}`;
  }
  if (id === 'scam_phrases') return '依類別';
  return String(rule.points);
}

function severityOf(rule) {
  if (Array.isArray(rule.tiers)) return [...new Set(rule.tiers.map((tier) => SEVERITY_LABELS[tier.severity]))].join('／');
  return SEVERITY_LABELS[rule.severity] ?? rule.severity;
}

function titleOf(id) {
  if (id === 'scam_phrases') return '出現某類詐騙常見用語（scam_phrases_<類別>）';
  return msg(id, {}).title;
}

/** Builds the Markdown document. */
export function renderRulesDoc(config = DEFAULT_CONFIG) {
  const lexicon = readJson('lexicon.json');
  const tlds = readJson('tlds.json');
  const model = readJson('domain-model.json');
  const brands = readJson('brands.json');
  const rules = config.rules;

  const missing = Object.keys(rules).filter((id) => !Object.hasOwn(CONDITIONS, id));
  if (missing.length > 0) throw new Error(`no zh-TW condition for rule(s): ${missing.join(', ')}`);
  const listed = new Set(LAYERS.flatMap((layer) => layer.ids));
  const unlisted = Object.keys(rules).filter((id) => !listed.has(id));
  if (unlisted.length > 0) throw new Error(`rule(s) missing from the layer tables: ${unlisted.join(', ')}`);

  const out = [];
  out.push('# 偵測規則與權重');
  out.push('');
  out.push('> 本文件由 `node scripts/gen-rules-doc.mjs` 依程式實際設定自動產生（`extension/src/core/config.js`、');
  out.push('> `messages.js` 與 `extension/data/`），請勿手動修改；`npm test` 會檢查它是否與程式一致。');
  out.push('');
  out.push('## 1. 評分方式');
  out.push('');
  out.push('每條規則觸發時產生一個「發現」（分數＋中文標題＋說明），引擎把所有發現的分數相加，再依下列規則調整：');
  out.push('');
  out.push(`1. **仿冒網域類**（lookalike_*，每個品牌只取最強的一條）合計最多 ${config.scoring.lookalikeGroupCap} 分。`);
  out.push(`2. **詐騙話術類**（scam_phrases_*）合計最多 ${config.scoring.lexiconGroupCap} 分；頁面有機敏欄位時最多 ${config.scoring.lexiconGroupCapWithSensitiveFields} 分。`);
  out.push(`3. 任何**極高**等級的發現（165 清單、Google 安全瀏覽）會讓總分至少為 ${config.scoring.criticalFloor} 分。`);
  out.push('4. 官方品牌網域與使用者加入允許清單的網域直接歸零（仍會被 165／安全瀏覽覆蓋）。');
  out.push(`5. 本機分數達 ${config.reputationQuery.minScore} 分，或頁面要求機敏資料時，才會把網域送到後端查詢信譽。`);
  out.push('');
  out.push('風險等級依使用者在選項頁選擇的偵測靈敏度決定：');
  out.push('');
  out.push(`| 靈敏度 | ${LEVEL_LABELS.low} | ${LEVEL_LABELS.medium}（頁面提示條） | ${LEVEL_LABELS.high}（攔截並顯示警告頁） |`);
  out.push('|---|---:|---:|---:|');
  const presetNames = { strict: '嚴格', balanced: '平衡（預設）', relaxed: '寬鬆' };
  for (const [name, t] of Object.entries(config.sensitivityPresets)) {
    out.push(`| ${presetNames[name] ?? name} | ≥ ${t.low} | ≥ ${t.medium} | ≥ ${t.high} |`);
  }
  out.push('');
  out.push('分數低於「低風險」門檻為「安全」。');
  out.push('');

  let section = 2;
  for (const layer of LAYERS) {
    out.push(`## ${section}. ${layer.title}`);
    out.push('');
    out.push('| 規則 id | 警告標題 | 觸發條件 | 分數 | 等級 |');
    out.push('|---|---|---|---:|---|');
    for (const id of layer.ids) {
      const rule = rules[id];
      out.push(`| \`${id}\` | ${cell(titleOf(id))} | ${cell(CONDITIONS[id])} | ${pointsOf(id, rule)} | ${severityOf(rule)} |`);
    }
    out.push('');
    section++;
  }

  out.push(`## ${section}. 分級規則的細節`);
  out.push('');
  out.push('### 可疑網域結尾（suspicious_tld）');
  out.push('');
  out.push('比例 = 該結尾在 165 詐騙網域中的占比 ÷ 在 Tranco 熱門網站中的占比（加一平滑）。');
  out.push('');
  out.push('| 比例 | 分數 |');
  out.push('|---:|---:|');
  for (const tier of tlds.suspiciousTldTiers) out.push(`| ≥ ${tier.minRatio} 倍 | ${tier.points} |`);
  out.push('');
  const tldNames = Object.entries(tlds.suspiciousTlds).sort((a, b) => b[1].ratio - a[1].ratio).map(([tld, info]) => `.${tld}（${info.ratio}）`);
  out.push(`目前列管 ${tldNames.length} 個結尾：${tldNames.join('、')}。免費架站服務共 ${tlds.freeHostingSuffixes.length} 個。`);
  out.push('');
  out.push('### 網域模式模型（domain_pattern_model）');
  out.push('');
  out.push('| 模型機率 | 分數 | 等級 |');
  out.push('|---:|---:|---|');
  for (const tier of rules.domain_pattern_model.tiers) {
    out.push(`| ≥ ${model.thresholds[tier.threshold]} | ${tier.points} | ${SEVERITY_LABELS[tier.severity]} |`);
  }
  out.push('');
  out.push('模型訓練與評估方式見 [evaluation/results/domain-model-metrics.md](../evaluation/results/domain-model-metrics.md)。');
  out.push('');
  out.push('### 網域年齡（young_domain／old_domain）');
  out.push('');
  out.push('| 條件 | 分數 |');
  out.push('|---|---:|');
  for (const tier of rules.young_domain.tiers) out.push(`| 註冊未滿 ${tier.maxAgeDays} 天 | ${tier.points} |`);
  for (const tier of rules.old_domain.tiers) out.push(`| 註冊滿 ${tier.minAgeDays} 天 | ${tier.points} |`);
  out.push('');
  out.push('### 詐騙話術類別（scam_phrases_<類別>）');
  out.push('');
  out.push('| 類別 | 名稱 | 說法數 | 首個 | 每個 | 上限 |');
  out.push('|---|---|---:|---:|---:|---:|');
  for (const [id, category] of Object.entries(lexicon.categories)) {
    const w = category.weight;
    out.push(`| \`${id}\` | ${category.label} | ${category.phrases.length} | ${w.first} | ${w.each} | ${w.cap} |`);
  }
  out.push('');
  out.push(`宣導／新聞用語（awareness_context）共 ${lexicon.awarenessTerms.length} 個。完整詞庫見 \`extension/data/lexicon.json\`。`);
  out.push('');
  out.push('### 品牌資料');
  out.push('');
  const officialCount = brands.brands.reduce((sum, b) => sum + b.domains.length + (b.infraDomains?.length ?? 0), 0);
  out.push(`\`extension/data/brands.json\` 收錄 ${brands.brands.length} 個品牌、${officialCount} 個官方網域（含 infraDomains），`);
  out.push(`另有 ${brands.genericTokens.length} 個通用字、${brands.lookalikeStopWords.length} 個停用字、${brands.platformDomains.length} 個平台網域、${brands.userContentHosts.length} 個使用者內容主機。`);
  out.push('每個官方網域的查證依據見 `evaluation/data/brand_verification.tsv`；欄位定義見 [design-spec.md](design-spec.md) §4.1。');
  out.push('');
  return out.join('\n');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const doc = renderRulesDoc();
  if (process.argv.includes('--check')) {
    const current = readFileSync(OUTPUT, 'utf8');
    if (current !== doc) {
      console.error('docs/detection-rules.md is out of date: run node scripts/gen-rules-doc.mjs');
      process.exit(1);
    }
    console.log('docs/detection-rules.md is up to date');
  } else {
    writeFileSync(OUTPUT, doc);
    console.log(`wrote ${path.relative(process.cwd(), OUTPUT)}`);
  }
}
