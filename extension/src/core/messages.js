/**
 * Traditional Chinese (zh-TW) wording of every finding (design spec §2.5, §3).
 *
 * Every message is plain text, never HTML. Parameters can carry attacker-chosen
 * text (domains, URL user names, page phrases), so each one is cleaned first:
 * control, format and bidi characters are removed (they could reorder or hide
 * parts of a warning) and long values are shortened.
 */

/** zh-TW names of the verdict levels. */
export const LEVEL_LABELS = Object.freeze({ safe: '安全', low: '低風險', medium: '中風險', high: '高風險' });

/** zh-TW names of the lexicon categories (lexicon.json labels take precedence in messages). */
export const CATEGORY_LABELS = Object.freeze({
  investment: '投資詐騙',
  shopping: '購物詐騙',
  bank_phishing: '假冒銀行',
  government: '假冒政府機關',
  logistics: '假冒物流',
  gambling_crypto: '博弈與虛擬貨幣',
  urgency: '催促恐嚇',
  contact_push: '引導私下聯絡',
  job_task: '求職與刷單',
  romance_prize: '交友與中獎',
});

/** zh-TW names of the sensitive input fields counted in PageFacts.sensitive. */
export const FIELD_LABELS = Object.freeze({
  password: '密碼',
  card: '信用卡號',
  cvv: '安全碼',
  expiry: '信用卡有效期限',
  otp: '簡訊驗證碼',
  nationalId: '身分證字號',
  bankAccount: '銀行帳號',
});

const SCRIPT_LABELS = { latin: '拉丁', cyrillic: '西里爾', greek: '希臘', armenian: '亞美尼亞' };
const THREAT_LABELS = {
  MALWARE: '惡意軟體網站',
  SOCIAL_ENGINEERING: '詐騙或釣魚網站',
  UNWANTED_SOFTWARE: '散布有害軟體的網站',
  POTENTIALLY_HARMFUL_APPLICATION: '散布有害應用程式的網站',
};
const BLOCKLIST_SOURCE_LABELS = {
  '165_dns_suspended': '遭停止解析的涉詐網站',
  '165_fake_investment': '假投資（博弈）網站',
  moda_fraud_urls: '數位發展部停止解析的詐騙網址',
};
const CONTACT_APP_LABELS = { line: 'LINE', telegram: 'Telegram', whatsapp: 'WhatsApp' };

const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\u2028\u2029]/gu;
const MAX_PARAM_LENGTH = 80;
const MAX_LIST_ITEMS = 5;

/** Cleans one text parameter. */
function s(value, max = MAX_PARAM_LENGTH) {
  if (value === null || value === undefined) return '';
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  const text = String(value).replace(UNSAFE_CHARS, '').trim();
  const chars = [...text];
  return chars.length > max ? `${chars.slice(0, max - 1).join('')}…` : text;
}

/** A name in running Chinese text, spaced on its Latin sides ("模仿 Apple 官方網域"). */
function b(value) {
  const text = s(value);
  const lead = /^[A-Za-z0-9]/.test(text) ? ' ' : '';
  const trail = /[A-Za-z0-9]$/.test(text) ? ' ' : '';
  return `${lead}${text}${trail}`;
}

/** Formats a number for display (zh-TW grouping). */
function n(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString('zh-TW') : '';
}

function items(values, labels) {
  if (!Array.isArray(values)) return [];
  return values
    .slice(0, MAX_LIST_ITEMS)
    .map((value) => (labels && typeof value === 'string' && Object.hasOwn(labels, value) ? labels[value] : s(value, 30)))
    .filter(Boolean);
}

/** "密碼、簡訊驗證碼" */
function list(values, labels, separator = '、') {
  return items(values, labels).join(separator);
}

/** "「保證獲利」、「穩賺不賠」" */
function quoted(values) {
  return items(values).map((value) => `「${value}」`).join('、');
}

const template = (title, detail) => ({ title, detail });

const TEMPLATES = {
  // URL layer
  lookalike_homoglyph: (p) =>
    template(
      '網域用相似字元假冒品牌官網',
      `「${s(p.domain)}」${p.asciiDomain && p.asciiDomain !== p.domain ? `（實際網址為「${s(p.asciiDomain)}」）` : ''}用外觀相似的字元模仿${b(p.brand)}官方網域「${s(p.official)}」，肉眼很難分辨，極可能是仿冒網站。`,
    ),
  lookalike_typo: (p) =>
    template('網域與知名品牌官網極為相似', `「${s(p.domain)}」與${b(p.brand)}官方網域「${s(p.official)}」只差 ${n(p.distance)} 個字元，可能是仿冒網站。`),
  lookalike_tld_swap: (p) =>
    template(
      '網域名稱與品牌官網相同但結尾不同',
      `「${s(p.domain)}」使用與${b(p.brand)}官方網域「${s(p.official)}」相同的名稱，但網域結尾不同，並不是${b(p.brand)}的官方網站。`,
    ),
  lookalike_combo: (p) =>
    template(
      '網域夾帶知名品牌名稱',
      `「${s(p.domain)}」含有${b(p.brand)}的名稱「${s(p.token)}」，卻不是官方網域「${s(p.official)}」。詐騙網站常在品牌名稱前後加上 login、tw 等字樣冒充官網。`,
    ),
  lookalike_combo_typo: (p) =>
    template(
      '網域夾帶拼錯的品牌名稱',
      `「${s(p.domain)}」中的「${s(p.matched)}」與${b(p.brand)}的名稱「${s(p.token)}」只差 1 個字元，且不是官方網域「${s(p.official)}」，可能是仿冒網站。`,
    ),
  lookalike_subdomain: (p) =>
    template(
      '子網域偽裝成品牌官網',
      `網址開頭的「${s(p.matched)}」看似${b(p.brand)}官網，但實際網域是「${s(p.domain)}」，與${b(p.brand)}官方網域「${s(p.official)}」無關。`,
    ),
  brand_in_path: (p) =>
    template('網址路徑中出現品牌名稱', `網址路徑含有${b(p.brand)}的名稱「${s(p.token)}」，但這個網站並不是${b(p.brand)}官方網域「${s(p.official)}」。`),
  idn_mixed_script: (p) =>
    template('網域混用不同語系的字母', `「${s(p.label)}」同時使用${list(p.scripts, SCRIPT_LABELS, '與')}字母，這種寫法常被用來製造肉眼難以分辨的假網域。`),
  punycode_domain: (p) =>
    template(
      '使用國際化網域名稱',
      `此網站的網域「${s(p.host)}」含有非英文字元（編碼為「${s(p.asciiHost)}」）。中文網域本身合法，但也可能被用來混淆視聽，請確認網址正確。`,
    ),
  ip_host: (p) => template('網址直接使用 IP 位址', `網站以 IP 位址「${s(p.host)}」代替網域名稱。正規企業網站很少這樣做，詐騙網站則常藉此躲避封鎖。`),
  userinfo_in_url: (p) =>
    template('網址含有「@」偽裝字樣', `網址中「@」前面的「${s(p.username)}」不是真正的網站，瀏覽器實際連往的是「${s(p.host)}」，這是常見的網址偽裝手法。`),
  suspicious_tld: (p) =>
    template(
      '使用詐騙網站常見的網域結尾',
      p.ratio
        ? `網域結尾「.${s(p.tld)}」在 165 公布的詐騙網站中出現的比例，約為一般網站的 ${n(p.ratio)} 倍。`
        : `網域結尾「.${s(p.tld)}」常被詐騙網站使用。`,
    ),
  free_hosting: (p) =>
    template('架設在免費網站空間', `網站位於免費架站服務「${s(p.suffix)}」底下，任何人都能快速免費建立，常被用來架設短期詐騙頁面。`),
  deep_subdomain: (p) => template('網址層級異常多', `網址在「${s(p.domain)}」前面疊了 ${n(p.count)} 層子網域，可能是想把真正的網域藏在後面。`),
  long_hostname: (p) => template('網址異常冗長', `網域名稱長達 ${n(p.length)} 個字元，過長的網址常用來隱藏真正的網域。`),
  many_hyphens: (p) => template('網域含有多個連字號', `「${s(p.domain)}」含有 ${n(p.count)} 個連字號（-），詐騙網站常用這種方式拼湊品牌名稱與關鍵字。`),
  digit_heavy: (p) => template('網域夾雜大量數字', `「${s(p.domain)}」含有 ${n(p.count)} 個數字，詐騙集團常大量註冊這類隨機組合的網域。`),
  nonstandard_port: (p) => template('使用非標準連接埠', `網址指定了連接埠 ${s(p.port, 5)}，一般網站不需要這樣設定。`),
  domain_pattern_model: (p) =>
    template(
      '網域命名方式與已知詐騙網站相似',
      `「${s(p.domain)}」的命名特徵${Array.isArray(p.features) && p.features.length > 0 ? `（例如${quoted(p.features)}）` : ''}與 165 公布的詐騙網域高度相似（模型評分 ${n(p.percent)}%）。`,
    ),

  // Page layer
  brand_impersonation_form: (p) =>
    template(
      '冒用品牌名義索取個資',
      `網頁自稱是「${s(p.brand)}」並要求輸入${list(p.fields, FIELD_LABELS)}，但這裡不是${b(p.brand)}的官方網域，極可能是釣魚網站。`,
    ),
  brand_claim_unofficial: (p) =>
    template('網頁自稱品牌但非官方網站', `網頁的標題或標誌顯示為「${s(p.brand)}」，但「${s(p.domain)}」並不是${b(p.brand)}的官方網域。`),
  brand_mention_sensitive: (p) =>
    template(
      '提及品牌並要求輸入個資',
      `網頁內容提到「${s(p.brand)}」並要求輸入${list(p.fields, FIELD_LABELS)}，但這裡不是${b(p.brand)}的官方網站，請小心。`,
    ),
  lookalike_and_claim: (p) =>
    template(
      '仿冒網域搭配品牌內容',
      `網址模仿${b(p.brand)}的官方網域，網頁內容也打著「${s(p.brand)}」的名號，兩者同時出現是仿冒網站的典型特徵。`,
    ),
  brand_resource_hotlink: (p) =>
    template(
      '直接引用品牌官網的圖示',
      p.kind === 'favicon'
        ? `網頁的網站圖示直接取自${b(p.brand)}官方網域「${s(p.official)}」，仿冒網站常這樣讓頁面看起來更像官網。`
        : `網頁有 ${n(p.count)} 張圖片直接取自${b(p.brand)}官方網域「${s(p.official)}」，仿冒網站常這樣讓頁面看起來更像官網。`,
    ),
  sensitive_card: () => template('要求輸入信用卡號', '網頁有信用卡號輸入欄位。請先確認這是你信任的官方網站，再輸入卡號。'),
  sensitive_card_full: (p) =>
    template('要求完整信用卡資料', `網頁同時要求信用卡號與${list(p.fields, FIELD_LABELS)}，這些資料一旦外洩就可能被盜刷。`),
  sensitive_otp: () =>
    template('要求輸入簡訊驗證碼', '網頁要求輸入簡訊驗證碼或一次性密碼。驗證碼是確認交易的最後一道防線，切勿在不明網站輸入。'),
  sensitive_id: () => template('要求輸入身分證字號', '網頁要求輸入身分證字號，個資外洩可能被拿去冒名申辦帳戶或門號。'),
  sensitive_password: () => template('網頁有密碼欄位', '網頁要求輸入密碼。請先確認網址是官方網站再登入。'),
  sensitive_combo: (p) =>
    template('一次索取多項機敏資料', `網頁同時要求輸入${list(p.fields, FIELD_LABELS)}，正規網站很少在同一頁索取這麼多機敏資料。`),
  cross_domain_form: (p) =>
    template('表單資料會送往其他網站', `你在此頁輸入的${list(p.fields, FIELD_LABELS)}會被送到另一個網域「${s(p.target)}」，而不是目前的網站。`),
  insecure_sensitive_form: (p) =>
    template('未加密的網頁要求輸入機敏資料', `此網頁使用未加密的 HTTP 連線，卻要求輸入${list(p.fields, FIELD_LABELS)}，資料可能在傳送途中被竊取。`),
  scam_phrases_multi: (p) =>
    template('同時出現多種詐騙話術', `網頁同時出現${list(p.categories)}等 ${n(p.count)} 類詐騙常見用語。`),
  contact_push: (p) =>
    template(
      '引導加入 LINE 等私人通訊',
      `網頁引導你透過 ${list(p.apps, CONTACT_APP_LABELS)} 私下聯繫，並出現投資、博弈或求職相關用語，這是假投資與詐騙集團常見的手法。`,
    ),
  apk_download: () =>
    template('要求下載安裝 APK 檔', '網頁提供 Android 安裝檔（.apk）下載，並出現詐騙常見用語。來路不明的 App 可能竊取簡訊驗證碼與個資。'),
  null_links: (p) =>
    template('大量連結沒有實際目的地', `網頁上 ${n(p.total)} 個連結中有 ${n(p.nullCount)} 個點了不會前往任何頁面，常見於草率複製的仿冒網站。`),
  meta_refresh_external: (p) => template('自動跳轉到其他網站', `網頁設定會自動跳轉到另一個網域「${s(p.target)}」。`),
  taiwan_action: (p) => template('出現可疑的付款或索資要求', s(p.reason, 120) || '請先循官方管道確認付款或驗證要求。'),
  awareness_context: (p) =>
    template('疑似新聞或防詐宣導內容', `網頁出現${quoted(p.examples)}等新聞或防詐宣導用語，提到詐騙話術可能只是在說明案例，因此降低風險分數。`),

  // Reputation layer
  blocklist_165: (p) =>
    template(
      '已列入 165 詐騙網站名單',
      `「${s(p.domain)}」已列入內政部警政署 165 反詐騙諮詢專線公布的詐騙網站名單${items(p.sources, BLOCKLIST_SOURCE_LABELS).length > 0 ? `（${list(p.sources, BLOCKLIST_SOURCE_LABELS)}）` : ''}，請立即離開，切勿輸入任何資料或付款。`,
    ),
  safe_browsing: (p) =>
    template(
      'Google 安全瀏覽列為危險網站',
      `Google 安全瀏覽將「${s(p.domain)}」標記為${list(p.threats, THREAT_LABELS) || '危險網站'}，請勿繼續瀏覽或輸入任何資料。`,
    ),
  young_domain: (p) =>
    template(
      '網域剛註冊不久',
      p.days >= 1
        ? `「${s(p.domain)}」約在 ${n(p.days)} 天前才註冊${p.created ? `（${s(p.created, 10)}）` : ''}。詐騙網站常使用剛註冊的網域，用完即丟。`
        : `「${s(p.domain)}」今天才剛註冊。詐騙網站常使用剛註冊的網域，用完即丟。`,
    ),
  domain_on_hold: (p) =>
    template('網域已遭註冊機構暫停', `「${s(p.domain)}」目前處於註冊機構暫停解析（hold）的狀態，這常見於遭檢舉的詐騙網域。`),
  old_domain: (p) => template('網域已註冊多年', `「${s(p.domain)}」已註冊約 ${n(p.years)} 年，詐騙網站很少使用長期經營的網域。`),

  // Overrides
  official_domain: (p) => template('品牌官方網站', `「${s(p.domain)}」是${b(p.brand)}的官方網域。`),
  user_allowlisted: (p) => template('你已允許此網站', `你曾將「${s(p.domain)}」加入允許清單，因此不會顯示警告。`),
};

const SCAM_PHRASES_PREFIX = 'scam_phrases_';

function scamPhrasesTemplate(id, p) {
  const category = id.slice(SCAM_PHRASES_PREFIX.length);
  const label = s(p.categoryLabel, 20) || (Object.hasOwn(CATEGORY_LABELS, category) ? CATEGORY_LABELS[category] : '詐騙');
  return template(`出現${label}常見用語`, `網頁出現 ${n(p.count)} 個${label}常見說法，例如${quoted(p.examples)}。`);
}

/**
 * Returns the zh-TW title and detail of a finding.
 * @param {string} id      finding id (spec §3), including `scam_phrases_<category>`
 * @param {object} [params]
 * @returns {{title: string, detail: string}}
 */
export function msg(id, params = {}) {
  const p = params !== null && typeof params === 'object' ? params : {};
  if (typeof id === 'string' && Object.hasOwn(TEMPLATES, id)) return TEMPLATES[id](p);
  if (typeof id === 'string' && id.startsWith(SCAM_PHRASES_PREFIX)) return scamPhrasesTemplate(id, p);
  return template('偵測到可疑特徵', '此網頁有可疑特徵，請謹慎操作。');
}

/**
 * Builds a Finding (spec §2.5) with its zh-TW title and detail.
 * @param {string} id
 * @param {'url'|'page'|'reputation'} layer
 * @param {{points: number, severity: string}} rule  weight from config.rules
 * @param {object} [params]    message parameters
 * @param {object} [evidence]  machine-readable details (JSON-serialisable)
 * @returns {{id: string, layer: string, points: number, severity: string, title: string, detail: string, evidence: object}}
 */
export function createFinding(id, layer, rule, params = {}, evidence = {}) {
  const { title, detail } = msg(id, params);
  return { id, layer, points: rule.points, severity: rule.severity, title, detail, evidence };
}
