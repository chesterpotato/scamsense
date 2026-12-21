import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { DEFAULT_CONFIG } from '../../extension/src/core/config.js';
import { CATEGORY_LABELS, createFinding, FIELD_LABELS, LEVEL_LABELS, msg } from '../../extension/src/core/messages.js';

const FALLBACK_TITLE = '偵測到可疑特徵';
const CJK = /[\u4e00-\u9fff]/;

/** Typical parameters of every finding id, as the analyzers pass them. */
const PARAMS = {
  lookalike_homoglyph: { domain: 'аpple.com', asciiDomain: 'xn--pple-43d.com', brand: 'Apple', official: 'apple.com' },
  lookalike_typo: { domain: 'cathaybk-login.com', brand: '國泰世華銀行', official: 'cathaybk.com.tw', distance: 1 },
  lookalike_tld_swap: { domain: 'cathaybk.net', brand: '國泰世華銀行', official: 'cathaybk.com.tw' },
  lookalike_combo: { domain: 'cathaybk-login.com', brand: '國泰世華銀行', official: 'cathaybk.com.tw', token: 'cathaybk' },
  lookalike_combo_typo: { domain: 'cathaybc-login.com', brand: '國泰世華銀行', official: 'cathaybk.com.tw', token: 'cathaybk', matched: 'cathaybc' },
  lookalike_subdomain: { domain: 'secure-login.xyz', brand: '國泰世華銀行', official: 'cathaybk.com.tw', matched: 'cathaybk' },
  brand_in_path: { brand: '國泰世華銀行', token: 'cathaybk', official: 'cathaybk.com.tw' },
  idn_mixed_script: { label: 'аpple', scripts: ['latin', 'cyrillic'] },
  punycode_domain: { host: '例子.台灣', asciiHost: 'xn--fsqu00a.xn--kpry57d' },
  ip_host: { host: '203.0.113.9' },
  userinfo_in_url: { username: 'www.cathaybk.com.tw', host: 'evil.example.com' },
  suspicious_tld: { tld: 'top', ratio: 20 },
  free_hosting: { suffix: 'github.io' },
  deep_subdomain: { domain: 'evil.top', count: 5 },
  long_hostname: { length: 72 },
  many_hyphens: { domain: 'secure-account-verify-tw.com', count: 3 },
  digit_heavy: { domain: 'tw1688shop.com', count: 4 },
  nonstandard_port: { port: '8080' },
  domain_pattern_model: { domain: 'wealth-elite888.vip', features: ['888', '88'], percent: 96 },
  brand_impersonation_form: { brand: '國泰世華銀行', fields: ['password', 'otp'] },
  brand_claim_unofficial: { brand: '國泰世華銀行', domain: 'promo-example.com' },
  brand_mention_sensitive: { brand: '玉山銀行', fields: ['password'] },
  lookalike_and_claim: { brand: '國泰世華銀行' },
  brand_resource_hotlink: { kind: 'favicon', brand: '中華郵政', official: 'post.gov.tw' },
  sensitive_card: {},
  sensitive_card_full: { fields: ['cvv', 'expiry'] },
  sensitive_otp: {},
  sensitive_id: {},
  sensitive_password: {},
  sensitive_combo: { fields: ['card', 'otp', 'bankAccount'] },
  cross_domain_form: { fields: ['password'], target: 'collector.example.net' },
  insecure_sensitive_form: { fields: ['password'] },
  scam_phrases_multi: { categories: ['投資詐騙', '假冒銀行', '假冒政府機關'], count: 3 },
  contact_push: { apps: ['line', 'telegram'] },
  apk_download: {},
  null_links: { total: 14, nullCount: 11 },
  meta_refresh_external: { target: 'evil.example.net' },
  taiwan_action: { reason: '以貸款為由要求先匯款。' },
  awareness_context: { examples: ['警方', '165反詐騙', '記者'] },
  blocklist_165: { domain: 'evil.top', sources: ['165_dns_suspended'] },
  safe_browsing: { domain: 'evil.top', threats: ['SOCIAL_ENGINEERING'] },
  young_domain: { domain: 'evil.top', days: 7, created: '2026-12-11' },
  domain_on_hold: { domain: 'evil.top' },
  old_domain: { domain: 'cathaybk.com.tw', years: 25 },
  official_domain: { domain: 'cathaybk.com.tw', brand: '國泰世華銀行' },
  user_allowlisted: { domain: 'example.com' },
};

function assertReadable({ title, detail }, label) {
  for (const text of [title, detail]) {
    assert.equal(typeof text, 'string', label);
    assert.ok(text.length > 0, label);
    assert.match(text, CJK, label);
    assert.doesNotMatch(text, /undefined|NaN|null|\[object|\$\{|<\/?[a-z]/i, `${label}: ${text}`);
  }
}

describe('messages: labels', () => {
  test('levels, categories and fields in Traditional Chinese', () => {
    assert.deepEqual(LEVEL_LABELS, { safe: '安全', low: '低風險', medium: '中風險', high: '高風險' });
    assert.deepEqual(Object.keys(CATEGORY_LABELS), ['investment', 'shopping', 'bank_phishing', 'government', 'logistics', 'gambling_crypto', 'urgency', 'contact_push', 'job_task', 'romance_prize']);
    assert.deepEqual(FIELD_LABELS, { password: '密碼', card: '信用卡號', cvv: '安全碼', expiry: '信用卡有效期限', otp: '簡訊驗證碼', nationalId: '身分證字號', bankAccount: '銀行帳號' });
    assert.ok(Object.isFrozen(LEVEL_LABELS) && Object.isFrozen(CATEGORY_LABELS) && Object.isFrozen(FIELD_LABELS));
  });
});

describe('messages: every finding has a title and detail', () => {
  test('every rule in the config has its own template', () => {
    const ids = Object.keys(DEFAULT_CONFIG.rules).filter((id) => id !== 'scam_phrases');
    for (const id of ids) {
      assert.ok(Object.hasOwn(PARAMS, id), `no test parameters for ${id}`);
      assert.notEqual(msg(id, PARAMS[id]).title, FALLBACK_TITLE, id);
    }
  });

  for (const [id, params] of Object.entries(PARAMS)) {
    test(id, () => {
      assertReadable(msg(id, params), id);
      assertReadable(msg(id, {}), `${id} without parameters`);
    });
  }

  test('scam_phrases_<category> for every category', () => {
    for (const [category, label] of Object.entries(CATEGORY_LABELS)) {
      const text = msg(`scam_phrases_${category}`, { count: 2, examples: ['保證獲利', '穩賺不賠'] });
      assert.equal(text.title, `出現${label}常見用語`);
      assert.equal(text.detail, `網頁出現 2 個${label}常見說法，例如「保證獲利」、「穩賺不賠」。`);
    }
    assert.equal(msg('scam_phrases_investment', { categoryLabel: '投資理財詐騙', count: 1, examples: ['飆股'] }).title, '出現投資理財詐騙常見用語');
  });
});

describe('messages: wording', () => {
  test('the typo example of the spec', () => {
    assert.deepEqual(msg('lookalike_typo', PARAMS.lookalike_typo), {
      title: '網域與知名品牌官網極為相似',
      detail: '「cathaybk-login.com」與國泰世華銀行官方網域「cathaybk.com.tw」只差 1 個字元，可能是仿冒網站。',
    });
  });

  test('domains and brands are quoted with 「」 and fields use Chinese names', () => {
    const detail = msg('brand_impersonation_form', { brand: '國泰世華銀行', fields: ['password', 'card', 'cvv', 'otp', 'nationalId', 'bankAccount'] }).detail;
    assert.match(detail, /「國泰世華銀行」/);
    assert.match(detail, /密碼、信用卡號、安全碼、簡訊驗證碼、身分證字號/); // lists stop after 5 items
    assert.match(msg('official_domain', PARAMS.official_domain).detail, /^「cathaybk\.com\.tw」是國泰世華銀行的官方網域。$/);
  });

  test('Latin brand names are spaced from Chinese text', () => {
    assert.match(msg('lookalike_homoglyph', PARAMS.lookalike_homoglyph).detail, /模仿 Apple 官方網域/);
    assert.match(msg('lookalike_homoglyph', PARAMS.lookalike_homoglyph).detail, /（實際網址為「xn--pple-43d\.com」）/);
  });

  test('numbers use zh-TW grouping', () => {
    assert.match(msg('null_links', { total: 12345, nullCount: 6789 }).detail, /12,345 個連結中有 6,789 個/);
  });

  test('variant wording', () => {
    assert.match(msg('young_domain', { domain: 'evil.top', days: 0 }).detail, /今天才剛註冊/);
    assert.match(msg('brand_resource_hotlink', { kind: 'image', brand: '玉山銀行', official: 'esunbank.com', count: 3 }).detail, /3 張圖片/);
    assert.match(msg('suspicious_tld', { tld: 'xyz', ratio: null }).detail, /常被詐騙網站使用/);
    assert.match(msg('safe_browsing', { domain: 'evil.top', threats: ['UNKNOWN_TYPE'] }).detail, /UNKNOWN_TYPE/);
    assert.match(msg('safe_browsing', { domain: 'evil.top', threats: [] }).detail, /危險網站/);
    assert.match(msg('blocklist_165', { domain: 'evil.top', sources: [] }).detail, /名單，請立即離開/);
  });
});

describe('messages: hostile parameters', () => {
  test('control, format and bidi characters are removed', () => {
    const detail = msg('userinfo_in_url', { username: 'www.cathaybk.com.tw\u202e\u200b\u0000\n', host: 'evil.example.com' }).detail;
    assert.doesNotMatch(detail, /[\u202e\u200b\u0000\n]/);
    assert.match(detail, /「www\.cathaybk\.com\.tw」/);
  });

  test('long values are shortened', () => {
    const detail = msg('userinfo_in_url', { username: 'a'.repeat(500), host: 'evil.example.com' }).detail;
    assert.match(detail, /「a{79}…」/);
  });

  test('markup stays inert text', () => {
    const detail = msg('cross_domain_form', { fields: ['password'], target: '<img src=x onerror=alert(1)>' }).detail;
    assert.ok(detail.includes('「<img src=x onerror=alert(1)>」'));
  });

  test('non-string parameters are dropped', () => {
    const text = msg('lookalike_typo', { domain: { toString: () => 'evil' }, brand: ['x'], official: Symbol.for('x'), distance: '1' });
    assert.doesNotMatch(text.detail, /evil|Symbol/);
  });

  test('unknown ids and prototype keys get the generic message', () => {
    for (const id of ['nope', '__proto__', 'constructor', 'toString', 'hasOwnProperty', 42, null]) {
      assert.equal(msg(id).title, FALLBACK_TITLE, String(id));
    }
    assert.equal(msg('lookalike_typo', null).title, '網域與知名品牌官網極為相似');
  });
});

describe('messages: createFinding', () => {
  test('builds a spec Finding', () => {
    const finding = createFinding('lookalike_typo', 'url', DEFAULT_CONFIG.rules.lookalike_typo, PARAMS.lookalike_typo, { brandId: 'cathaybk' });
    assert.deepEqual(finding, {
      id: 'lookalike_typo',
      layer: 'url',
      points: 45,
      severity: 'high',
      title: '網域與知名品牌官網極為相似',
      detail: '「cathaybk-login.com」與國泰世華銀行官方網域「cathaybk.com.tw」只差 1 個字元，可能是仿冒網站。',
      evidence: { brandId: 'cathaybk' },
    });
  });
});
