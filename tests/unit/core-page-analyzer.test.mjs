import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { createBrandIndex } from '../../extension/src/core/brand-index.js';
import { DEFAULT_CONFIG } from '../../extension/src/core/config.js';
import { parseHostInfo } from '../../extension/src/core/domain.js';
import { analyzePage, createLexicon, FIELD_KINDS, SENSITIVE_FORM_FIELDS } from '../../extension/src/core/page-analyzer.js';
import { parsePsl } from '../../extension/src/core/psl.js';
import { createSkeletonizer } from '../../extension/src/core/similarity.js';
import { confusables, fixture, pslText, signals } from '../fixtures/core/helpers.mjs';

const psl = parsePsl(pslText);
const index = createBrandIndex(fixture('brands.json'), { psl, skeleton: createSkeletonizer(confusables) });
const lexicon = createLexicon(fixture('lexicon.json'));

/** Runs analyzePage with the context the engine would build. */
function page(url, pageSignals, { demoMode = false, ...overrides } = {}) {
  const host = parseHostInfo(url, { psl, demoMode });
  assert.equal(host.skip, undefined, `${url} was skipped`);
  const siteBrand = 'siteBrand' in overrides ? overrides.siteBrand : index.officialBrandOf(host.registrableDomain);
  const officialBrand = 'officialBrand' in overrides ? overrides.officialBrand : siteBrand;
  const lookalikes = siteBrand === null ? index.findLookalikes(host) : [];
  return analyzePage(host, pageSignals, { config: DEFAULT_CONFIG, brandIndex: index, lexicon, psl, officialBrand, siteBrand, lookalikes });
}
const ids = (result) => result.findings.map((f) => f.id).sort();
const find = (result, id) => result.findings.find((f) => f.id === id);
const points = (result, id) => find(result, id)?.points;

function build(parts = {}) {
  return {
    v: 1,
    title: '',
    meta: { ogSiteName: '', ogTitle: '', applicationName: '', description: '', refresh: null },
    headings: [],
    logos: [],
    text: '',
    forms: [],
    inputs: [],
    links: { total: 0, nullCount: 0, hosts: {}, contact: { line: 0, telegram: 0, whatsapp: 0 }, apk: 0 },
    resources: { favicons: [], imageHosts: {}, scriptHosts: {}, styleHosts: {} },
    iframes: { count: 0, hosts: {} },
    stats: { textLength: 0, collectMs: 1, truncated: false },
    ...parts,
  };
}
const field = (attrs) => ({ form: 0, tag: 'input', type: 'text', name: '', id: '', placeholder: '', autocomplete: '', ariaLabel: '', label: '', maxLength: null, inputMode: '', visible: true, ...attrs });
const sensitiveOf = (inputs) => page('https://example.com/', build({ inputs, forms: [{ action: '', method: 'post', inputCount: inputs.length }] })).facts.sensitive;

describe('page analyzer: realistic pages', () => {
  test('fake bank login on a look-alike domain', () => {
    const result = page('https://cathaybk-login.top/ebank/login', signals('fake-bank-login'));
    for (const id of ['brand_impersonation_form', 'lookalike_and_claim', 'brand_resource_hotlink', 'sensitive_otp', 'sensitive_id', 'sensitive_password', 'sensitive_combo', 'cross_domain_form', 'null_links', 'scam_phrases_bank_phishing']) {
      assert.ok(find(result, id), `missing ${id}`);
    }
    const impersonation = find(result, 'brand_impersonation_form');
    assert.equal(impersonation.points, 45);
    assert.equal(impersonation.evidence.brandId, 'cathaybk');
    assert.deepEqual(impersonation.evidence.fields, ['password', 'otp', 'nationalId']);
    assert.equal(find(result, 'cross_domain_form').evidence.target, 'secure-verify-center.xyz');
    assert.equal(find(result, 'brand_resource_hotlink').evidence.kind, 'favicon');
    assert.deepEqual(result.facts.sensitive, { password: 1, card: 0, cvv: 0, expiry: 0, otp: 1, nationalId: 1, bankAccount: 0 });
    assert.deepEqual(result.facts.claimedBrands, [{ id: 'cathaybk', name: '國泰世華銀行', zones: ['title', 'og', 'logo', 'text'] }]);
    assert.deepEqual(result.facts.lexicon.bank_phishing, ['帳戶異常', '重新驗證', '身分驗證']);
  });

  test('installment-cancellation scam', () => {
    const result = page('https://esun-service.cc/cancel-installment', signals('installment-cancel'));
    assert.equal(find(result, 'brand_impersonation_form').evidence.brandId, 'esunbank');
    assert.deepEqual(find(result, 'brand_impersonation_form').evidence.fields, ['card', 'otp', 'bankAccount']);
    assert.deepEqual(find(result, 'sensitive_card_full').evidence.fields, ['cvv', 'expiry']);
    assert.deepEqual(find(result, 'sensitive_combo').evidence.fields, ['card', 'otp', 'bankAccount']);
    assert.deepEqual(result.facts.sensitive, { password: 0, card: 1, cvv: 1, expiry: 2, otp: 1, nationalId: 0, bankAccount: 1 });
    assert.equal(find(result, 'cross_domain_form'), undefined); // posts to itself
    assert.ok(result.facts.lexicon.bank_phishing.includes('解除分期'));
  });

  test('fake investment page pushing LINE', () => {
    const result = page('https://wealth-elite888.vip/', signals('fake-investment-line'));
    assert.equal(points(result, 'contact_push'), 15);
    assert.deepEqual(find(result, 'contact_push').evidence.apps, ['line']);
    assert.equal(points(result, 'scam_phrases_investment'), 30);
    const lexiconPoints = result.findings.filter((f) => f.id.startsWith('scam_phrases_')).reduce((sum, f) => sum + f.points, 0);
    assert.equal(lexiconPoints, 45); // group cap without sensitive fields
    assert.equal(find(result, 'scam_phrases_urgency').evidence.cappedFrom, 5);
    assert.deepEqual(result.facts.claimedBrands, []);
  });

  test('benign shop checkout with bank logos and a payment gateway', () => {
    const result = page('https://www.greenleaf-tea.com.tw/checkout', signals('benign-shop-checkout'));
    assert.deepEqual(ids(result), ['sensitive_card', 'sensitive_card_full']);
    assert.equal(result.facts.claimedBrands.length, 5);
  });

  test('news article about scams', () => {
    const result = page('https://news.daily-taipei.com.tw/society/20261218-fraud', signals('news-scam-article'));
    const awareness = find(result, 'awareness_context');
    assert.equal(awareness.points, -15);
    assert.equal(awareness.severity, 'info');
    assert.ok(result.facts.awarenessTerms >= 3);
    assert.deepEqual(result.facts.mentionedBrands, [{ id: 'cathaybk', name: '國泰世華銀行' }]);
    assert.equal(find(result, 'brand_mention_sensitive'), undefined);
    assert.equal(result.facts.sensitive.password, 0);
  });

  test('official bank page: no brand rules, facts still collected', () => {
    const result = page('https://www.cathaybk.com.tw/cathaybk/personal/', signals('official-bank'));
    assert.equal(result.findings.some((f) => f.id.startsWith('brand_') || f.id === 'lookalike_and_claim'), false);
    assert.deepEqual(result.facts.claimedBrands, []);
    assert.equal(result.facts.sensitive.password, 1);
  });

  test('fake ETC toll page and parcel-fee page', () => {
    const etc = page('https://fetc-pay.top/notice', signals('fake-etc-fine'));
    assert.equal(find(etc, 'brand_impersonation_form').evidence.brandId, 'fetc');
    assert.ok(etc.facts.lexicon.government.length >= 3);
    assert.equal(etc.facts.sensitive.expiry, 1);
    const parcel = page('https://post-tw-delivery.cyou/track', signals('parcel-fee'));
    assert.equal(find(parcel, 'brand_impersonation_form').evidence.brandId, 'post');
    assert.equal(find(parcel, 'brand_resource_hotlink').evidence.official, 'post.gov.tw');
  });
});

describe('page analyzer: sensitive field classification', () => {
  test('field kinds', () => {
    assert.deepEqual(FIELD_KINDS, ['password', 'card', 'cvv', 'expiry', 'otp', 'nationalId', 'bankAccount']);
    assert.deepEqual(SENSITIVE_FORM_FIELDS, ['password', 'card', 'otp', 'nationalId', 'bankAccount']);
  });

  test('autocomplete tokens and patterns', () => {
    const s = sensitiveOf([
      field({ type: 'password', name: 'pw' }),
      field({ autocomplete: 'billing cc-number' }),
      field({ name: 'card_no' }),
      field({ label: '信用卡號' }),
      field({ name: 'cvc' }),
      field({ placeholder: '卡片背面末三碼' }),
      field({ autocomplete: 'cc-exp-month' }),
      field({ name: 'otp' }),
      field({ autocomplete: 'one-time-code' }),
      field({ label: '簡訊驗證碼' }),
      field({ label: '身分證字號' }),
      field({ name: 'idno' }),
      field({ label: '銀行帳號' }),
      field({ name: 'account_number' }),
    ]);
    assert.deepEqual(s, { password: 1, card: 3, cvv: 2, expiry: 1, otp: 3, nationalId: 2, bankAccount: 2 });
  });

  test('expiry wording counts only next to a card field', () => {
    assert.equal(sensitiveOf([field({ name: 'expiry_date', label: '有效期限' })]).expiry, 0);
    assert.equal(sensitiveOf([field({ name: 'cardnumber' }), field({ name: 'expiry_date' })]).expiry, 1);
  });

  test('a plain 驗證碼 (captcha) is not an OTP field', () => {
    assert.equal(sensitiveOf([field({ label: '驗證碼', placeholder: '請輸入圖形驗證碼' })]).otp, 0);
  });

  test('invisible and non-text inputs are ignored', () => {
    const s = sensitiveOf([
      field({ type: 'password', visible: false }),
      field({ type: 'hidden', name: 'card_no' }),
      field({ type: 'checkbox', label: '信用卡號' }),
      field({ type: 'submit', name: 'otp' }),
      field({ type: 'email', name: 'email' }),
    ]);
    assert.deepEqual(Object.values(s), [0, 0, 0, 0, 0, 0, 0]);
  });

  test('patterns do not bridge two attributes', () => {
    assert.equal(sensitiveOf([field({ name: 'card', id: 'no' })]).card, 0);
    assert.equal(sensitiveOf([field({ name: 'card-no' })]).card, 1);
  });
});

describe('page analyzer: brand rules', () => {
  const loginForm = { forms: [{ action: '', method: 'post', inputCount: 1 }], inputs: [field({ type: 'password' })] };

  test('brand_claim_unofficial without sensitive fields', () => {
    const result = page('https://promo-example.com/', build({ title: '國泰世華銀行 年終優惠活動' }));
    assert.equal(points(result, 'brand_claim_unofficial'), 15);
    assert.match(find(result, 'brand_claim_unofficial').detail, /「國泰世華銀行」/);
  });

  test('brand_impersonation_form with sensitive fields', () => {
    const result = page('https://promo-example.com/', build({ headings: ['玉山銀行 網路銀行'], ...loginForm }));
    assert.equal(points(result, 'brand_impersonation_form'), 45);
    assert.equal(find(result, 'brand_claim_unofficial'), undefined);
  });

  test('more than two claimed brands is a portal, unless extras are only stuffed in invisible og meta (EXT-18)', () => {
    const result = page('https://promo-example.com/', build({ logos: ['國泰世華', '玉山銀行', '台新銀行'], ...loginForm }));
    assert.equal(result.facts.claimedBrands.length, 3);
    assert.equal(result.findings.some((f) => f.id.startsWith('brand_')), false);

    const stuffed = page('https://promo-example.com/', build({
      title: '國泰世華銀行 網路銀行',
      meta: { ogSiteName: '玉山銀行 台新銀行 中國信託', ogTitle: '', applicationName: '', description: '', refresh: null },
      ...loginForm,
    }));
    assert.equal(find(stuffed, 'brand_impersonation_form')?.evidence.brandId, 'cathaybk');
  });

  test('brand_mention_sensitive for brands only mentioned in the text', () => {
    const result = page('https://promo-example.com/', build({ text: '請輸入您的玉山銀行網銀密碼', ...loginForm }));
    assert.equal(points(result, 'brand_mention_sensitive'), 10);
    const three = page('https://promo-example.com/', build({ text: '支援國泰世華、玉山銀行、台新銀行', ...loginForm }));
    assert.equal(find(three, 'brand_mention_sensitive'), undefined);
    const none = page('https://promo-example.com/', build({ text: '玉山銀行' }));
    assert.equal(find(none, 'brand_mention_sensitive'), undefined);
  });

  test('embedded brands (ubiquitous or payment) are claimed only in title/og and never mentioned', () => {
    const logos = page('https://shop-example.com/', build({ logos: ['PayPal', 'Google'], text: '使用 PayPal 或 Gmail 帳號登入', ...loginForm }));
    assert.deepEqual(logos.facts.claimedBrands, []);
    assert.deepEqual(logos.facts.mentionedBrands, []);
    const titled = page('https://shop-example.com/', build({ title: 'PayPal 登入', ...loginForm }));
    assert.equal(find(titled, 'brand_impersonation_form').evidence.brandId, 'paypal');
  });

  test('convenience-store and courier brands (shipping options) are claimed only in title/og', () => {
    const shippingIndex = createBrandIndex({
      genericTokens: [],
      brands: [
        { id: 'seven', name: '7-ELEVEN', nameEn: '7-ELEVEN', category: 'convenience', domains: ['7-11.com.tw'], keywords: ['7-ELEVEN', '統一超商'], tokens: [], ubiquitousEmbeds: false, tldSwap: true },
        { id: 'tcat', name: '黑貓宅急便', nameEn: 'T-CAT', category: 'logistics', domains: ['t-cat.com.tw'], keywords: ['黑貓宅急便'], tokens: ['t-cat'], ubiquitousEmbeds: false, tldSwap: true },
      ],
    }, { psl, skeleton: createSkeletonizer(confusables) });
    const run = (url, pageSignals) => {
      const host = parseHostInfo(url, { psl });
      return analyzePage(host, pageSignals, { config: DEFAULT_CONFIG, brandIndex: shippingIndex, lexicon, psl, officialBrand: null, siteBrand: null, lookalikes: [] });
    };
    const cardForm = {
      forms: [{ action: '', method: 'post', inputCount: 3 }],
      inputs: [field({ name: 'cardNumber', autocomplete: 'cc-number', label: '信用卡號' }), field({ name: 'exp', autocomplete: 'cc-exp' }), field({ name: 'cvc', autocomplete: 'cc-csc' })],
    };
    // A small shop's checkout: shipping options as headings and logos next to card fields.
    const checkout = run('https://small-tea-shop.com.tw/checkout', build({
      title: '結帳 - 小小茶舖', headings: ['結帳', '7-ELEVEN 超商取貨', '黑貓宅急便 宅配'], logos: ['7-ELEVEN', '黑貓宅急便'], text: '取貨方式 7-ELEVEN 黑貓宅急便', ...cardForm,
    }));
    assert.deepEqual(checkout.facts.claimedBrands, []);
    assert.deepEqual(checkout.facts.mentionedBrands, []);
    assert.equal(checkout.findings.some((f) => f.id.startsWith('brand_')), false);
    // A fake parcel-fee page names the courier in its title: still an impersonation.
    const fake = run('https://parcel-fee.top/', build({ title: '黑貓宅急便 補繳運費', ...cardForm }));
    assert.equal(find(fake, 'brand_impersonation_form').evidence.brandId, 'tcat');
  });

  test('lookalike_and_claim needs a URL look-alike of the same brand', () => {
    const result = page('https://cathaybk-login.top/', build({ text: '國泰世華 客服中心' }));
    assert.equal(points(result, 'lookalike_and_claim'), 15);
    assert.equal(find(result, 'lookalike_and_claim').evidence.lookalikeType, 'lookalike_combo');
    const other = page('https://cathaybk-login.top/', build({ text: '玉山銀行 客服中心' }));
    assert.equal(find(other, 'lookalike_and_claim'), undefined);
  });

  test('brand_resource_hotlink: favicon or 2+ images from a brand domain', () => {
    const images = page('https://promo-example.com/', build({ resources: { favicons: [], imageHosts: { 'www.esunbank.com': 2 } } }));
    assert.equal(find(images, 'brand_resource_hotlink').evidence.kind, 'image');
    assert.equal(find(images, 'brand_resource_hotlink').evidence.count, 2);
    const one = page('https://promo-example.com/', build({ resources: { favicons: [], imageHosts: { 'www.esunbank.com': 1 } } }));
    assert.equal(find(one, 'brand_resource_hotlink'), undefined);
    const ubiquitous = page('https://promo-example.com/', build({ resources: { favicons: ['https://www.google.com/favicon.ico'], imageHosts: { 'www.gstatic.com': 9 } } }));
    assert.equal(find(ubiquitous, 'brand_resource_hotlink'), undefined);
  });

  test('user-content hosts: the site brand is genuine, other brands are not', () => {
    const google = index.getBrand('google');
    const own = page('https://docs.google.com/forms/x', build({ title: 'Gmail 帳戶驗證', resources: { favicons: ['https://ssl.gstatic.com/favicon.ico'], imageHosts: {} }, ...loginForm }), { officialBrand: null, siteBrand: google });
    assert.equal(own.findings.some((f) => f.id.startsWith('brand_')), false);
    const fake = page('https://docs.google.com/forms/x', build({ title: '國泰世華銀行 帳戶驗證', ...loginForm }), { officialBrand: null, siteBrand: google });
    assert.equal(find(fake, 'brand_impersonation_form').evidence.brandId, 'cathaybk');
  });
});

describe('page analyzer: form, link and lexicon rules', () => {
  const formParts = (action, inputs = [field({ type: 'password' })]) => ({ forms: [{ action, method: 'post', inputCount: inputs.length }], inputs });
  const withForm = (action, inputs) => build(formParts(action, inputs));

  test('cross_domain_form', () => {
    assert.equal(points(page('https://shop-example.com/login', withForm('https://collector.example.net/x')), 'cross_domain_form'), 15);
    assert.equal(find(page('https://shop-example.com/login', withForm('https://auth.shop-example.com/x')), 'cross_domain_form'), undefined);
    assert.equal(find(page('https://shop-example.com/login', withForm('/login/submit')), 'cross_domain_form'), undefined);
    assert.equal(find(page('https://shop-example.com/login', withForm('javascript:void(0)')), 'cross_domain_form'), undefined);
    assert.equal(find(page('https://shop-example.com/pay', withForm('https://payment.ecpay.com.tw/x', [field({ autocomplete: 'cc-number' })])), 'cross_domain_form'), undefined);
    assert.equal(find(page('https://shop-example.com/pay', withForm('https://epos.cathaybk.com.tw/x', [field({ autocomplete: 'cc-number' })])), 'cross_domain_form'), undefined);
    assert.equal(find(page('https://shop-example.com/', withForm('https://collector.example.net/x', [field({ name: 'email' })])), 'cross_domain_form'), undefined);
    const outside = build({ forms: [{ action: 'https://collector.example.net/', method: 'post', inputCount: 0 }], inputs: [field({ form: -1, type: 'password' })] });
    assert.equal(find(page('https://shop-example.com/', outside), 'cross_domain_form'), undefined);
  });

  test('insecure_sensitive_form on http pages, except demo hosts', () => {
    assert.equal(points(page('http://shop-example.com/login', withForm('')), 'insecure_sensitive_form'), 15);
    assert.equal(find(page('https://shop-example.com/login', withForm('')), 'insecure_sensitive_form'), undefined);
    assert.equal(find(page('http://shop-example.com.localhost:8080/login', withForm(''), { demoMode: true }), 'insecure_sensitive_form'), undefined);
  });

  test('scam phrase weights: first + each, capped per category', () => {
    const one = page('https://example.com/', build({ text: '保證獲利' }));
    assert.equal(points(one, 'scam_phrases_investment'), 12);
    const two = page('https://example.com/', build({ text: '保證獲利 穩賺不賠' }));
    assert.equal(points(two, 'scam_phrases_investment'), 20);
    const many = page('https://example.com/', build({ text: '保證獲利 穩賺不賠 老師帶單 飆股 內線消息' }));
    assert.equal(points(many, 'scam_phrases_investment'), 30);
    assert.deepEqual(find(many, 'scam_phrases_investment').evidence.phrases, ['保證獲利', '穩賺不賠', '老師帶單', '飆股', '內線消息']);
    assert.equal(find(many, 'scam_phrases_investment').severity, 'medium');
  });

  test('scam_phrases_multi for 3+ categories', () => {
    const result = page('https://example.com/', build({ text: '包裹無法投遞 恭喜您中獎 倒閉清倉' }));
    assert.equal(points(result, 'scam_phrases_multi'), 10);
    assert.deepEqual(find(result, 'scam_phrases_multi').evidence.categories, ['shopping', 'logistics', 'romance_prize']);
  });

  test('the lexicon group is capped at 45, or 60 with sensitive fields', () => {
    const text = '保證獲利 穩賺不賠 老師帶單 飆股 | 帳戶異常 重新驗證 解除分期 取消分期 | 交通違規 罰鍰 逾期未繳 電子罰單 | 立即處理';
    const sum = (result) => result.findings.filter((f) => f.id.startsWith('scam_phrases_')).reduce((total, f) => total + f.points, 0);
    assert.equal(sum(page('https://example.com/', build({ text }))), 45);
    assert.equal(sum(page('https://example.com/', build({ text, ...formParts('') }))), 60);
  });

  test('urgency does not count towards scam_phrases_multi', () => {
    const result = page('https://example.com/', build({ text: '保證獲利 帳戶異常 立即處理 24小時內' }));
    assert.equal(find(result, 'scam_phrases_multi'), undefined);
  });

  test('contact_push needs a chat link and 2+ investment/gambling/job phrases', () => {
    const links = { total: 3, nullCount: 0, hosts: {}, contact: { line: 0, telegram: 2, whatsapp: 0 }, apk: 0 };
    assert.equal(points(page('https://example.com/', build({ links, text: '日領 輕鬆兼職' })), 'contact_push'), 15);
    assert.equal(find(page('https://example.com/', build({ links, text: '財富自由' })), 'contact_push'), undefined);
    assert.equal(find(page('https://example.com/', build({ links, text: '歡迎聯絡我們' })), 'contact_push'), undefined);
    assert.equal(find(page('https://example.com/', build({ links, text: '最後通知 立即處理' })), 'contact_push'), undefined);
  });

  test('apk_download needs any lexicon hit', () => {
    const links = { total: 3, nullCount: 0, hosts: {}, contact: {}, apk: 1 };
    assert.equal(points(page('https://example.com/', build({ links, text: '下載 App 即可領取獎品' })), 'apk_download'), 15);
    assert.equal(find(page('https://example.com/', build({ links, text: '下載官方 App' })), 'apk_download'), undefined);
  });

  test('null_links needs 10+ links, half of them dead, and sensitive fields', () => {
    const links = (total, nullCount) => ({ total, nullCount, hosts: {}, contact: {}, apk: 0 });
    assert.equal(points(page('https://example.com/', build({ links: links(10, 5), ...formParts('') })), 'null_links'), 8);
    assert.equal(find(page('https://example.com/', build({ links: links(9, 9), ...formParts('') })), 'null_links'), undefined);
    assert.equal(find(page('https://example.com/', build({ links: links(10, 4), ...formParts('') })), 'null_links'), undefined);
    assert.equal(find(page('https://example.com/', build({ links: links(20, 20) })), 'null_links'), undefined);
  });

  test('meta_refresh_external', () => {
    const refresh = (content) => build({ meta: { refresh: content } });
    assert.equal(points(page('https://example.com/', refresh('0; url=https://evil.example.net/landing')), 'meta_refresh_external'), 5);
    assert.equal(points(page('https://example.com/', refresh("0;URL='https://evil.example.net/'")), 'meta_refresh_external'), 5);
    assert.equal(find(page('https://example.com/', refresh('5;url=/next')), 'meta_refresh_external'), undefined);
    assert.equal(find(page('https://example.com/', refresh('30')), 'meta_refresh_external'), undefined);
    assert.equal(find(page('https://example.com/', refresh('0;url=javascript:alert(1)')), 'meta_refresh_external'), undefined);
  });

  test('awareness_context needs 3 distinct terms in visible text, not invisible meta (EXT-18 / SS-EVA-04)', () => {
    assert.equal(points(page('https://example.com/', build({ text: '記者報導 警方提醒民眾' })), 'awareness_context'), -15);
    assert.equal(find(page('https://example.com/', build({ text: '記者 報導' })), 'awareness_context'), undefined);
    const hiddenMeta = build({
      text: '保證獲利 穩賺不賠',
      meta: { ogSiteName: '記者報導', ogTitle: '警方', applicationName: '', description: '提醒民眾 165反詐騙', refresh: null },
    });
    assert.equal(find(page('https://example.com/', hiddenMeta), 'awareness_context'), undefined);
  });
});

describe('page analyzer: hostile input', () => {
  test('garbage signals never throw', () => {
    const garbage = [
      null,
      42,
      'text',
      [],
      { title: 5, meta: 'x', headings: 'x', logos: [1, null, {}], text: { toString: () => 'x' } },
      { forms: [null, 3, { action: 7 }], inputs: [null, 'x', { form: 'a', type: 5, visible: 'yes' }, { form: 99999, type: 'password', visible: true }] },
      { links: { total: -5, nullCount: 1e12, contact: { line: 'many' }, apk: Infinity } },
      { resources: { favicons: [1, 'javascript:alert(1)', 'http://[bad'], imageHosts: JSON.parse('{"__proto__": 5, "bad host": 3, "WWW.ESUNBANK.COM": 9}') } },
      { meta: { refresh: '0;url=http://[::1' } },
    ];
    for (const value of garbage) {
      const result = page('https://example.com/', value);
      assert.ok(Array.isArray(result.findings));
      assert.equal(typeof result.facts.awarenessTerms, 'number');
    }
  });

  test('host keys are normalised and own properties only', () => {
    const result = page('https://promo-example.com/', { resources: { imageHosts: JSON.parse('{"WWW.ESUNBANK.COM": 3}') } });
    assert.equal(find(result, 'brand_resource_hotlink').evidence.brandId, 'esunbank');
  });

  test('lists and strings are capped like the collector contract, dropping excess hidden inputs first (EXT-16)', () => {
    const inputs = Array.from({ length: 1000 }, () => field({ type: 'password' }));
    assert.equal(page('https://example.com/', { inputs }).facts.sensitive.password, 200);
    const padded = [...Array.from({ length: 250 }, () => field({ type: 'hidden', visible: false })), field({ type: 'password' })];
    assert.equal(page('https://example.com/', { inputs: padded }).facts.sensitive.password, 1);
    const text = `${'一'.repeat(20000)}保證獲利`;
    assert.equal(find(page('https://example.com/', { text }), 'scam_phrases_investment'), undefined);
  });

  test('requires a HostInfo and the engine context', () => {
    assert.throws(() => analyzePage({ skip: true }, {}, {}), TypeError);
    const host = parseHostInfo('https://example.com/', { psl });
    assert.throws(() => analyzePage(host, {}, { brandIndex: index }), TypeError);
  });
});

describe('page analyzer: createLexicon', () => {
  test('validates categories and weights, dedupes phrases', () => {
    const lex = createLexicon({
      categories: {
        investment: { weight: { first: 5, each: 1, cap: 6 }, phrases: ['保證獲利', '保證 獲利', '  ', 7, '穩賺'] },
        shopping: { label: '自訂', weight: { first: -1 }, phrases: ['清倉'] },
        'Bad-ID': { phrases: ['x'] },
        __proto__: { phrases: ['y'] },
      },
      awarenessTerms: ['警方', '警方'],
    });
    assert.deepEqual(lex.categories.map((c) => c.id), ['investment', 'shopping']);
    assert.deepEqual(lex.categories[0].weight, { first: 5, each: 1, cap: 6 });
    assert.equal(lex.categories[0].label, '投資詐騙'); // falls back to CATEGORY_LABELS
    assert.deepEqual(lex.categories[1].weight, DEFAULT_CONFIG.page.defaultLexiconWeight);
    assert.equal(lex.categories[1].label, '自訂');
    assert.deepEqual(lex.phrases, ['保證獲利', '穩賺', '清倉', '警方']);
    assert.equal(createLexicon(null).categories.length, 0);
  });
});
