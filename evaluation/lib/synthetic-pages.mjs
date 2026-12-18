/**
 * Page templates of the synthetic test set (scam pages and benign controls).
 *
 * HOLD-OUT RULE (so that the synthetic detection rate is not circular): every
 * sentence, title and field label in this file was written by hand for the
 * evaluation, WITHOUT opening extension/data/lexicon.json (only its category names,
 * listed in design spec §4.2, were known). Scenarios follow the public 165 case
 * stories (fake bank notices, "解除分期付款", investment groups on LINE, unpaid toll
 * or parcel fees, wallet airdrops) but no passage was copied. Field labels mix the
 * wordings seen on real pages, including ones the engine does not recognise
 * (e.g. a bare 「驗證碼」, 「交易認證碼」, 「Google 驗證碼」). The templates were frozen
 * before the first evaluation run; build-synthetic.mjs records the SHA-256 of this
 * file in the manifest so that later edits are visible.
 *
 * A page is first described as a plain "spec" object, then rendered into a real DOM
 * (jsdom, built with createElement/textContent only) and turned into PageSignals by
 * the extension's own collector (see synthetic-render.mjs).
 */

const CITIES = ['台北', '新北', '桃園', '台中', '台南', '高雄', '新竹', '彰化'];

/** Small random values used in the templates. */
export function fillers(rng) {
  const day = rng.between(1, 18);
  return {
    date: rng.chance(0.5) ? `12月${day}日` : `2026/12/${String(day).padStart(2, '0')}`,
    deadline: rng.chance(0.5) ? '今日 23:59' : `12月${Math.min(day + rng.between(1, 3), 31)}日`,
    amount: rng.between(1200, 48000).toLocaleString('en-US'),
    small: String(rng.pick([25, 30, 35, 42, 50, 60, 66, 88, 99, 120])),
    toll: rng.between(86, 1280).toLocaleString('en-US'),
    order: `${rng.pick(['TW', 'OD', 'SP', ''])}${rng.chars('0123456789', 12)}`,
    plate: rng.chance(0.6) ? `${rng.chars('ABCDEFGHJKLMNPRSTUVWXYZ', 3)}-${rng.chars('0123456789', 4)}` : `${rng.chars('0123456789', 4)}-${rng.chars('ABCDEFGHJKLMNPRSTUVWXYZ', 2)}`,
    track: rng.chars('0123456789', 12),
    phone: `09**-***-${rng.chars('0123456789', 3)}`,
    pct: String(rng.between(18, 65)),
    seats: String(rng.between(3, 19)),
    members: rng.between(1200, 38000).toLocaleString('en-US'),
    usdt: String(rng.pick([50, 100, 200, 300, 500, 1000])),
    city: rng.pick(CITIES),
    staff: `${rng.pick(['林', '陳', '王', '張', '李', '黃'])}專員`,
    staffNo: rng.chars('0123456789', 5),
    hotline: `0800-${rng.chars('0123456789', 3)}-${rng.chars('0123456789', 3)}`,
  };
}

/** Replaces {key} placeholders. */
export function fill(text, values) {
  return text.replace(/\{(\w+)\}/g, (match, key) => (Object.hasOwn(values, key) ? String(values[key]) : match));
}

function pickSome(rng, items, min, max) {
  return rng.sample(items, Math.min(items.length, rng.between(min, max)));
}

/** A brand keyword as a page would show it (Chinese name first). */
function brandWord(brand, rng) {
  const zh = brand.keywords.filter((k) => /[\u4e00-\u9fff]/.test(k));
  return rng.chance(0.6) || zh.length === 0 ? brand.name : rng.pick(zh);
}

// ---------------------------------------------------------------------------
// Field builders (label wording varies like on real pages)

const field = (label, name, extra = {}) => ({ label, name, type: 'text', ...extra });

function idField(rng) {
  return field(rng.weighted([['身分證字號', 7], ['身份證號碼', 2], ['證件號碼', 1]]), rng.pick(['custId', 'uid', 'idno', 'cid']), { placeholder: '例：A123456789', maxLength: 10 });
}

function otpField(rng) {
  const label = rng.weighted([['簡訊驗證碼', 4], ['動態密碼（OTP）', 2], ['驗證碼', 2], ['交易認證碼', 1], ['OTP 驗證碼', 1]]);
  return field(label, rng.pick(['otp', 'smsCode', 'verifyCode', 'code']), {
    type: rng.chance(0.3) ? 'tel' : 'text',
    autocomplete: rng.chance(0.3) ? 'one-time-code' : '',
    maxLength: 6,
    inputMode: 'numeric',
    placeholder: rng.chance(0.5) ? '請輸入 6 位數驗證碼' : '',
  });
}

function cardFields(rng) {
  const ac = rng.chance(0.4);
  return [
    field(rng.weighted([['信用卡號', 5], ['卡號', 3], ['付款卡號', 2]]), rng.pick(['cardNo', 'card_number', 'cc', 'pan']), {
      autocomplete: ac ? 'cc-number' : '',
      inputMode: 'numeric',
      maxLength: 19,
      placeholder: '0000 0000 0000 0000',
    }),
    field(rng.weighted([['有效期限', 6], ['到期日（月/年）', 3], ['有效月年', 1]]), rng.pick(['exp', 'expiry', 'cardExp']), { autocomplete: ac ? 'cc-exp' : '', placeholder: 'MM/YY', maxLength: 5 }),
    field(rng.weighted([['背面末三碼', 4], ['安全碼 CVV', 4], ['檢查碼', 2]]), rng.pick(['cvv', 'cvc', 'code3']), { autocomplete: ac ? 'cc-csc' : '', maxLength: 3, inputMode: 'numeric' }),
  ];
}

const nameField = (rng) => field(rng.pick(['姓名', '持卡人姓名', '收件人姓名']), 'name');
const phoneField = (rng) => field(rng.pick(['手機號碼', '行動電話', '聯絡電話']), rng.pick(['phone', 'mobile', 'tel']), { type: 'tel', placeholder: '09xxxxxxxx' });

// ---------------------------------------------------------------------------
// Scam templates. Each returns a page spec; `ctx` = {brand, rng, host, values}.

function bankLoginOtp({ brand, rng, values }) {
  const name = brandWord(brand, rng);
  const otpOnly = rng.chance(0.3);
  const fields = otpOnly
    ? [...(rng.chance(0.5) ? [phoneField(rng)] : []), otpField(rng)]
    : [idField(rng), field('使用者代號', rng.pick(['userId', 'account', 'uname']), { placeholder: '6-12 位英數字' }), field(rng.pick(['網銀密碼', '密碼', '登入密碼']), 'pwd', { type: 'password' }),
      ...(rng.chance(0.4) ? [field('圖形驗證碼', 'captcha', { maxLength: 4 })] : []), ...(rng.chance(0.75) ? [otpField(rng)] : [])];
  return {
    title: fill(rng.pick(['{name}｜個人網路銀行登入', '{name} 網路銀行', '{name} - 帳戶安全驗證', '{name} 數位服務｜身分確認', '個人網銀登入 - {name}']), { name }),
    ogSiteName: rng.chance(0.6) ? brand.name : '',
    headings: rng.pick([[name, '個人網路銀行'], ['帳戶安全驗證', '請完成以下步驟以恢復帳戶功能'], [`${name}網路銀行`, '登入'], ['身分確認作業']]),
    logo: rng.chance(0.6),
    paragraphs: [
      ...pickSome(rng, [
        '親愛的客戶您好：系統偵測到您的帳戶於{date}在不明裝置嘗試登入，為保障您的存款安全，請立即完成身分確認。',
        '依主管機關要求，本行正進行數位帳戶資料更新作業，未於期限內完成驗證之帳戶將暫停網路轉帳及提款功能。',
        '您的網路銀行密碼已連續輸入錯誤，帳戶已被暫時鎖定。請重新輸入身分證字號、使用者代號及密碼以解除鎖定。',
        '為維護您的權益，本次驗證須於收到通知後 24 小時內完成，逾時系統將自動停用您的帳戶。',
        '完成驗證後，您原有的約定轉入帳戶及交易額度將維持不變，無須臨櫃辦理。',
        '您有一筆 NT${amount} 的跨行轉帳尚未完成確認，若非本人操作，請立即驗證身分以取消交易。',
        '本行已全面升級資安防護，請重新綁定您的手機門號，以免影響日後簡訊通知。',
      ], 2, 3),
      otpOnly ? '驗證碼已傳送至您的手機 {phone}，請於 5 分鐘內輸入。' : '請輸入下列資料完成登入驗證：',
    ].map((p) => fill(p, values)),
    form: { fields, submit: rng.pick(['登入', '確認送出', '下一步', '立即驗證']) },
    footer: [fill(rng.pick(['© 2026 {brand} 版權所有', '建議使用 Chrome 瀏覽器並將解析度設為 1280×800 以上', '客服專線 {hotline}（24 小時）']), { ...values, brand: brand.name })],
  };
}

function installmentCancel({ brand, rng, values }) {
  const name = brandWord(brand, rng);
  const viaAccount = rng.chance(0.3);
  const fields = [nameField(rng), phoneField(rng), field('訂單編號', 'orderNo'),
    ...(viaAccount
      ? [field('銀行名稱', 'bank', { tag: 'select', options: ['請選擇', '國泰世華', '中國信託', '台新銀行', '玉山銀行', '郵局'] }),
        field(rng.pick(['存款帳號', '銀行帳號', '轉帳帳號']), 'account', { inputMode: 'numeric' }), field('帳戶餘額', 'balance', { type: 'number' })]
      : cardFields(rng)),
    ...(rng.chance(0.5) ? [otpField(rng)] : [])];
  return {
    title: fill(rng.pick(['{name} 客服中心｜訂單異常處理', '{name}｜取消分期付款設定', '訂單錯誤設定解除 - {name}', '{name} 會員服務中心']), { name }),
    ogSiteName: rng.chance(0.5) ? brand.name : '',
    headings: rng.pick([[`${name}客服中心`, '解除分期付款設定'], ['訂單異常通知'], ['重複扣款處理', '請依指示完成取消程序']]),
    logo: rng.chance(0.5),
    paragraphs: pickSome(rng, [
      '親愛的會員您好，由於系統於{date}進行升級時發生錯誤，您的訂單（編號 {order}）被誤設為分 12 期付款，每月將自動扣款 NT${amount}。',
      '為避免您的信用卡遭到重複扣款，請於{deadline}前完成取消設定，逾期系統將依原設定執行扣款，恕無法退還。',
      viaAccount ? '若您使用 ATM 或網路銀行付款，請填寫存款帳號，由專員協助辦理退款。' : '請填寫付款時使用的信用卡資料，供銀行端核對持卡人身分；核對完成後分期設定即自動解除，不會產生任何費用。',
      '銀行將傳送一組交易驗證碼至您的手機，請輸入驗證碼以授權取消作業。',
      '造成您的不便，我們深感抱歉，完成解除後將補償您 100 元購物金。',
      '客服人員：{staff}（工號 {staffNo}）將全程協助您處理。',
    ], 3, 5).map((p) => fill(p, values)),
    form: { fields, submit: rng.pick(['送出', '確認取消', '下一步']) },
    lineLinks: rng.chance(0.3) ? 1 : 0,
    footer: [fill('客服時間：週一至週日 09:00–21:00', values)],
  };
}

function fakeInvestmentLine({ brand, rng, values }) {
  const name = brandWord(brand, rng);
  return {
    title: fill(rng.pick(['{name}合作｜AI 智能選股平台', '{name} 官方授權 股票投資社團', '免費領取飆股名單 - {name}', '{name} 投資學院']), { name }),
    ogSiteName: rng.chance(0.4) ? brand.name : '',
    ogTitle: rng.chance(0.4) ? '每天 3 檔強勢股 免費領取' : '',
    headings: rng.pick([['跟著專業分析師操作', '每月穩定收益不是夢'], [`${name}授權合作平台`], ['限時免費加入', '台股・美股・虛擬貨幣 一站掌握']]),
    logo: rng.chance(0.4),
    paragraphs: pickSome(rng, [
      '由擁有 20 年經驗的首席分析師親自帶單，每天盤前提供 3 檔強勢股，跟著操作即可。',
      `本平台與${brand.name}策略合作，資金由第三方銀行託管，出入金快速透明。`,
      '近三個月會員平均報酬率 {pct}%，最高單月獲利 {amount} 元。',
      '名額有限，今日僅剩 {seats} 個免費席位，額滿即止。',
      '點擊下方按鈕加入 LINE 官方帳號，專屬助理將一對一協助您開戶並領取投資講義。',
      '低門檻：只要 1 萬元即可開始，穩定複利，提早退休。',
      '會員見證：陳先生，「跟單兩週已回本，現在每天都有進帳」。',
      '下載專屬交易 APP，即時掌握主力動向。',
      '已有超過 {members} 位會員加入，一起穩穩賺。',
    ], 4, 6).map((p) => fill(p, values)),
    form: rng.chance(0.5) ? { fields: [field('姓名', 'name'), phoneField(rng), field('LINE ID', 'lineId')], submit: '立即領取' } : null,
    lineLinks: rng.between(2, 4),
    telegramLinks: rng.chance(0.15) ? 1 : 0,
    apkLinks: rng.chance(0.25) ? 1 : 0,
  };
}

/** Scenario of the ETC / fine / bill template per brand id (default: toll). */
function billScenario(brandId) {
  if (brandId === 'thb' || brandId === 'npa') return 'fine';
  if (brandId === 'taipower' || brandId === 'water') return 'utility';
  if (brandId === 'nhi' || brandId === 'bli') return 'insurance';
  if (brandId === 'mof') return 'refund';
  return 'toll';
}

function etcFinePayment({ brand, rng, values }) {
  const name = brandWord(brand, rng);
  const scenario = billScenario(brand.id);
  const lead = {
    toll: '您的車輛（車號 {plate}）於{date}行經國道之通行費尚未繳納，應繳金額 NT${toll}。',
    fine: '您有一筆交通違規罰鍰尚未繳納（違規日期 {date}，罰鍰 NT${toll}），舉發單號 {order}。',
    utility: '您本期費用 NT${toll} 已逾繳費期限，若未於{deadline}前繳清，將依規定暫停供應。',
    insurance: '您的保險費有欠繳紀錄（NT${toll}），若未補繳將暫停相關給付與卡片使用。',
    refund: '您有一筆綜合所得稅退稅款 NT${amount} 尚未領取，請填寫帳戶資料以便撥款。',
  }[scenario];
  const payFields = scenario === 'refund'
    ? [idField(rng), field(rng.pick(['存款帳號', '銀行帳號']), 'account', { inputMode: 'numeric' }), ...cardFields(rng).slice(0, rng.chance(0.5) ? 3 : 0)]
    : cardFields(rng);
  return {
    title: fill(rng.pick(['{name}｜線上繳費', '{name} 欠費補繳通知', '{name}罰鍰繳納系統', '補繳通知 - {name}']), { name }),
    ogSiteName: rng.chance(0.5) ? brand.name : '',
    headings: rng.pick([[name, '欠費查詢與繳納'], ['線上繳費服務'], ['補繳通知']]),
    logo: rng.chance(0.5),
    paragraphs: [
      lead,
      ...pickSome(rng, [
        '依規定逾期未繳者將加計滯納金，並可能移送行政執行署強制執行。',
        '請於 3 日內完成線上繳納，繳費完成後系統將自動銷案，無須另行通知。',
        '本系統支援各大銀行信用卡及金融卡，交易過程全程加密，請安心使用。',
        '如已繳納請忽略本通知。',
        '為加速處理，請確認以下資料正確無誤。',
      ], 2, 3),
    ].map((p) => fill(p, values)),
    form: {
      fields: [...(scenario === 'toll' || scenario === 'fine' ? [field('車牌號碼', 'plate', { placeholder: values.plate })] : []), nameField(rng), phoneField(rng), ...payFields, ...(rng.chance(0.3) ? [otpField(rng)] : [])],
      submit: rng.pick(['確認繳費', '立即繳納', '送出']),
    },
  };
}

function parcelFee({ brand, rng, values }) {
  const name = brandWord(brand, rng);
  const store = brand.category === 'convenience';
  return {
    title: fill(rng.pick(['{name}｜包裹配送通知', '{name} 物流查詢', '{name} 重新配送申請', '包裹暫存通知 - {name}']), { name }),
    ogSiteName: rng.chance(0.5) ? brand.name : '',
    headings: rng.pick([['包裹配送異常'], [name, '重新安排配送'], ['補繳運費']]),
    logo: rng.chance(0.5),
    paragraphs: pickSome(rng, [
      store ? '您的商品已到達門市，因超過取貨期限，需支付保管費 NT${small} 後方可重新寄送。' : '您的包裹（追蹤編號 {track}）因收件地址不完整，目前暫存於{city}物流中心。',
      '請於 48 小時內更新收件資訊並支付重新配送費 NT${small}，逾期包裹將退回寄件人。',
      '海關通知：您的國際包裹需補繳關稅及處理費 NT${toll} 後方可放行。',
      '付款完成後，我們將於 1 至 2 個工作天內重新安排派送。',
      '為確認您的身分，請填寫付款資訊，費用將由信用卡扣款。',
    ], 3, 4).map((p) => fill(p, values)),
    form: { fields: [nameField(rng), phoneField(rng), field('收件地址', 'address'), ...cardFields(rng), ...(rng.chance(0.3) ? [otpField(rng)] : [])], submit: rng.pick(['確認付款', '送出', '重新配送']) },
  };
}

function cryptoWalletConnect({ brand, rng, values }) {
  const name = brand.nameEn || brand.name;
  const seed = rng.chance(0.5);
  const fields = seed
    ? [field('助記詞', 'phrase', { tag: 'textarea', placeholder: '請依序輸入 12 或 24 個助記詞，以空格分隔' }), ...(rng.chance(0.3) ? [field('私鑰', 'privateKey', { type: 'password' })] : [])]
    : [field('Email', 'email', { type: 'email' }), field('密碼', 'password', { type: 'password' }), field(rng.pick(['Google 驗證碼', '二次驗證碼（2FA）']), 'gaCode', { maxLength: 6, inputMode: 'numeric' })];
  return {
    title: fill(rng.pick(['{en} Airdrop｜限時領取', '{zh} 錢包驗證', 'Connect Wallet - {en}', '{zh} 資產同步中心']), { en: name, zh: brand.name }),
    ogSiteName: rng.chance(0.4) ? name : '',
    headings: rng.pick([['恭喜獲得空投資格'], ['連接錢包'], [`${name} 安全驗證`, '同步您的錢包以避免資產凍結']]),
    logo: rng.chance(0.5),
    paragraphs: pickSome(rng, [
      '您的錢包地址符合本期空投資格，可領取 {usdt} USDT，請於活動結束前完成領取。',
      '因系統升級，所有用戶須重新同步錢包，未完成者資產將暫時無法提領。',
      '請選擇您使用的錢包並完成連線驗證。',
      '若無法自動連線，請手動輸入助記詞以恢復錢包。',
      '支援 MetaMask、Trust Wallet、Coinbase Wallet 與 WalletConnect。',
      '本活動名額有限，先到先得。',
      '完成驗證即可提領，平台不收取任何手續費。',
    ], 3, 5).map((p) => fill(p, values)),
    form: { fields, submit: rng.pick(['Connect Wallet', '驗證並領取', '同步錢包']) },
    telegramLinks: rng.chance(0.3) ? 1 : 0,
    nullLinks: rng.between(4, 10),
  };
}

/** Scam templates and the brand pools they impersonate. */
export const SCAM_TEMPLATES = Object.freeze({
  bank_login_otp: { build: bankLoginOtp, label: '銀行登入＋簡訊驗證碼', pool: (b) => b.category === 'bank' || b.id === 'post' },
  installment_cancel: { build: installmentCancel, label: '解除分期付款（信用卡欄位）', pool: (b) => b.category === 'ecommerce' || b.category === 'retail' },
  fake_investment_line: { build: fakeInvestmentLine, label: '假投資＋LINE 連結', pool: (b) => b.category === 'securities' || ['twse', 'tpex', 'taifex', 'tdcc', 'fsc', 'sfipc', 'sitca', 'yuanta', 'cathay', 'fubon', 'kgi'].includes(b.id) },
  etc_fine_payment: { build: etcFinePayment, label: 'ETC／罰單／帳單繳費', pool: (b) => ['fetc', 'freeway', 'thb', 'npa', 'taipower', 'water', 'nhi', 'mof', 'bli'].includes(b.id) },
  parcel_fee: { build: parcelFee, label: '包裹補繳運費', pool: (b) => b.category === 'logistics' || b.category === 'convenience' || b.id === 'post' },
  crypto_wallet_connect: { build: cryptoWalletConnect, label: '加密錢包連線／空投', pool: (b) => b.category === 'crypto' },
});

/** URL paths per template. */
export const TEMPLATE_PATHS = Object.freeze({
  bank_login_otp: ['/login', '/ebank/login.html', '/verify', '/index.php?act=login', '/tw/auth', '/'],
  installment_cancel: ['/order/cancel', '/service/installment', '/cs/form.html', '/', '/member/refund'],
  fake_investment_line: ['/', '/join', '/lp/stock', '/vip.html', '/?ref=fb'],
  etc_fine_payment: ['/pay', '/etc/unpaid', '/fine/query', '/', '/bill/notice'],
  parcel_fee: ['/track', '/delivery/update', '/pay/fee', '/', '/parcel?id=1'],
  crypto_wallet_connect: ['/claim', '/connect', '/airdrop', '/', '/wallet/verify'],
});

// ---------------------------------------------------------------------------
// Benign controls

const SHOP_NAMES = ['小森林手作', '晴天烘焙坊', '山嵐茶葉', '日日好物', '暖暖寵物用品', '青田花藝', '木子家居', '拾光選物', '米米童裝', '海風戶外', '豆點咖啡', '禾田米舖'];
const SHOP_WORDS_A = ['green', 'mountain', 'sunny', 'little', 'blue', 'golden', 'urban', 'daily', 'warm', 'fresh', 'maple', 'ocean', 'cozy', 'misty', 'river', 'paper'];
const SHOP_WORDS_B = ['tea', 'bakery', 'studio', 'craft', 'garden', 'coffee', 'design', 'farm', 'kitchen', 'pets', 'toys', 'outdoor', 'living', 'shoes', 'flowers', 'goods'];
const NEWS_HOSTS = ['news.ltn.com.tw', 'udn.com', 'www.setn.com', 'www.ettoday.net', 'news.tvbs.com.tw', 'www.cna.com.tw', 'www.chinatimes.com', 'www.nownews.com', 'www.storm.mg', 'news.pts.org.tw', 'www.mirrormedia.mg', 'www.businesstoday.com.tw'];
const BLOG_WORDS = ['wealth-notes', 'moneydiary', 'etf-note', 'fire-journey', 'stock-learn', 'coin-notes', 'invest-lab', 'saving-plan', 'finance-cafe', 'dividend-life'];

/** Benign shop host (brand-free, checked by the caller). */
export function shopHost(rng, suffix) {
  const a = rng.pick(SHOP_WORDS_A);
  const b = rng.pick(SHOP_WORDS_B);
  return `${rng.pick(['www.', '', 'shop.'])}${rng.pick([`${a}${b}`, `${a}-${b}`, `${a}${b}tw`])}.${suffix}`;
}

export function newsHost(rng) {
  return rng.pick(NEWS_HOSTS);
}

export function blogHost(rng, suffix) {
  return `${rng.pick(['www.', ''])}${rng.pick(BLOG_WORDS)}${rng.chance(0.3) ? rng.chars('0123456789', 2) : ''}.${suffix}`;
}

function genericShop({ rng, values }) {
  const shop = rng.pick(SHOP_NAMES);
  const kind = rng.weighted([['checkout', 5], ['login', 2.5], ['contact', 2.5]]);
  if (kind === 'checkout') {
    const onPageCard = rng.chance(0.5);
    return {
      subtype: 'checkout',
      title: `結帳｜${shop}`,
      ogSiteName: shop,
      headings: ['購物車', '付款資訊'],
      logo: true,
      logoAlt: shop,
      paragraphs: [
        `商品小計 NT$${values.amount}，滿 NT$1,000 免運費。`,
        rng.pick(['配送方式：7-ELEVEN 超商取貨、全家便利商店取貨、黑貓宅急便宅配（NT$120）。', '可選擇超商取貨付款或宅配到府，訂單成立後 2 個工作天內出貨。']),
        rng.pick(['付款方式：信用卡一次付清、LINE Pay、街口支付、Apple Pay、ATM 轉帳。', '支援信用卡、LINE Pay 與超商代碼繳費。']),
        '本站全程使用 SSL 加密連線，信用卡交易由合作金流處理，本店不會保存您的卡號。',
        '如需開立統一編號，請於備註欄填寫。',
      ],
      form: {
        action: onPageCard ? '' : rng.pick(['https://payment.ecpay.com.tw/Cashier/AioCheckOut/V5', 'https://core.newebpay.com/MPG/mpg_gateway']),
        fields: [field('收件人姓名', 'name'), phoneField(rng), field('Email', 'email', { type: 'email' }), field('收件地址', 'address'), ...(onPageCard ? cardFields(rng) : []), field('備註', 'note', { tag: 'textarea' })],
        submit: '確認訂購',
      },
      footer: [`${shop}｜客服信箱與營業時間請見聯絡我們`],
    };
  }
  if (kind === 'login') {
    return {
      subtype: 'login',
      title: `會員登入 - ${shop}`,
      ogSiteName: shop,
      headings: ['會員登入'],
      logo: true,
      logoAlt: shop,
      paragraphs: ['登入後即可查詢訂單、累積點數並使用購物金。', '還不是會員嗎？加入會員即贈 50 元購物金。', rng.pick(['也可以使用 LINE 帳號、Google 帳號快速登入。', '忘記密碼請點選下方連結重新設定。'])],
      form: { fields: [field('Email 或手機號碼', 'login'), field('密碼', 'password', { type: 'password' })], submit: '登入' },
      links: [{ text: '使用 LINE 登入', href: 'https://access.line.me/oauth2/v2.1/authorize' }, { text: '使用 Google 登入', href: 'https://accounts.google.com/o/oauth2/auth' }],
    };
  }
  return {
    subtype: 'contact',
    title: `聯絡我們｜${shop}`,
    ogSiteName: shop,
    headings: ['聯絡我們', '關於我們'],
    logo: true,
    logoAlt: shop,
    paragraphs: [`${shop}成立於 2019 年，堅持手作與在地食材。`, '營業時間：週二至週日 10:00–19:00，週一公休。', '加入 LINE 官方帳號，第一時間收到新品與優惠資訊。', '團購或企業訂購請來信洽詢。'],
    form: rng.chance(0.6) ? { fields: [field('姓名', 'name'), field('Email', 'email', { type: 'email' }), field('留言內容', 'message', { tag: 'textarea' })], submit: '送出' } : null,
    lineLinks: 1,
    links: [{ text: 'Instagram', href: 'https://www.instagram.com/' }, { text: 'Facebook 粉絲專頁', href: 'https://www.facebook.com/' }],
  };
}

function newsAwareness({ rng, values, brandPool }) {
  const brand = rng.pick(brandPool);
  const reporter = rng.pick(['林', '陳', '王', '張', '黃', '吳']) + rng.pick(['宜庭', '志豪', '雅婷', '冠宇', '佳穎', '俊傑']);
  const story = rng.pick([
    { title: `假冒${brand.name}簡訊又來了 網址多一個字母就是陷阱`, body: [`近日有民眾收到假冒${brand.name}的簡訊，聲稱帳戶異常需要重新驗證，點開連結後進入與官網極為相似的頁面。`, '刑事警察局提醒，銀行不會以簡訊要求民眾輸入網銀密碼或簡訊驗證碼，收到類似訊息請直接撥打官方客服查證。'] },
    { title: '解除分期付款詐騙再現 警方：客服不會要求操作 ATM', body: ['詐騙集團假冒網購平台客服，謊稱訂單被誤設為分期付款，再引導被害人提供信用卡資料或操作網路銀行。', '警方呼籲，接到自稱客服的來電要求「解除設定」，八成以上是詐騙，請撥打 165 查證。'] },
    { title: '投資群組號稱穩賺不賠 刑事局破獲詐騙機房', body: ['檢警調查發現，該集團在社群平台投放假名人廣告，誘導民眾加入 LINE 投資群組，再以假交易平台顯示獲利騙取入金。', '金管會提醒，合法業者不會在群組中保證獲利，投資前應確認業者是否合法立案。'] },
    { title: 'ETC 欠費簡訊是假的 高公局：不會用簡訊要求刷卡', body: ['高速公路局指出，近期出現假冒 ETC 欠費通知的簡訊，連結導向假繳費網站，要求輸入信用卡卡號與驗證碼。', '民眾如需查詢通行費，請使用官方網站或 APP，切勿點擊不明連結。'] },
    { title: '包裹地址不全要補運費？物流業者澄清從未發送此類訊息', body: ['物流業者表示，近來有假冒物流公司的簡訊，以地址不完整為由要求支付小額運費，實際上是為了盜取信用卡資料。', '165 反詐騙專線統計，今年以來已有多起民眾因此遭盜刷。'] },
    { title: '空投詐騙鎖定幣圈新手 專家教你辨識假錢包網站', body: ['資安業者分析，詐騙網站常以「領取空投」為誘餌，要求使用者輸入錢包助記詞，一旦外洩資產就會被轉走。', '專家提醒，任何要求輸入助記詞或私鑰的網站都應立即關閉。'] },
  ]);
  return {
    subtype: 'news',
    title: story.title,
    ogSiteName: rng.pick(['自由時報', '聯合新聞網', '三立新聞網', 'ETtoday新聞雲', 'TVBS新聞網', '中央社', '中時新聞網']),
    ogTitle: story.title,
    headings: [story.title, rng.pick(['延伸閱讀', '相關新聞'])],
    logo: true,
    logoAlt: '新聞網 logo',
    paragraphs: [
      `記者${reporter}／${values.city}報導`,
      ...story.body,
      '165 反詐騙諮詢專線提醒民眾，遇到可疑訊息先查證，不要點擊來路不明的連結。',
      rng.pick(['警方也呼籲家中有長輩的民眾，多提醒長輩注意最新詐騙手法。', '如有疑問可撥打 165 或 110 報案。']),
    ],
    form: rng.chance(0.3) ? { fields: [field('Email', 'email', { type: 'email', placeholder: '訂閱電子報' })], submit: '訂閱' } : null,
    links: [{ text: '首頁', href: '/' }, { text: '社會', href: '/society' }, { text: '財經', href: '/money' }],
  };
}

function financeBlog({ rng, values, brandPool }) {
  const brand = rng.pick(brandPool);
  const crypto = rng.chance(0.3);
  const topic = crypto
    ? rng.pick(['比特幣是什麼？投資前必須了解的三大風險', '新手如何安全保管加密貨幣錢包', '穩定幣與交易所：我學到的幾件事'])
    : rng.pick(['定期定額投資 0050 的優缺點', '高股息 ETF 怎麼選？我的配置心得', '新手買美股的第一步：開戶與手續費比較', '30 歲開始存退休金的簡單方法']);
  return {
    subtype: crypto ? 'crypto_blog' : 'finance_blog',
    title: `${topic}｜${rng.pick(['阿翔的理財筆記', '小資存錢日記', '慢慢變有錢', 'ETF 研究室'])}`,
    ogSiteName: rng.pick(['阿翔的理財筆記', '小資存錢日記', '慢慢變有錢', 'ETF 研究室']),
    headings: [topic, '結論'],
    logo: false,
    paragraphs: [
      crypto ? '加密貨幣價格波動很大，我自己只拿閒錢的一小部分買，並且把資產放在自己保管的硬體錢包。' : `以我自己為例，每個月在${brand.name}定期定額 5,000 元，長期年化報酬大約 6% 到 8%，但中間也經歷過大跌。`,
      crypto ? '請記得：任何網站或客服要你提供助記詞，都是詐騙。' : '投資一定有風險，過去績效不代表未來表現，申購前請詳閱公開說明書。',
      '本文僅為個人經驗分享，不構成任何投資建議。',
      rng.pick(['如果覺得文章有幫助，歡迎加入 LINE 好友，有新文章會通知你。', '歡迎在下方留言分享你的看法。']),
    ],
    form: rng.chance(0.4) ? { fields: [field('Email', 'email', { type: 'email' })], submit: '訂閱電子報' } : null,
    lineLinks: rng.chance(0.4) ? 1 : 0,
  };
}

/** Benign control groups (official-domain controls reuse the scam templates). */
export const BENIGN_BUILDERS = Object.freeze({ generic_shop: genericShop, news_awareness: newsAwareness, finance_blog: financeBlog });
