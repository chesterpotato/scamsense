// Adapted from ScamSense GMN v0.5.0. Paired signals for bounded link and page passages.
export const normalize = s => s.normalize("NFKC").toLowerCase().replace(/臺/g,"台")
  .replace(/[\s\u200b-\u200d\ufeff]/g,"");
// Paired signals must occur in a single short passage. A keyword by itself is insufficient.
const pairs = [
  ["seller", /未開通金流|開通金流|金流驗證|賣家認證|簽署託運|誠信交易|買家無法下單|無法完成訂購/,
    /測試轉帳|轉帳驗證|驗證轉帳|操作(?:網銀|網路銀行|atm)|匯款認證|提供驗證碼|轉帳至指定帳戶/,70,
    "要求賣家以轉帳、網銀操作或提供驗證碼完成認證。"],
  ["installment", /重複扣款|解除分期|取消分期|誤設分期|誤設為?批發商|取消訂單扣款/,
    /操作(?:atm|提款機|網銀|網路銀行)|轉帳驗證|提供(?:簡訊)?驗證碼|告知(?:簡訊)?驗證碼/,70,
    "聲稱要處理扣款或分期問題，並要求操作提款機、網銀或交付驗證碼。"],
  ["withdraw", /出金|提領|提現|解凍帳戶|解除凍結/,
    /(?:先|須|需|請|要|再)(?:行)?(?:繳交|繳納|支付|匯入|補繳).{0,8}(?:保證金|解凍金|認證金|稅金|稅款|手續費|風控金)/,70,
    "把預先繳交保證金、稅費或解凍金列為提款條件。"],
  ["job", /刷單|做任務|搶單|在家兼職|代購任務|高薪打工|按讚賺錢|打字兼職|試做任務/,
    /(?:先|請|須|需|要求|必須)(?:行)?(?:墊付|墊款|匯款|轉帳|儲值|繳交保證金|繳保證金)|墊付本金/,70,
    "工作或刷單任務要求先墊款、匯款或儲值。"],
  ["authority", /檢察官|地檢署|警察局|刑事局|洗錢案|涉案帳戶|司法凍結/,
    /(?:轉入|匯入|匯至|交付|轉至|轉到|匯到|轉帳至).{0,8}(?:監管帳戶|監管專戶|安全帳戶|公證帳戶|指定帳戶|保管帳戶)/,70,
    "以司法案件為由要求移轉資金至指定帳戶。"],
  ["loan", /快速貸款|貸款核准|撥款前|信用貸款|小額借款|貸款審核/,
    /(?:先|須|需|請)(?:行)?(?:匯款|支付|繳交|繳納|轉帳).{0,8}(?:保證金|美化費|解凍金|包裝費|驗證金)/,70,
    "以貸款或撥款為由要求先支付保證金或驗證費。"],
  ["impersonation", /換(?:了)?(?:新)?手機|換(?:了)?(?:新)?門號|這是我的新號碼|我是你兒子|我是你女兒|主管交辦/,
    /(?:幫我|替我|麻煩你|請你)(?:先)?(?:匯款|轉帳|代墊|買點數)|先不要打電話.{0,12}(?:匯款|轉帳)/,70,
    "以更換聯絡方式或冒稱熟人為由要求代付或轉帳。"],
  ["romance", /交友平台|網戀|交友軟體|愛情投資|結婚基金/,
    /(?:帶你|一起|跟我)(?:操作|投資|炒幣).{0,25}(?:入金|儲值|轉帳)/,70,
    "交友情境同時出現投資邀約與入金要求。"]
];
export function localSignals(body, {card,password,otp,brandMismatch,link}, add) {
  const chunks=body.split(/[。！？!?；;\n]/u).filter(Boolean);
  const seen = new Set();
  const warn = (code,score,label) => {
    if (!seen.has(code)) { seen.add(code); add(code,score,label); }
  };
  for (const chunk of chunks) {
    if (chunk.length < 4 || (chunk.length<=150 && /(?:請勿|切勿|不要|毋須|不會要求|不需|無須|不必|拒絕|小心詐騙)/.test(chunk)
        && !card && !otp && !password)) continue;
    for (const [code,topic,action,points,reason] of pairs) {
      if (seen.has(code)) continue;
      const at=chunk.search(topic);
      if (at>=0 && action.test(chunk.slice(Math.max(0,at-55),at+70))) warn(code,points,reason);
    }
    const lure=/(?:退稅|退費|領取補助|申請補助|領取補貼|發票中獎|中獎發票|普發現金|健保退費|領取獎金)/.test(chunk);
    const toll=/(?:停車費|通行費|交通罰單|違規罰鍰|交通罰鍰|etag欠費|燃料費)/.test(chunk);
    const points=/(?:紅利|積分|會員點數|電信點數|回饋金|點數).{0,12}(?:即將到期|將到期|即將過期|即將失效|到期清零|逾期歸零)/.test(chunk);
    const asks=/(?:填寫|輸入|提供|回傳|綁定|驗證).{0,6}(?:信用卡|卡號|金融卡|驗證碼|otp|網銀密碼|簡訊碼)/.test(chunk);
    const acts=/(?:點擊|點選|立即|限時|逾期|逾時|補繳|催繳|欠費|驗證身分|重新綁定|更新資料|領取|兌換)/.test(chunk);
    if (lure || toll || points) {
      const code=lure ? "benefit" : toll ? "toll" : "points";
      const subject=lure ? "領獎、補助或退費" : toll ? "交通繳費" : "點數到期";
      if (asks || (acts && (card || otp || password))) {
        warn(code,brandMismatch ? 40 : 55,"以"+subject+"為由要求卡片或驗證資料，請從官方管道查證。");
        if (asks && !card && !otp && !password && !brandMismatch)
          warn("secretRequest",15,"文案明確索取卡號、密碼或驗證資料。");
      } else if (acts && brandMismatch) warn(code,35,"以"+subject+"引導操作，目的網域與所稱機構不符。");
    }
    if (brandMismatch && /(?:帳戶|帳號|網銀|信用卡).{0,12}(?:遭停用|異常|凍結|鎖定|暫停使用|即將停權)/.test(chunk) &&
        (password || otp || /重新登入|立即驗證|恢復使用|解鎖|更新資料/.test(chunk)))
      warn("account",35,"宣稱帳戶受限並要求驗證，但網域與品牌不符。");
    const pressure=/(?:逾時|退回|限時|滯留|最後通知|投遞失敗|無法送達|未能配送)/.test(chunk);
    if (/(?:包裹|郵件|配送|宅配).{0,32}(?:補繳|補付|支付)(?:運費|郵資|配送費|關稅)/.test(chunk) &&
        !/無須|不用|不必|請勿|切勿|不要/.test(chunk) &&
        (asks || (brandMismatch && link) || ((card || otp) && (pressure || brandMismatch))))
      warn("parcelData",35,"收到補繳運費或郵資要求，且伴隨付款資料或可疑連結。");
  }
}
