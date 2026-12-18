// Runs in the extension's isolated world and in the Node test runner.
(() => {
  const idn = typeof module !== "undefined" ? require("./vendor/punycode.js") : globalThis.ScamPunycode;
  const {brands,normalize:canonical,localSignals} = typeof module !== "undefined" ?
    require("./taiwan.js") : globalThis.ScamTaiwan;
  const belongs = (host, domain) => host === domain || host.endsWith("." + domain);

  // Edit distance <= 1 (one insertion, deletion or substitution).
  function similar(a, b) {
    if (a.length > b.length) return similar(b, a);
    if (b.length - a.length > 1) return false;
    let i = 0;
    while (i < a.length && a[i] === b[i]) i++;
    return a.slice(i + Number(a.length === b.length)) === b.slice(i + 1);
  }

  // Deliberately narrow mapping. A non-ASCII name alone never adds risk.
  const equivalents = new Map();
  for (const [latin, chars] of Object.entries({
    a:"аα", b:"вβ", c:"сϲ", e:"еε", h:"һ", i:"іι", j:"ј", k:"кκ",
    m:"мμ", n:"ո", o:"оο", p:"рρ", s:"ѕ", t:"тτ", x:"хχ", y:"уγ"
  })) for (const ch of chars) equivalents.set(ch, latin);

  function resemblesIDN(part, brand) {
    if (!part.startsWith("xn--")) return false;
    try {
      const label = idn.toUnicode(part).normalize("NFKC").toLowerCase();
      return [...label].map(ch => equivalents.get(ch) || ch).join("") === brand;
    } catch { return false; }
  }

  const SOCIAL_HOSTS = ["youtube.com", "youtu.be", "facebook.com", "fb.com", "instagram.com"];

  function assess({host, identity = "", text = "", password = false, card = false, otp = false,
                   listed = false, listedFrame = "", ageDays = null, link = false, action = false}) {
    host = host.toLowerCase().replace(/\.+$/, "");
    const title = canonical(identity);
    // Limit the exception to a short attributed sentence, never the entire article.
    const reporting = !password && !card && !otp && /新聞|報導|專題/.test(title);
    const raw = canonical(text);
    const body = reporting ? raw.replace(/(?:警方|刑事局|警政署)(?:指出|表示|提醒|說明)[^。！？!?]{0,32}?(?:詐騙手法|詐騙常見手法|詐騙話術)[^。！？!?]{0,90}(?=[。！？!?]|$)/gu, "。") : raw;
    const reasons = [];
    function add(code, points, label) {
      reasons.push({code, points, label});
    }
    if (listed) add("listed", 100, "目前網域收錄於警政署 165 停止解析涉詐網站清單。");
    else if (listedFrame) add("listedFrame", 100, "頁面嵌入的子框架（" + listedFrame + "）收錄於警政署 165 涉詐清單。");
    const local = belongs(host, "localhost");
    const matches = brands.filter(b => local === b.demo && b.aliases.some(alias=>title.includes(alias)));
    const known = matches.some(b => b.domains.some(domain=>belongs(host,domain)));
    const govPeer = matches.length === 1 && matches[0].sector === "公部門" && belongs(host, "gov.tw");
    const coBranded = matches.length === 1 && !password && !card && !otp && !action &&
      /(?:攜手|公私聯防|共同推動|聯合啟動|偕同|合作推出|合作舉辦|聯名推出)/.test(title);
    const socialChannel = link && matches.length === 1 && !action &&
      SOCIAL_HOSTS.some(d => belongs(host, d)) &&
      !/(?:登入|登錄|密碼|卡號|信用卡|金融卡|驗證碼|otp|匯款|轉帳|入金|退稅|退費|中獎|補繳|凍結|停用|鎖定)/.test(raw);
    const brandMismatch = matches.length === 1 && !known && !govPeer && !coBranded && !socialChannel;
    // Don't infer identity from an article or a list of several unrelated brands.
    if (brandMismatch) {
      const {name,domains} = matches[0];
      const tokens = domains.map(domain => domain.split(".")[0]);
      const parts = host.split(".");
      const mixed = tokens.some(token=>parts.some(part=>resemblesIDN(part,token)));
      const segments = parts.filter(part => !part.startsWith("xn--"))
        .flatMap(part => [part, ...part.split("-").filter(seg => seg.length >= 5)]);
      const typo = domains.some((domain,i) => belongs(host,domain) === false &&
        (host.startsWith(domain+".") || (tokens[i].length>=5 &&
          segments.some(seg => seg === tokens[i] || similar(seg,tokens[i])))));
      add("brand", 35, "頁面提到「" + name + "」，但網域與已知的 " + domains.join("、") + " 不符。");
      if (mixed) add("homograph", 30, "網址中有外觀近似品牌英文字母的 Unicode 字元。");
      else if (typo) add("lookalike", 25, "目前網址的拼字與品牌網域相似，請逐字核對。");
    }
    if (password) add("password", 20, "頁面設有密碼輸入欄位。");
    if (card) add("card", 15, "頁面設有信用卡號或安全碼欄位。");
    if (otp) add("otp", 15, "頁面設有一次性驗證碼欄位。");
    const transfer = /(?<!辨識|切勿|禁止|請勿|拒絕|不要)(?:私下(?:轉帳|匯款)|匯入私人帳戶|轉帳至個人帳戶|付款到私人帳戶|站外轉帳|脫離平台交易)/.test(body);
    const group = /(?:加入|加我|私訊|聯繫).{0,10}(?:line|群組|群聊|老師|助理|投資群)/.test(body);
    const payment = /(?<!切勿|請勿|不要)(?:立即|先行|馬上|專人|協助|指導|完成|請)(?:匯款|轉帳|入金|付款|儲值)/.test(body);
    const delivery = /(?:包裹|郵件|配送|宅配).{0,32}(?<!請勿|切勿|無須|不需)補繳(?:運費|郵資|配送費|關稅)/.test(body);
    // Treat quoted claims in advisories separately, without trusting a title alone.
    const advisory = /反詐宣導|防詐宣導|詐騙解析|識詐教材/.test(title) && /請勿|切勿|不要/.test(body);
    const advicePage = !link && !password && !otp && !card && !action &&
      /防範詐騙|防制詐騙|防詐專區|反詐騙專區|識詐專區|防詐宣導|反詐宣導/.test(title) &&
      (known || belongs(host,"gov.tw")) && /請勿|切勿|不要|警覺|提醒|防範|查證/.test(body);
    if (!advicePage && (!advisory || password || card || otp || payment || transfer || delivery || action)) {
      localSignals(body,{card,password,otp,brandMismatch,link},add);
      if (transfer) add("private", 40, "頁面要求私下轉帳或匯款至個人帳戶。");
      const guaranteed = /(?<!不|無法|未|沒有)保證(?:獲利|高收益|賺錢|回本)|穩賺不賠|保本保息|零風險高報酬|保本高息/.test(body);
      if (guaranteed)
        add("returns", 40, "文案承諾保證獲利或穩賺不賠。");
      if (group) add("group", 20, "頁面引導加入私人群組或聯絡個人。");
      if (delivery) add("delivery", 20, "頁面以包裹或配送為由要求補繳費用。");
      if (payment && !transfer && !delivery) {
        if (guaranteed && /(?:保證(?:獲利|高收益|賺錢|回本)|穩賺不賠|保本保息|零風險高報酬|保本高息)[^。！？!?；;]{0,65}(?:立即|先行|馬上|專人|協助|指導|完成|請)(?:匯款|轉帳|入金|付款|儲值)/.test(body))
          add("payment", 30, "頁面在承諾獲利的同時要求付款或入金。");
        else add("payment", 20, "頁面要求進行付款或入金。");
      }
      if (/倒數|限時|最後\d+分鐘|逾時失效/.test(body))
        add("urgency", 10, "文案以限時或倒數催促操作。");
    }
    const localScore = Math.min(100, reasons.reduce((sum, r) => sum + r.points, 0));
    const needsAge = localScore >= 35 && localScore < 70 &&
      reasons.some(r => ["brand", "private", "returns", "group", "delivery"].includes(r.code));
    let score = localScore;
    if (needsAge && Number.isInteger(ageDays) && ageDays >= 0 && ageDays < 30) {
      add("recent", 15, "網域註冊未滿 30 天，請再確認網站身分。");
      score += 15;
    }
    return {host, score, localScore, needsAge, level: score >= 70 ? "high" : score >= 35 ? "review" : "low", reasons};
  }
  const api = {assess, similar};
  if (typeof module !== "undefined") module.exports = api;
  else globalThis.ScamSense = api;
})();
