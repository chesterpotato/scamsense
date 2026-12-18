(() => {
  const engine = typeof module !== "undefined" ? require("./engine.js") : globalThis.ScamSense;
  const normalize = host => host.toLowerCase().replace(/\.+$/, "");
  const comparable = host => normalize(host).replace(/^www\./, "");

  const SHORTENERS = [
    "reurl.cc", "pse.is", "myppt.cc", "bit.ly", "tinyurl.com",
    "t.ly", "cutt.ly", "is.gd", "shorturl.at", "s.id"
  ];
  const isShortener = host => SHORTENERS.some(d => host === d || host.endsWith("." + d));

  // Compare only an explicit URL or hostname, not filenames or a sentence containing a dot.
  function displayedHost(label) {
    const text = label.normalize("NFKC").trim().replace(/\s*[↗→›»]+$/, "").trim();
    if (!/^(?:https?:\/\/)?(?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,}(?::\d+)?(?:[/?#][^\s]*)?$/iu.test(text))
      return "";
    try { return new URL(/^https?:\/\//i.test(text) ? text : "https://" + text).hostname; }
    catch { return ""; }
  }

  function inspect({url, label, context = "", listed = null}) {
    const host = normalize(url.hostname);
    const shown = displayedHost(label);
    const mismatch = !!shown && comparable(host) !== comparable(shown);
    const text = context + " " + label;
    const result = engine.assess({host, identity:text, text, listed, link:true});
    const reasons = result.reasons.map(r => ({...r, label:r.label
      .replace("目前網域", "目的網域").replace("目前網址", "目的網址")
      .replace("頁面", "連結附近的文字")}));
    const has = code => reasons.some(r => r.code === code);
    const add = (code, points, label) => reasons.push({code, points, label});
    if (mismatch) {
      add("different", 45, "連結顯示 " + shown + "，與實際目的網域不同。");
      const a = comparable(shown).split(".")[0];
      const b = comparable(host).split(".")[0];
      const bSegs = [b, ...b.split("-").filter(seg => seg.length >= 5)];
      if (!has("lookalike") && !has("homograph") && a.length >= 5 &&
          (bSegs.some(seg => seg === a || engine.similar(a,seg)) || host.startsWith(comparable(shown)+".")))
        add("similarLabel",25,"目的網域與顯示的名稱過於相似，請逐字核對。");
    }
    if (url.username || url.password) {
      add("userinfo", 45, "網址含有登入資訊，請確認 @ 後面的目的網域。");
      if (url.username.includes(".")) add("decoy",25,"網址裡有另一段看似網域的登入名稱。");
    }
    if (has("brand") && /登入|登錄|驗證帳戶|帳戶驗證|更新帳號|解鎖帳號/.test(text))
      add("signIn", 15, "連結要求登入或驗證帳戶。");
    if (isShortener(host) && !has("listed") && reasons.length > 0)
      add("shortener", 20, "連結使用短網址隱藏實際目的網域，請勿直接輸入帳密或付款。");
    const score = Math.min(100, reasons.reduce((sum,r) => sum+r.points,0));
    return {host, score, reasons, listed, level:score >= 70 ? "high" : score >= 35 ? "review" : "low"};
  }
  if (typeof module !== "undefined") module.exports = {inspect, displayedHost, isShortener};
  else globalThis.ScamLinks = {inspect};
})();
