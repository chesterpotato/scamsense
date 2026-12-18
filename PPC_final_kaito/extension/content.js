(() => {
  const started = performance.now();
  const host = location.hostname.replace(/\.+$/, "");
  let lookup = {listed: null};
  let report, alertHost, dismissed, timer;
  let lastURL = location.href;
  const subframes = new Map();
  let loading = true;
  let age, ageRequest = 0, ageStarted;

  function sameOrSubHost(a, b) {
    return a === b || a.endsWith("." + b) || b.endsWith("." + a);
  }

  function visible(element) {
    return element.getClientRects().length && element.checkVisibility({visibilityProperty: true, opacityProperty: true});
  }

  // Skip editable regions completely. No input values, form submissions or page HTML.
  function collect() {
    const body = document.body;
    const identity = [document.title];
    const parts = [];
    let length = 0, previousBlock, action = false;
    const walker = document.createTreeWalker(body, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (node.nodeType === Node.TEXT_NODE) return NodeFilter.FILTER_ACCEPT;
        if (node === alertHost || node.isContentEditable ||
            node.matches("script,style,noscript,textarea,input,select,template,svg,[hidden],[role=textbox]")) {
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_SKIP;
      }
    });
    let node;
    for (let i = 0; i < 2500 && length < 32000 && (node = walker.nextNode()); i++) {
      const str = node.data.slice(0, 32000 - length).trim();
      if (!str || !visible(node.parentElement)) continue;
      const block = node.parentElement.closest("p,li,article,section,div,td,form,blockquote");
      if (previousBlock && block !== previousBlock) parts.push("。");
      previousBlock = block;
      if (node.parentElement.closest("button,a[href],[role=button]") &&
          /立即入金|立即付款|轉帳驗證|填寫卡號|驗證帳戶|繳交保證金/.test(str)) action = true;
      if (node.parentElement.closest("h1,[role=banner]")) identity.push(str);
      parts.push(str);
      length += str.length;
    }
    const fields = [...body.querySelectorAll("input:not([type=hidden])")].filter(visible);
    let password = fields.some(e => e.type === "password");
    let card = fields.some(e => e.matches('[autocomplete~="cc-number" i],[autocomplete~="cc-csc" i]') ||
      /card.?number|信用卡號|^cc[-_]?num$|^cv[vn]2?$|^csc$/i.test(e.name));
    let otp = fields.some(e => e.matches('[autocomplete~="one-time-code" i]'));
    let listedFrame = "";
    if (!body.querySelector("iframe")) subframes.clear();
    for (const sub of subframes.values()) {
      password = password || sub.password;
      card = card || sub.card;
      otp = otp || sub.otp;
      action = action || sub.action;
      if (sub.listed && !listedFrame) listedFrame = sub.frameHost;
      if (sub.text && (sameOrSubHost(sub.frameHost, host) || sub.password || sub.card || sub.otp || sub.action)) {
        parts.push("。", sub.text);
      }
    }
    return {
      host, identity: identity.join(" "), text: parts.join(" "), action,
      password, card, otp, listedFrame
    };
  }

  function clearAlert() {
    alertHost?.remove();
    alertHost = null;
  }

  function warn(result, signature) {
    clearAlert();
    alertHost = document.createElement("div");
    alertHost.style.cssText = "all:initial!important;display:block!important;position:fixed!important";
    const root = alertHost.attachShadow({mode: "closed"});
    // Only constant extension markup. Variable fields are populated with textContent.
    root.innerHTML = `
      <style>
        *{box-sizing:border-box}
        dialog{width:min(468px,92vw);max-height:92vh;margin:auto;padding:28px;border:none;border-radius:23px;
          font:15px/1.65 "Segoe UI","Microsoft JhengHei",sans-serif;color:#192b3d;background:#fff;text-align:left;
          box-shadow:0 32px 100px #07182c44;color-scheme:light}
        dialog::backdrop{background:#091b32a8;backdrop-filter:blur(5px)}
        header,footer,section{display:flex;align-items:center;gap:10px}
        header{font-weight:750;letter-spacing:-.3px}
        header span{margin-left:auto;color:#a4331c;background:#fff0eb;padding:4px 12px;border-radius:30px;font-size:13px}
        h2{font-size:25px;line-height:1.4;margin:22px 0 5px;font-weight:750}
        section{font:14px/1.5 Consolas,monospace;color:#526071;overflow-wrap:anywhere;display:block}
        ul{background:#fff6f1;border-radius:14px;padding:15px 15px 15px 34px;margin:20px 0;color:#612e1f}
        li+li{margin-top:8px}li::marker{color:#e65634}
        p{margin:0 0 22px;color:#4b5c6e}
        button{border:1px solid #cfdae1;background:white;color:#32475a;border-radius:12px;font:inherit;
          font-weight:700;padding:11px;cursor:pointer;flex:1}
        button:first-child{background:#173855;border-color:#173855;color:#fff;flex:1.6}
        button:hover{filter:brightness(.92)}button:focus-visible{outline:3px solid #00847e;outline-offset:3px}
      </style>
      <dialog lang="zh-Hant" dir="ltr" aria-labelledby="heading" aria-describedby="detail">
        <header><svg width="26" height="30" viewBox="0 0 26 30" fill="none" aria-hidden="true">
          <path d="M13 1 25 6v8q-1 10-12 15Q2 24 1 14V6Z" fill="#d5492c"/>
          <path d="M13 9v6m0 5v.1" stroke="white" stroke-width="3" stroke-linecap="round"/></svg>
          ScamSense<span>高風險提醒</span></header>
        <h2 id="heading">先別輸入資料或轉帳</h2>
        <section></section><ul id="detail"></ul>
        <p>請關閉此頁，再透過官方 App 或已儲存的書籤查證。若有疑慮，可撥打 165。</p>
        <footer><button autofocus>關閉此分頁</button><button>仍要瀏覽</button></footer>
      </dialog>`;
    root.querySelector("section").textContent = result.host;
    for (const reason of result.reasons) {
      const li = document.createElement("li");
      li.textContent = reason.label + "（+" + reason.points + "）";
      root.querySelector("ul").append(li);
    }
    const dialog = root.querySelector("dialog");
    const dismiss = () => { dismissed = signature; clearAlert(); };
    root.querySelector("button").onclick = () => chrome.runtime.sendMessage({type: "leave"});
    root.querySelector("button:last-child").onclick = dismiss;
    dialog.oncancel = e => { e.preventDefault(); dismiss(); };
    document.documentElement.append(alertHost);
    dialog.showModal();
  }

  let shown;
  function scan() {
    timer = undefined;
    if (!document.body || !chrome.runtime?.id) return;
    const before = performance.now();
    if (location.href !== lastURL) {
      lastURL = location.href;
      dismissed = undefined;
      subframes.clear();
      clearAlert();
    }
    const result = ScamSense.assess({...collect(), listed: lookup.listed, ageDays:age?.ageDays});
    if (result.needsAge && !loading && !age) {
      const ticket = ++ageRequest;
      ageStarted = performance.now();
      age = {status:"pending"};
      chrome.runtime.sendMessage({type:"age"}).catch(() => null).then(data => {
        if (ticket !== ageRequest) return;
        age = data || {status:"unavailable"};
        scan();
      });
    }
    const signature = result.reasons.map(r => r.code).join(",");
    if (result.level !== "high") clearAlert();
    else if (dismissed !== signature && (!alertHost?.isConnected || shown !== signature)) {
      warn(result, signature);
      shown = signature;
    }
    if (age && age.status !== "pending" && age.elapsedMs == null) {
      age.elapsedMs = performance.now() - ageStarted;
      age.fromStartMs = performance.now() - started;
    }
    report = {...result, ...lookup, loading, age:result.needsAge ? age : null, scanMs: performance.now() - before,
      initialMs: report?.initialMs ?? (loading ? null : performance.now() - started)};
  }

  function schedule() {
    if (timer === undefined) timer = setTimeout(scan, 200);
  }
  const observer = new MutationObserver(changes => {
    if (changes.some(c => c.target !== document.documentElement ||
        [...c.addedNodes, ...c.removedNodes].some(n => n === document.body))) schedule();
  });
  observer.observe(document.documentElement, {subtree:true, childList:true, characterData:true,
    attributes:true, attributeFilter:["type","autocomplete","hidden","class","style","name"]});
  addEventListener("pageshow", schedule);
  addEventListener("popstate", schedule);
  addEventListener("hashchange", schedule);
  window.navigation?.addEventListener("navigatesuccess", schedule);
  chrome.runtime.onMessage.addListener((msg, sender, reply) => {
    if (msg.type === "subframe" && !sender.tab) {
      if (subframes.size < 16 || subframes.has(msg.frameId)) {
        subframes.set(msg.frameId, msg);
        schedule();
      }
      return;
    }
    if (msg.type === "report") {
      if (!report || lastURL !== location.href) scan();
      reply(report);
    }
  });
  async function lookupHost() {
    try {
      const res = await chrome.runtime.sendMessage({type:"lookup"}) || {listed:null};
      if (Array.isArray(res.subframes)) {
        for (const sub of res.subframes) {
          if (subframes.size < 16 || subframes.has(sub.frameId)) subframes.set(sub.frameId, sub);
        }
      }
      lookup = {listed: res.listed ?? null, month: res.month, count: res.count};
    }
    catch { lookup = {listed:null}; }
    loading = false;
    scan();
  }
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (changes.rdap) {
      ageRequest++;
      age = undefined;
      scan();
    }
    if (changes.indexVersion) lookupHost();
  });
  scan();
  lookupHost();
})();
