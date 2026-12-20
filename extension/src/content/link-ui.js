(() => {
  'use strict';
  let tip, modal;
  const css = `
    *{box-sizing:border-box}
    .panel{color-scheme:light; color:#183348;background:white;border:1px solid #dbe4e7;
      font:14px/1.55 "Segoe UI","Microsoft JhengHei",sans-serif; text-align:left;
      overflow-wrap:anywhere; border-radius:16px; padding:18px; box-shadow:0 12px 48px #0c263a30}
    aside{position:fixed; pointer-events:none; width:min(350px,94vw);max-height:85vh;overflow:hidden}
    dialog{width:min(462px,93vw);max-height:92vh; margin:auto; padding:26px!important}
    dialog::backdrop{background:#081b30a3;backdrop-filter:blur(4px)}
    header,footer{display:flex;gap:8px;align-items:center}
    header{font-weight:700;font-size:15px}
    svg{color:var(--ink)}
    header span{font-size:12px;margin-left:auto;padding:4px 10px;border-radius:32px;color:var(--ink);background:var(--tint)}
    h2{font-size:23px;line-height:1.3;margin:20px 0 12px}
    small{color:#5b6b7a;font-size:12px;display:block;margin-top:13px}
    code{display:block;direction:ltr;unicode-bidi:isolate;font:bold 15px/1.5 Consolas,monospace}
    ul{padding:11px 12px 11px 28px;background:var(--tint);border-radius:10px;margin:12px 0 0}
    ul:empty{display:none}li::marker{color:var(--ink)}li+li{margin-top:5px}
    aside li{font-size:13px}
    p{color:#526778;margin:12px 0 0;font-size:13px}
    footer{margin-top:20px}
    button{font:inherit;font-weight:700;flex:1;cursor:pointer;padding:11px 7px;background:white;
      border-radius:10px;border:1px solid #cbd6dd;color:#455c6d}
    button:first-child{flex:1.5;background:#123c55;color:white;border-color:#123c55}
    button:hover{filter:brightness(.93)}
    button:focus-visible{outline:3px solid #109583;outline-offset:2px}
    .high{--ink:#ae3319;--tint:#fff0eb}.review{--ink:#835000;--tint:#fff6dd}.low{--ink:#415f72;--tint:#edf3f6}
  `;
  function panel(result, blocking) {
    const wrapper = document.createElement("div");
    wrapper.style.cssText = "all:initial!important;position:fixed!important;z-index:2147483647!important;display:block!important";
    wrapper.dataset.scamsenseUi = blocking ? "confirm" : "hover";
    const root = wrapper.attachShadow({mode:"closed"});
    const box = document.createElement(blocking ? "dialog" : "aside");
    const style = document.createElement("style");
    style.textContent = css;
    const level = result.level === "low" && result.listed == null ? "review" : result.level;
    box.className = "panel " + level;
    box.lang = "zh-Hant";
    box.dir = "ltr";
    // Keep page-controlled strings out of the markup.
    function el(parent,tag,value='') {
      const node=document.createElement(tag);
      node.textContent=value;
      parent.append(node);
      return node;
    }
    el(el(box,'header','ScamSense'),'span');
    if (blocking) el(box,'h2').id='title';
    el(box,'small','實際目的網域');
    el(box,'code');
    el(box,'ul').id='signals';
    el(box,'p');
    if (blocking) {
      const buttons=el(box,'footer');
      el(buttons,'button','留在此頁').autofocus=true;
      el(buttons,'button','仍要前往');
    }
    box.querySelector("span").textContent = ({high:"高風險", review:"建議查證", low:"未達警告門檻"})[level] + " · " + result.score + " 分";
    box.querySelector("code").textContent = result.host;
    const labels = result.reasons.map(r => r.label);
    if (result.listed == null) labels.unshift("無法核對 165 清單，請先確認網址。");
    for (const label of blocking ? labels : labels.slice(0,3)) {
      const li = document.createElement("li");
      li.textContent = label;
      box.querySelector("ul").append(li);
    }
    box.querySelector("p").textContent = blocking ?
      "已暫停這次跳轉。建議從官方 App 或已儲存的書籤開啟網站。" :
      level === "high" || result.listed == null ? "點擊後會先暫停跳轉，讓你決定是否前往。" : "僅比對連結與附近文字，尚未檢查目的頁內容。";
    root.append(style,box);
    document.documentElement.append(wrapper);
    return {wrapper,box};
  }
  function hide() { tip?.remove(); tip = null; }
  function show(anchor, result) {
    hide();
    if (modal || !anchor.isConnected) return;
    const {wrapper,box} = panel(result,false);
    tip = wrapper;
    box.setAttribute("role","tooltip");
    const r = anchor.getBoundingClientRect();
    const {height,width} = box.getBoundingClientRect();
    const below = r.bottom + 10;
    const y = below+height <= innerHeight-8 ? below : r.top-height-10;
    box.style.left = Math.max(8,Math.min(r.left,innerWidth-width-8))+"px";
    box.style.top = Math.max(8,Math.min(y,innerHeight-height-8))+"px";
  }
  function confirm(result, proceed) {
    hide();
    if (modal?.isConnected) return;
    const {wrapper,box} = panel(result,true);
    modal = wrapper;
    box.setAttribute("aria-labelledby","title");
    box.setAttribute("aria-describedby","signals");
    box.querySelector("h2").textContent = result.level === "high" ? "這個連結可能有風險" : "暫時無法完成連結查核";
    function close() {
      box.close();
      wrapper.remove();
      modal = null;
    }
    box.oncancel = e => { e.preventDefault(); close(); };
    box.querySelector("button").onclick = close;
    box.querySelector("button:last-child").onclick = e => {
      if (!e.isTrusted) return;
      close();
      proceed();
    };
    box.showModal();
    box.querySelector("button").focus();
  }
  function reset() { hide(); modal?.remove(); modal = null; }
  globalThis.ScamLinkUI = {show,hide,confirm,reset};
})();
