// Runs only inside child HTTP(S) iframes. Reports structural form/action signals
// to the background service worker, never input values or browsing history.
(() => {
  if (window === window.top) return;
  let timer, lastSignature = "";

  function visible(element) {
    return element.getClientRects().length &&
      element.checkVisibility({visibilityProperty: true, opacityProperty: true});
  }

  function collectFrame() {
    const body = document.body;
    if (!body || !chrome.runtime?.id) return;
    const parts = [];
    let length = 0, previousBlock, action = false;
    const walker = document.createTreeWalker(body, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (node.nodeType === Node.TEXT_NODE) return NodeFilter.FILTER_ACCEPT;
        if (node.isContentEditable ||
            node.matches("script,style,noscript,textarea,input,select,template,svg,[hidden],[role=textbox]")) {
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_SKIP;
      }
    });
    let node;
    for (let i = 0; i < 600 && length < 4000 && (node = walker.nextNode()); i++) {
      const str = node.data.slice(0, 4000 - length).trim();
      if (!str || !visible(node.parentElement)) continue;
      const block = node.parentElement.closest("p,li,article,section,div,td,form,blockquote");
      if (previousBlock && block !== previousBlock) parts.push("。");
      previousBlock = block;
      if (node.parentElement.closest("button,a[href],[role=button]") &&
          /立即入金|立即付款|轉帳驗證|填寫卡號|驗證帳戶|繳交保證金/.test(str)) action = true;
      parts.push(str);
      length += str.length;
    }
    const fields = [...body.querySelectorAll("input:not([type=hidden])")].filter(visible);
    const payload = {
      type: "subframe",
      password: fields.some(e => e.type === "password"),
      card: fields.some(e => e.matches('[autocomplete~="cc-number" i],[autocomplete~="cc-csc" i]') ||
        /card.?number|信用卡號|^cc[-_]?num$|^cv[vn]2?$|^csc$/i.test(e.name)),
      otp: fields.some(e => e.matches('[autocomplete~="one-time-code" i]')),
      action,
      text: parts.join(" ")
    };
    const sig = JSON.stringify([payload.password, payload.card, payload.otp, payload.action, payload.text]);
    if (sig === lastSignature) return;
    lastSignature = sig;
    chrome.runtime.sendMessage(payload).catch(() => {});
  }

  function schedule() {
    if (timer === undefined) timer = setTimeout(() => { timer = undefined; collectFrame(); }, 200);
  }
  const observer = new MutationObserver(schedule);
  observer.observe(document.documentElement, {
    subtree: true, childList: true, characterData: true,
    attributes: true, attributeFilter: ["type", "autocomplete", "hidden", "class", "style", "name"]
  });
  addEventListener("pageshow", schedule);
  collectFrame();
})();
