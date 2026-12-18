// Capture early. Only hostnames go to the extension's local 165 index.
(() => {
  const ui = ScamLinkUI;
  const cache = new Map(), pending = new Map(), queue = new Set();
  let generation = 0, flushing = false;

  function check(host) {
    if (cache.has(host)) return Promise.resolve(cache.get(host));
    if (pending.has(host)) return pending.get(host).promise;
    const task = Promise.withResolvers();
    pending.set(host,task);
    if (!flushing) {
      flushing = true;
      queueMicrotask(flush);
    }
    return task.promise;
  }

  function flush() {
    flushing = false;
    const jobs = [...pending].filter(([,task]) => !task.sent);
    for (let i=0;i<jobs.length;i+=64) {
      const batch = jobs.slice(i,i+64);
      for (const [,task] of batch) task.sent = true;
      send(batch, generation);
    }
  }

  async function send(batch, version) {
    let timer, response;
    try {
      response = await Promise.race([
        chrome.runtime.sendMessage({type:"links",hosts:batch.map(([h]) => h)}),
        new Promise(resolve => { timer = setTimeout(resolve,1800); })
      ]);
    } catch { /* Never interpret failure as a clean lookup. */ }
    finally { clearTimeout(timer); }
    for (const [i,[host,task]] of batch.entries()) {
      if (version !== generation) { task.resolve(null); continue; }
      const value = typeof response?.[i] === "boolean" ? response[i] : null;
      if (value !== null) {
        if (cache.size >= 2048) cache.delete(cache.keys().next().value);
        cache.set(host,value);
      }
      pending.delete(host);
      task.resolve(value);
    }
  }

  function destination(a) {
    if (!a?.isConnected || !a.hasAttribute("href") || a.isContentEditable) return null;
    let url;
    try { url = new URL(a.href); } catch { return null; }
    if (!/^https?:$/.test(url.protocol) || !url.hostname) return null;
    if (url.href.split("#")[0] === location.href.split("#")[0] && url.href.includes("#")) return null;
    return url;
  }
  const key = url => url.hostname.replace(/\.+$/, "");
  function inspect(a,url,listed) {
    const label = (a.innerText.trim() || a.getAttribute("aria-label") || a.querySelector("img")?.alt || "").slice(0,350);
    const parent = a.closest("p, li, article, [role=listitem], td, figcaption, blockquote, div");
    let context = "";
    // Only one short, self-contained message. Never borrow text from a list of links.
    if (parent && parent !== a && !parent.isContentEditable && parent.childElementCount <= 12 &&
        !parent.querySelector("[contenteditable],input,textarea,[role=textbox],select") &&
        parent.querySelectorAll("a[href]").length === 1) {
      const nearby = parent.innerText || "";
      if (nearby.length <= 400) context = nearby.replace(label," ");
    }
    return ScamLinks.inspect({url, label, context, listed});
  }

  function mark(a,result) {
    if (result && result.level !== "low") {
      if (a.dataset.scamsenseLink !== result.level) a.dataset.scamsenseLink = result.level;
    } else if (a.hasAttribute("data-scamsense-link")) a.removeAttribute("data-scamsense-link");
  }

  const visible = new Set();
  let tick, hovering, tipTimer, hoverVersion = 0;
  function stopTip() {
    clearTimeout(tipTimer);
    hovering = null;
    hoverVersion++;
    ui.hide();
  }
  async function refresh(a, showing = false) {
    const url = destination(a);
    if (!url) { mark(a,null); return; }
    const version = generation, token = hoverVersion;
    const listed = await check(key(url));
    if (version !== generation || !a.isConnected || a.href !== url.href) return;
    const result = inspect(a,url,listed);
    mark(a,result);
    if (showing && hovering === a && token === hoverVersion &&
        (result.level !== "low" || url.hostname !== location.hostname || listed === null)) ui.show(a,result);
  }

  function schedule(a) {
    queue.add(a);
    if (tick) return;
    tick = requestAnimationFrame(() => {
      tick = null;
      let budget = 48;
      for (const anchor of queue) {
        queue.delete(anchor);
        if (anchor.isConnected) refresh(anchor);
        if (!--budget) break;
      }
      if (queue.size) schedule(queue.values().next().value);
    });
  }
  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      const a = entry.target;
      if (entry.isIntersecting && a.isConnected) { visible.add(a); schedule(a); }
      else visible.delete(a);
    }
  }, {rootMargin:"240px"});
  function watch(node, adding) {
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    function handle(a) {
      if (adding) observer.observe(a);
      else {
        observer.unobserve(a);
        visible.delete(a);
        queue.delete(a);
        if (a === hovering) stopTip();
      }
    }
    if (node.matches("a[href]")) handle(node);
    node.querySelectorAll("a[href]").forEach(handle);
  }

  function rescan() {
    stopTip();
    for (const a of visible) schedule(a);
  }
  const mutations = new MutationObserver(records => {
    for (const m of records) {
      if (m.type === "childList") {
        m.removedNodes.forEach(n => watch(n,false));
        m.addedNodes.forEach(n => watch(n,true));
        if ([...m.addedNodes,...m.removedNodes].some(n => n.nodeName === "BASE")) rescan();
      }
      const el = m.target.nodeType === Node.ELEMENT_NODE ? m.target : m.target.parentElement;
      if (!el) continue;
      if (el.matches("base")) { rescan(); continue; }
      const a = el.closest("a");
      if (a) {
        if (a === hovering) stopTip();
        if (m.attributeName === "href") {
          mark(a,null);
          if (a.hasAttribute("href")) observer.observe(a);
          else { observer.unobserve(a); visible.delete(a); }
        }
        if (visible.has(a)) schedule(a);
      } else if (el.matches("p,li,article,[role=listitem],td,figcaption,blockquote,div") &&
                 el.childElementCount <= 12) {
        const candidate = el.querySelector("a[href]");
        if (candidate && visible.has(candidate)) schedule(candidate);
      }
    }
  });
  mutations.observe(document,{childList:true,subtree:true,characterData:true,attributes:true,
    attributeFilter:["href","aria-label","alt"]});
  if (document.documentElement) watch(document.documentElement,true);
  chrome.storage.onChanged.addListener((changes,area) => {
    if (area === "local" && changes.indexVersion) {
      generation++;
      cache.clear();
      for (const task of pending.values()) task.resolve(null);
      pending.clear();
      rescan();
    }
  });

  const anchorOf = e => e.composedPath().find(n=>n instanceof HTMLAnchorElement && n.hasAttribute("href"));
  function enter(e) {
    const a = anchorOf(e);
    if (!a || a === hovering || !destination(a)) return;
    stopTip();
    hovering = a;
    tipTimer = setTimeout(()=>refresh(a,true), e.type === "focusin" ? 100 : 300);
  }
  function leave(e) {
    if (hovering && anchorOf(e) === hovering &&
        (!(e.relatedTarget instanceof Node) || !hovering.contains(e.relatedTarget))) stopTip();
  }
  for (const type of ["pointerover","focusin"]) addEventListener(type,enter,true);
  for (const type of ["pointerout","focusout"]) addEventListener(type,leave,true);
  for (const type of ["scroll","resize","blur"]) addEventListener(type,stopTip,true);
  addEventListener("keydown",e=>{if(e.key==="Escape") stopTip();},true);
  addEventListener("pagehide",()=>{stopTip(); ui.reset();});
  window.navigation?.addEventListener("navigatesuccess",()=>{ui.reset(); rescan();});

  let activation = 0;
  async function intercept(e) {
    if (e.defaultPrevented || !e.cancelable || (e.type === "auxclick" ? e.button !== 1 : e.button !== 0)) return;
    const a = anchorOf(e);
    const url = destination(a);
    if (!url || !chrome.runtime?.id) return;
    const id = ++activation;
    stopTip();
    const host = key(url);
    const listed = cache.get(host);
    const immediate = inspect(a,url,listed);
    // Already checked ordinary links retain native behavior and site click handlers.
    if (typeof listed === "boolean" && immediate.level !== "high") return;
    // This MUST happen before the first await, including for a brand-new link.
    e.preventDefault();
    e.stopImmediatePropagation();
    const target = a.getAttribute("target") ?? document.querySelector("base[target]")?.target ?? "";
    const separate = e.ctrlKey || e.metaKey || e.shiftKey || e.button === 1 ||
      (!!target && !["_self","_parent","_top"].includes(target.toLowerCase()));
    const source = location.href;
    function proceed() {
      // Bind confirmation to the exact URL the user reviewed. Never click a changed link.
      if (source !== location.href || !a.isConnected || a.href !== url.href) return;
      const link = document.createElement("a");
      link.href = url.href;
      link.rel = "noopener noreferrer";
      link.target = separate ? "_blank" : "_self";
      if (a.hasAttribute("download")) link.download = a.download;
      link.click();
    }
    const verdict = listed ?? await check(host);
    if (id !== activation || !a.isConnected || source !== location.href || url.href !== a.href) return;
    const result = inspect(a,url,verdict);
    mark(a,result);
    if (result.level === "high" || verdict === null) {
      ui.confirm(result,proceed);
    } else if (!separate && cache.has(host)) {
      // Replay ordinary cold clicks with their own handlers after the lookup completes.
      a.click();
    } else proceed();
  }
  addEventListener("click",intercept,true);
  addEventListener("auxclick",intercept,true);
})();
