// Visible links, hover, focus and activation share the same local-only classifier.
(() => {
  'use strict';
  const ui=globalThis.ScamLinkUI;
  const runtime=chrome.runtime;
  const queue=new Map(), visible=new Set(), replay=new WeakSet();
  let cache=new WeakMap(), generation=0, active=0, enabled=true, scheduled=false;
  let hovering, timer, hoverId=0;
  function read(a) {
    if (!a?.isConnected || a.isContentEditable || !a.hasAttribute('href')) return null;
    let url;
    try { url=new URL(a.href); } catch { return null; }
    if (!['http:','https:'].includes(url.protocol) || !url.hostname ||
      (url.href.includes('#') && url.href.split('#')[0]===location.href.split('#')[0])) return null;
    const label=(a.innerText.trim() || a.getAttribute('aria-label') || a.querySelector('img')?.alt || '').slice(0,350);
    const parent=a.closest('p,li,article,[role=listitem],td,figcaption,blockquote,div');
    let context='';
    // Exclude form/editable content. Only borrow text from a short single-link passage.
    if (parent && parent.childElementCount<=12 && !parent.isContentEditable &&
        !parent.querySelector('input,select,textarea,[contenteditable],[role=textbox]') &&
        parent.querySelectorAll('a[href]').length===1) {
      const t=parent.innerText || '';
      if (t.length<=400) context=t.replace(label,' ');
    }
    const item={host:url.hostname.replace(/\.+$/,''),label,context,
      userinfo:!!(url.username||url.password),decoy:url.username.includes('.')};
    return {item,href:url.href,key:JSON.stringify([url.href,label,context])};
  }

  function mark(a,value) {
    if (value==='review' || value==='high') a.dataset.scamsenseLink=value;
    else a.removeAttribute('data-scamsense-link');
  }
  function hide() {
    clearTimeout(timer);
    hovering=null;
    hoverId++;
    ui.hide();
  }
  function invalidate(on) {
    enabled=on;
    generation++; active++; hide(); ui.reset();
    cache=new WeakMap();
    for(const job of queue.values()) job.resolve(null);
    queue.clear();
    for(const a of document.querySelectorAll('a[data-scamsense-link]')) mark(a,null);
    if(enabled) for(const a of visible) enqueue(a);
  }
  function cached(a,r) {
    const saved=cache.get(a);
    return saved?.key===r.key && saved.expires>Date.now()?saved:null;
  }
  function enqueue(a,r=read(a)) {
    if(!r || !enabled) { mark(a,null);return Promise.resolve(null); }
    const hit=cached(a,r);
    if(hit) return Promise.resolve(hit.result);
    const old=queue.get(a);
    if(old?.request.key===r.key) return old.promise;
    old?.resolve(null);
    let resolve;
    const promise=new Promise(done=>{resolve=done;});
    queue.set(a,{a,request:r,promise,resolve});
    if(!scheduled){ scheduled=true; queueMicrotask(flush); }
    return promise;
  }
  function flush() {
    scheduled=false;
    const jobs=[...queue.values()];
    queue.clear();
    for(let i=0;i<jobs.length;i+=64) send(jobs.slice(i,i+64),generation);
  }
  async function send(batch,epoch) {
    let timeout,response;
    try {
      response=await Promise.race([
        runtime.sendMessage({type:'SS_LINK_CHECK',items:batch.map(j=>j.request.item)}),
        new Promise(resolve=>{timeout=setTimeout(resolve,1800);})
      ]);
    } catch { /* Reloaded worker. No unverified verdict is cached. */ }
    finally {clearTimeout(timeout);}
    if (epoch===generation && response?.enabled===false) invalidate(false);
    batch.forEach(({a,request:r,resolve},i)=>{
      const result=response?.results?.[i];
      if (!enabled || epoch!==generation || read(a)?.key!==r.key || result===undefined) {
        resolve(null); return;
      }
      cache.set(a,{key:r.key,result,expires:Date.now()+60000});
      mark(a,result?.level); resolve(result);
    });
  }

  const observer=new IntersectionObserver(entries=>{
    for(const {target:a,isIntersecting} of entries) {
      if(isIntersecting && a.isConnected) {visible.add(a);enqueue(a);}
      else visible.delete(a);
    }
  },{rootMargin:'120px'});
  function watch(node,add) {
    if (node.nodeType!==1) return;
    function visit(a) {
      if(!(a instanceof HTMLAnchorElement)) return;
      if(add && a.hasAttribute('href')) observer.observe(a);
      else {observer.unobserve(a);visible.delete(a);cache.delete(a);mark(a,null);}
    }
    if(node.matches('a')) visit(node);
    node.querySelectorAll('a[href]').forEach(visit);
  }
  new MutationObserver(records=>{
    const changed=new Set();
    for(const rec of records) {
      rec.addedNodes.forEach(n=>watch(n,true));
      rec.removedNodes.forEach(n=>watch(n,false));
      const node=rec.target.nodeType===1?rec.target:rec.target.parentElement;
      if(!node) continue;
      const a=node.closest('a');
      if(rec.attributeName==='href' && a) watch(a,true);
      if(a) changed.add(a);
      else {
        const p=node.closest('p,li,article,[role=listitem],td,figcaption,blockquote,div');
        if(p && p.childElementCount<=12) {
          const first=p.querySelector('a[href]');
          if(first) changed.add(first);
        }
      }
    }
    for(const a of changed) if(visible.has(a)) enqueue(a);
  }).observe(document,{childList:true,subtree:true,characterData:true,attributes:true,
    attributeFilter:['href','alt','aria-label']});
  if(document.documentElement) watch(document.documentElement,true);

  const anchor=e=>e.composedPath().find(x=>x instanceof HTMLAnchorElement && x.hasAttribute('href'));
  function enter(e) {
    const a=anchor(e);
    if(!enabled || !a || a===hovering) return;
    hide(); hovering=a;
    const token=hoverId;
    timer=setTimeout(async()=>{
      const result=await enqueue(a);
      if(result && hoverId===token && a.isConnected && (result.level!=='low' || result.host!==location.hostname))
        ui.show(a,result);
    },e.type==='focusin'?100:300);
  }
  for(const name of ['pointerover','focusin']) addEventListener(name,enter,true);
  for(const name of ['pointerout','focusout']) addEventListener(name,e=>{
    if(hovering && anchor(e)===hovering && (!(e.relatedTarget instanceof Node)|| !hovering.contains(e.relatedTarget))) hide();
  },true);
  for(const name of ['scroll','blur','resize']) addEventListener(name,hide,true);
  addEventListener('keydown',e=>{if(e.key==='Escape') hide();},true);
  addEventListener('pagehide',()=>{active++;hide();ui.reset();});
  addEventListener('pageshow',e=>{if(e.persisted) invalidate(true);});
  runtime.onMessage.addListener((msg,sender)=>{
    if(sender.id!==runtime.id || sender.tab) return;
    if(msg?.type==='SS_REFRESH_LINKS') invalidate(msg.enabled!==false);
    else if(msg?.type==='SS_RESCAN') invalidate(enabled);
  });

  async function intercept(e) {
    if(!enabled || !runtime.id || e.defaultPrevented || !e.cancelable ||
       (e.type==='auxclick'?e.button!==1:e.button!==0)) return;
    const a=anchor(e);
    if(!a || replay.has(a)) return;
    const r=read(a);
    if(!r) return;
    hide();
    const id=++active, source=location.href, target=a.target || document.querySelector('base[target]')?.target || '';
    const separate=e.ctrlKey || e.metaKey || e.shiftKey || e.button===1 ||
      (target && !['_self','_top','_parent'].includes(target.toLowerCase()));
    const saved=cached(a,r);
    if(saved && saved.result?.level!=='high' && saved.result?.listed!==null) return;
    // Cold clicks must pause synchronously, before the first asynchronous message.
    e.preventDefault();e.stopImmediatePropagation();
    const unchanged=()=>a.isConnected && location.href===source && read(a)?.key===r.key;
    function proceed() {
      if(!unchanged()) return;
      const next=document.createElement('a');
      next.href=r.href; next.target=separate?'_blank':'_self'; next.rel='noopener noreferrer';
      if(a.hasAttribute('download')) next.download=a.download;
      next.click();
    }
    const result=saved?saved.result:await enqueue(a,r);
    if((enabled && id!==active) || !unchanged()) return;
    if(enabled && (result?.level==='high' || result?.listed===null)) ui.confirm(result,proceed);
    else if(enabled && !cached(a,r)) ui.confirm({host:r.item.host,score:0,level:'review',listed:null,reasons:[]},proceed);
    else if(separate) proceed();
    else {
      replay.add(a);
      try {a.click();} finally {replay.delete(a);}
    }
  }
  addEventListener('click',intercept,true);
  addEventListener('auxclick',intercept,true);
})();
