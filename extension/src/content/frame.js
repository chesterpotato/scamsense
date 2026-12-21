// Child frames report booleans only. Never read values, text or frame URLs.
(() => {
  'use strict';
  if (window.top === window) return;
  const runtime = chrome.runtime;
  const select = Document.prototype.querySelectorAll;
  function read() {
    const fields = {card:false, otp:false, password:false};
    const inputs = select.call(document,'input:not([type=hidden])');
    for (let i=0; i<Math.min(inputs.length,300); i++) {
      const el=inputs[i];
      if (!el.getClientRects().length || !el.checkVisibility({visibilityProperty:true, opacityProperty:true})) continue;
      const hint=(el.name+' '+el.id+' '+el.autocomplete).slice(0,300);
      if (/cc-number|card[_-]?number|信用卡號/i.test(hint)) fields.card=true;
      if (/one-time-code|(?:^|[\s_-])otp(?:$|[\s_-])|簡訊驗證碼/i.test(hint)) fields.otp=true;
      if (el.type==='password') fields.password=true;
    }
    return fields;
  }
  runtime.onMessage.addListener((msg,sender,reply)=>{
    if (sender.id===runtime.id && !sender.tab && msg?.type==='SS_READ_FIELDS') reply(read());
  });
  let timer, previous='', notifications=0;
  function check() {
    timer=0;
    const fields=read(), next=JSON.stringify(fields);
    if (next===previous) return;
    const notify=previous || Object.values(fields).some(Boolean);
    previous=next;
    if (notify && notifications++ < 8) runtime.sendMessage({type:'SS_FRAME_FIELDS'}).catch(()=>{});
  }
  const observer=new MutationObserver(()=>{
    if (!timer && notifications<8) timer=setTimeout(check,250);
  });
  observer.observe(document,{subtree:true,childList:true,attributes:true,
    attributeFilter:['name','type','autocomplete','class','style','hidden','id']});
  check();
})();
