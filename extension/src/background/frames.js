// Ask only live direct child documents of the sender. Discard late and invalid answers.
export async function mergeFrameFields(chrome,sender,signals) {
  if (!signals?.iframes?.count || !sender.documentId || !chrome.webNavigation.getAllFrames) return signals;
  const tabId=sender.tab.id;
  const frames=await chrome.webNavigation.getAllFrames({tabId}).catch(()=>null);
  if (!frames?.some(f=>f.frameId===0 && f.documentId===sender.documentId)) return signals;
  const children=frames.filter(f=>f.parentFrameId===0 && f.documentId &&
    /^https?:/.test(f.url) && (!f.documentLifecycle || f.documentLifecycle==='active')).slice(0,16);
  if (!children.length) return signals;
  const summaries=[];
  let timer;
  const jobs=children.map(async frame=>{
    try {
      const flags=await chrome.tabs.sendMessage(tabId,{type:'SS_READ_FIELDS'},{documentId:frame.documentId});
      if (flags) summaries.push(flags);
    } catch { /* Missing injection or detached child. */ }
  });
  await Promise.race([Promise.all(jobs),new Promise(resolve=>{timer=setTimeout(resolve,250);})]);
  clearTimeout(timer);
  for (const [kind,autocomplete] of [['card','cc-number'],['otp','one-time-code'],['password','current-password']]) {
    if (signals.inputs.length>=200 || !summaries.some(f=>f[kind]===true)) continue;
    signals.inputs.push({form:-1,tag:'input',type:kind==='password'?'password':'text',autocomplete,visible:true});
  }
  return signals;
}
