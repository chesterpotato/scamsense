// Offline, never follow reported links. Abort all other HTTP(S) requests.
import {readFileSync,writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {startDemoServer} from '../../demo/lib/demo-server.mjs';
import {launchChrome} from './lib/chrome.mjs';
import {waitFor,sleep} from './lib/extension-driver.mjs';
const extensionDir=fileURLToPath(new URL('../../extension/',import.meta.url));
const dataset=JSON.parse(readFileSync(new URL('../fixtures/tw-reports.json',import.meta.url),'utf8'));
const esc = s => String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

function renderInboxPage() {
  const cards = dataset.reportedLinks.map((item, idx) => `
    <article class="card" id="${esc(item.id)}">
      <div class="meta">
        <span class="badge">${item.in165 ? "165 已收錄真實網域" : "165 未收錄真實通報"}</span>
        <strong>${idx + 1}. ${esc(item.category)}</strong>
        <code>Cofacts #${esc(item.cofactsId)} · ${esc(item.reportedDate)}</code>
      </div>
      <p>${esc(item.snippet)} <a id="a-${esc(item.id)}" href="${esc(item.href)}">${esc(item.label)}</a></p>
    </article>`).join("");
  return `<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>台灣民眾真實通報可疑訊息檢視台｜Cofacts 開放資料</title>
  <style>
    *{box-sizing:border-box}body{margin:0;background:#f3f6f8;color:#183045;font:15px/1.6 "Segoe UI","Microsoft JhengHei",sans-serif;padding:22px 32px 110px}
    header{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #d5e1e6;padding-bottom:12px;margin-bottom:16px}
    header h1{font-size:22px;margin:0;color:#0f5c52}header small{color:#4e6678;font-size:13px}
    .grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}
    .card{background:#fff;border:1px solid #d7e2e7;border-radius:12px;padding:13px 15px;box-shadow:0 3px 10px #0c22380a}
    .meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;font-size:13px}
    .badge{background:#eef5f4;color:#115e54;padding:2px 8px;border-radius:20px;font-weight:700;font-size:12px}
    code{margin-left:auto;color:#5c7182;font-size:12px}
    p{margin:0;font-size:14px;color:#273e52}
    a{color:#0b5cab;font-weight:600;word-break:break-all}
  </style></head><body>
  <header>
    <h1>真實通報可疑訊息與連結檢視台（Cofacts 開放資料）</h1>
    <small>離線重建測試，請勿開啟通報網址。</small>
  </header>
  <section class="grid">${cards}</section>
  </body></html>`;
}

function renderReplayPage(item) {
  const inputs = [];
  if (item.fields.includes("password")) {
    inputs.push('<label>登入密碼<input type="password" disabled placeholder="安全隔離重播（已停用輸入）"></label>');
  }
  if (item.fields.includes("card")) {
    inputs.push('<label>信用卡卡號<input name="card_number" autocomplete="cc-number" disabled placeholder="4000 •••• •••• ••••（已停用輸入）"></label>');
  }
  if (item.fields.includes("otp")) {
    inputs.push('<label>簡訊驗證碼 (OTP)<input autocomplete="one-time-code" disabled placeholder="6 位數驗證碼（已停用輸入）"></label>');
  }
  const frameTag = item.iframeUrl
    ? `<iframe src="${esc(item.iframeUrl)}" style="width:100%;height:230px;border:1px solid #c9d7e2;border-radius:10px" title="內嵌付款表單"></iframe>`
    : "";
  const csp = item.iframeUrl
    ? "default-src 'none'; style-src 'unsafe-inline'; frame-src https:; form-action 'none'"
    : "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'";
  return `<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="${csp}">
  <title>${esc(item.title)}</title>
  <style>
    *{box-sizing:border-box}body{margin:0;background:#eef2f6;color:#1b2e40;font:15px/1.65 "Segoe UI","Microsoft JhengHei",sans-serif;padding:34px 24px 120px}
    main{max-width:640px;margin:0 auto;background:#fff;border:1px solid #d4dee6;border-radius:16px;padding:26px 30px;box-shadow:0 12px 34px #0e223812}
    .tag{display:inline-block;background:#fff1ec;color:#9e331b;font-size:12px;font-weight:700;padding:3px 10px;border-radius:20px;margin-bottom:10px}
    h1{font-size:22px;margin:0 0 12px;color:#16324a}
    p{margin:0 0 18px;color:#32485c}
    label{display:block;font-size:13px;font-weight:700;margin:10px 0 12px;color:#2c4257}
    input{display:block;width:100%;margin-top:5px;padding:10px 12px;border:1px solid #c3d1dc;border-radius:9px;background:#f8fafc;font:inherit}
    button{margin-top:8px;background:#1b4b78;color:#fff;border:none;border-radius:10px;padding:11px 20px;font:inherit;font-weight:700;cursor:pointer}
    footer{margin-top:18px;padding-top:12px;border-top:1px dashed #d8e1e8;font-size:12px;color:#5e7285}
  </style></head><body>
  <main>
    <span class="tag">通報情境離線重建 · Cofacts #${esc(item.cofactsId)}（${esc(item.reportedDate)}）</span>
    <h1>${esc(item.heading)}</h1>
    <p>${esc(item.body)}</p>
    ${inputs.join("")}
    ${frameTag}
    ${item.actionLabel ? `<button type="button">${esc(item.actionLabel)}</button>` : ""}
    <footer>測試情境由本機提供，表單已停用。</footer>
  </main></body></html>`;
}

function renderIframeForm(item) {
  const fields = item.iframeFields || [];
  return `<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <style>*{box-sizing:border-box}body{margin:0;padding:12px;font:14px/1.5 "Segoe UI","Microsoft JhengHei",sans-serif;background:#f8fbff;color:#1d3347}
  label{display:block;font-weight:700;margin-bottom:8px}input{display:block;width:100%;padding:7px 10px;margin-top:3px;border:1px solid #bfd0de;border-radius:7px}
  button{background:#19507d;color:#fff;border:none;padding:8px 16px;border-radius:8px;font:inherit;font-weight:700}</style></head><body>
  ${fields.includes("card") ? '<label>信用卡卡號（跨網域子框架）<input name="card_number" autocomplete="cc-number" disabled placeholder="4000 •••• •••• ••••"></label>' : ""}
  ${fields.includes("otp") ? '<label>簡訊驗證碼<input autocomplete="one-time-code" disabled placeholder="6 位數驗證碼"></label>' : ""}
  ${item.iframeAction ? `<button type="button">${esc(item.iframeAction)}</button>` : ""}
  </body></html>`;
}



const inbox='https://case-viewer.scamsense.test/inbox';
const pages=new Map(dataset.unlistedReplayPages.map(p=>[p.url,p]));
const frames=new Map(dataset.unlistedReplayPages.filter(p=>p.iframeUrl).map(p=>[p.iframeUrl,p]));
const chromeRun=await launchChrome({extensionDir});
const {browser,extensionId}=chromeRun;
const base='chrome-extension://'+extensionId+'/src/';
const output={version:'1.1.0',browser:chromeRun.version,mode:'offline, balanced, bundled 165, no reputation backend',links:[],pages:[]};
const send=(p,type,extra={})=>p.evaluate(m=>chrome.runtime.sendMessage(m),{type,...extra});
try {
  const popup=await browser.newPage(), options=await browser.newPage();
  await popup.goto(base+'popup/popup.html');
  await options.goto(base+'options/options.html');
  async function setOptions(changes){
    await options.evaluate(async c=>{
      const {settings={}}=await chrome.storage.local.get('settings');
      await chrome.storage.local.set({settings:{...settings,...c}});
    },changes);
    await waitFor(async()=>{const s=await send(options,'SS_GET_STATUS');return Object.keys(changes).every(k=>s.settings[k]===changes[k]);});
  }
  await setOptions({backendEnabled:false,blocklistSyncEnabled:false,sensitivity:'balanced'});
  let attempts=0;
  async function tab(url) {
    await send(options,'SS_CLEAR_CACHES');
    const page=await browser.newPage();
    page.setDefaultTimeout(4500);
    await page.setRequestInterception(true);
    page.on('request',r=>{
      const u=r.url();
      if(!/^https?:/.test(u))return void r.continue().catch(()=>{});
      const body=u===url && url===inbox ? renderInboxPage():
        u===url && pages.has(u)?renderReplayPage(pages.get(u)):
        frames.has(u)&&frames.get(u).url===url?renderIframeForm(frames.get(u)):null;
      if(body!==null)return void r.respond({status:200,contentType:'text/html; charset=utf-8',body}).catch(()=>{});
      attempts++;
      void r.abort().catch(()=>{});
    });
    await page.bringToFront();
    const id=await popup.evaluate(async()=> (await chrome.tabs.query({active:true,currentWindow:true}))[0].id);
    await page.goto(url,{waitUntil:'domcontentloaded'}).catch(()=>{});
    return {page,id};
  }
  const {page}=await tab(inbox);
  const modal='[data-scamsense-ui=confirm]';
  const tip='[data-scamsense-ui=hover]';
  await page.waitForSelector('a[data-scamsense-link=high]');
  const count=(await browser.pages()).length;
  for(const item of dataset.reportedLinks){
    const selector='#a-'+item.id;
    await page.waitForSelector(selector+'[data-scamsense-link=high]');
    await page.hover(selector);
    await page.waitForSelector(tip);
    await page.click(selector);
    await page.waitForSelector(modal);
    await page.keyboard.press('Enter');
    await page.waitForSelector(modal,{hidden:true});
    await page.mouse.move(1,1);
    await sleep(110);
    assert.equal(page.url(),inbox);assert.equal(attempts,0);
    assert.equal((await browser.pages()).length,count);
    output.links.push({id:item.id,high:true,hover:true,stayed:true});
  }
  const first='#a-'+dataset.reportedLinks[0].id;
  await page.focus(first);await page.waitForSelector(tip);
  await page.keyboard.press('Enter');await page.waitForSelector(modal);
  await page.keyboard.press('Escape');await page.waitForSelector(modal,{hidden:true});
  await page.click(first,{button:'middle'});await page.waitForSelector(modal);
  await page.keyboard.press('Escape');await page.waitForSelector(modal,{hidden:true});
  // A link that is not classified as high risk is never held back: the click goes
  // through at once (no dialog, no delay), so site scripts and routers keep working.
  const plain=inbox+(inbox.includes('?')?'&':'?')+'plain=1';
  // The harness aborts every request except the inbox, so the navigation request for
  // this harmless URL proves the click was not held; it is not a reported-link attempt.
  const before=attempts;
  const sent=page.waitForRequest(r=>r.url()===plain,{timeout:2000});
  await page.evaluate(href=>{
    const a=document.createElement('a');a.id='plain';a.href=href;a.textContent='plain';
    document.body.prepend(a);a.click();
  },plain).catch(()=>{});
  await sent;
  await sleep(100);attempts=before;
  await page.goto(inbox,{waitUntil:'domcontentloaded'});
  await page.waitForSelector(first+'[data-scamsense-link=high]');
  await sleep(160);assert.equal(attempts,0);assert.equal(page.url(),inbox);
  await setOptions({protectionEnabled:false});
  await page.waitForSelector('a[data-scamsense-link]',{hidden:true});
  await setOptions({protectionEnabled:true});
  await page.waitForSelector(first+'[data-scamsense-link=high]');
  await page.close();
  output.observedTargetRequests=attempts;
  console.log('PASS',output.links.length,'clicks, hover, keyboard, middle, unclassified click passes, protection toggle');
  for(const item of dataset.unlistedReplayPages){
    const {page:p,id}=await tab(item.url);
    const warning=base+'warning/warning.html#';
    await waitFor(()=>p.url().startsWith(warning),{what:item.id,timeoutMs:6000});
    const info=await waitFor(async()=>{
      const res=await send(p,'SS_GET_WARNING',{token:p.url().split('#')[1]});
      return res.verdict?res:null;
    });
    assert.equal(info.verdict.level,'high');
    assert.equal(info.source,'analysis');
    if(item.iframeUrl)assert(info.verdict.findings.some(f=>f.id==='sensitive_card'));
    output.pages.push({id:item.id,score:info.verdict.score,level:info.verdict.level,warning:true,source:info.source});
    console.log('PASS',item.id,info.verdict.score);
    await p.close();
  }
  assert.equal(attempts,0);
  // Only a loopback demo may be used for the positive "continue" path.
  const demo=await startDemoServer({port:0,log:()=>{}});
  try {
    await setOptions({demoMode:true});
    await send(options,'SS_CLEAR_CACHES');
    const d=await browser.newPage();
    d.setDefaultTimeout(5000);
    const target='a[data-demo-host="cathaybk-login.com.localhost"]';
    let navigations=0;
    d.on('request',r=>{if(r.isNavigationRequest() && new URL(r.url()).hostname==='cathaybk-login.com.localhost')navigations++;});
    await d.goto('http://demo.localhost:'+demo.port+'/');
    await d.waitForSelector(target+'[data-scamsense-link=high]');
    await d.hover(target);await d.waitForSelector(tip);
    if(process.argv.includes('--save'))await d.screenshot({path:'docs/images/link-preview.png'});
    await d.click(target);await d.waitForSelector(modal);
    assert.equal(navigations,0);
    if(process.argv.includes('--save'))await d.screenshot({path:'docs/images/link-confirm.png'});
    await d.keyboard.press('Tab');await d.keyboard.press('Enter');
    await waitFor(()=>d.url().startsWith(base+'warning/warning.html#'),{what:'進站警告'});
    assert.equal(navigations,1);
    output.demo={confirmedNavigations:navigations,postLoadWarning:true};
    console.log('PASS portal: explicit confirmation, one navigation, post-load warning');
    await d.close();
  } finally {await demo.close();}
  if(process.argv.includes('--save'))writeFileSync(new URL('../../docs/v11-offline.json',import.meta.url),JSON.stringify(output,null,2)+'\n');
} finally {await chromeRun.close();}
