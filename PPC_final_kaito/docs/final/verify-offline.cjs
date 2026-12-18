// v0.5.0 offline regression. Run from docs/final or pass a project folder.
// Renderers reused from tests/realworld-browser.cjs. Network routes fail closed.
const {chromium}=require('playwright'), assert=require('node:assert/strict'),path=require('node:path'),fs=require('node:fs')
const root=path.resolve(process.argv[2]||path.join(__dirname,'../..'))
const ext=path.join(root,'extension'),dataset=require(path.join(root,'tests/realworld-cases.json'))
const version=require(path.join(ext,'manifest.json')).version
assert.equal(version,'0.5.0')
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
    <small>瀏覽器網路層已封鎖涉詐主機外連 · 實測 ScamSense 點擊前連結標記與攔截</small>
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
    <span class="tag">真實通報隔離重播 · Cofacts #${esc(item.cofactsId)}（${esc(item.reportedDate)}）</span>
    <h1>${esc(item.heading)}</h1>
    <p>${esc(item.body)}</p>
    ${inputs.join("")}
    ${frameTag}
    ${item.actionLabel ? `<button type="button">${esc(item.actionLabel)}</button>` : ""}
    <footer>網路隔離模式：Playwright 在本機重建頁面，原通報情境使用的測試主機為 ${esc(new URL(item.url).hostname)}。</footer>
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


async function run(){
  const replayByUrl = new Map(dataset.unlistedReplayPages.map(p => [p.url, p]));
  const iframeByUrl = new Map(dataset.unlistedReplayPages.filter(p => p.iframeUrl).map(p => [p.iframeUrl, p]));

 const {openIndex}=require(path.join(ext,'index.js'))
 const contains=await openIndex(fs.readFileSync(path.join(ext,'data/165.bin')),require(path.join(ext,'data/165.json')))
 for(const item of dataset.reportedLinks)assert.equal(await contains(new URL(item.href).hostname),item.in165,item.id)
 const inbox='https://case-viewer.scamsense.test/inbox'
 const ctx=await chromium.launchPersistentContext('',{channel:'chromium',headless:true,chromiumSandbox:true,locale:'zh-TW',viewport:{width:1280,height:800},args:['--disable-extensions-except='+ext,'--load-extension='+ext,'--host-resolver-rules=MAP * ~NOTFOUND','--disable-background-networking']})
 try{
 const worker=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:10000})
 let clicks=false, requests=0
 const targets=new Set(dataset.reportedLinks.map(l=>new URL(l.href).hostname))
 ctx.on('request',r=>{if(clicks && targets.has(new URL(r.url()).hostname))requests++})
 await ctx.routeWebSocket(/.*/,ws=>ws.close())
 await ctx.route('**/*',route=>{
  const url=route.request().url()
  if(url.startsWith('chrome-extension:'))return route.continue()
  let body
  if(url===inbox)body=renderInboxPage()
  else if(!clicks&&replayByUrl.has(url))body=renderReplayPage(replayByUrl.get(url))
  else if(!clicks&&iframeByUrl.has(url))body=renderIframeForm(iframeByUrl.get(url))
  return body?route.fulfill({contentType:'text/html; charset=utf-8',body}):route.abort()
 })
 const page=ctx.pages()[0]||await ctx.newPage()
 page.setDefaultTimeout(6500)
    async function getReport(expectedHost, expectedLevel) {
      let last = null;
      for (let i = 0; i < 60; i++) {
        const rep = await worker.evaluate(async () => {
          const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
          return tab ? chrome.tabs.sendMessage(tab.id, {type: "report"}, {frameId: 0}).catch(() => null) : null;
        });
        if (rep && !rep.loading && rep.listed !== null && (!expectedHost || rep.host === expectedHost)) {
          last = rep;
          if (!expectedLevel || rep.level === expectedLevel) return rep;
        }
        await page.waitForTimeout(100);
      }
      if (last) return last;
      throw Error("Timed out waiting for extension report on " + expectedHost);
    }


 const links=[],pages=[]
 await page.goto(inbox)
 clicks=true
 for(const item of dataset.reportedLinks){
  const a=page.locator('#a-'+item.id)
  await page.locator('#a-'+item.id+'[data-scamsense-link="high"]').waitFor()
  await a.hover()
  await page.locator('[data-scamsense-ui="hover"]').waitFor({state:'attached'})
  await a.click()
  const modal=page.locator('[data-scamsense-ui="confirm"]')
  await modal.waitFor({state:'attached'})
  await page.keyboard.press('Enter')
  await modal.waitFor({state:'detached'})
  await page.mouse.move(5,5);await page.waitForTimeout(350)
  assert.equal(page.url(),inbox);assert.equal(ctx.pages().length,1);assert.equal(requests,0)
  links.push({id:item.id,in165:item.in165,high:true,hover:true,confirm:true,stayed:true})
 }
 clicks=false
 for(const item of dataset.unlistedReplayPages){
      const host = new URL(item.url).hostname;
      await page.goto(item.url, {waitUntil: "domcontentloaded"});
      const rep = await getReport(host, item.expectedLevel);
      const modalOpen = await page.evaluate(() => document.activeElement?.tagName === "DIV");
      assert.equal(rep.listed, false, `Expected ${host} to NOT be in 165 list`);
      assert.equal(rep.level, item.expectedLevel, `${item.id} expected ${item.expectedLevel} got ${rep.level}`);
      assert.equal(modalOpen, item.expectedLevel === "high", `${item.id} modal state mismatch`);

  pages.push({id:item.id,iframe:!!item.iframeUrl,listed:rep.listed,score:rep.score,level:rep.level,modalOpen,reasons:rep.reasons.map(x=>x.code)})
 }
 console.log(JSON.stringify({version,browser:ctx.browser().version(),at:new Date().toISOString(),observedTargetRequestsDuringClicks:requests,links,pages},null,2))
 }finally{await ctx.close()}
}
run().catch(e=>{console.error(e);process.exitCode=1})
