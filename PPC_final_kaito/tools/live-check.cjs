// Read-only survey of the fixed public HTTPS pages in tests/public-sites.json.
// Never visits links from the page or URLs in the research datasets.
const fs=require("node:fs"), path=require("node:path"), crypto=require("node:crypto");
const {chromium}=require("playwright");
const {getDomain}=require("../extension/vendor/tldts.js");
const root=path.resolve(__dirname,"..");
const ext=path.join(root,"extension");
const manifest=require("../extension/manifest.json");
const plan=Object.entries(require("../tests/public-sites.json")).flatMap(([category,sites])=>
  sites.map(site=>({category,url:"https://"+site})));
const v04Plus=/^0\.[45]\.0$/.test(manifest.version);
const verTag=manifest.version.startsWith("0.5.")?"05":manifest.version.startsWith("0.4.")?"04":"03";
function computeStamp() {
  const zipPath=path.join(root,"ScamSense-extension-v"+manifest.version+".zip");
  if (fs.existsSync(zipPath)) return crypto.createHash("sha256").update(fs.readFileSync(zipPath)).digest("hex");
  const h=crypto.createHash("sha256");
  const walk=dir=>fs.readdirSync(dir,{withFileTypes:true}).flatMap(e=>{
    const p=path.join(dir,e.name);
    return e.isDirectory()?walk(p):[p];
  });
  for (const f of walk(ext).sort()) {
    h.update(path.relative(ext,f).replace(/\\/g,"/")+"\0");
    h.update(fs.readFileSync(f));
  }
  return h.digest("hex");
}
const stamp=computeStamp();
const audit=process.argv.includes("--audit");
const output=path.join(root,".local","live"+verTag+(audit?"-audit":"")+".jsonl");
const siteKey=h=>getDomain(h,{allowPrivateDomains:true})||h;
const pause=ms=>new Promise(res=>setTimeout(res,ms));
const flagRE=/just a moment|attention required|access denied|request rejected|robot check|enable javascript and cookies|not found|系統維護中|找不到網頁|拒絕存取|403 forbidden|您所查詢的網頁不存在|security check|驗證您是人類|service unavailable|error 404|bad gateway/i;

async function sample(ctx,worker,item) {
  const result={...item,measured:new Date().toISOString(),stamp};
  const domain=siteKey(new URL(item.url).hostname);
  const before=await worker.evaluate(async()=> (await chrome.tabs.query({})).map(t=>t.id));
  const page=await ctx.newPage();
  page.setDefaultTimeout(5000);
  const tab=await worker.evaluate(async ids=>(await chrome.tabs.query({})).find(t=>!ids.includes(t.id))?.id,before);
  try {
    if (!tab) throw Error("tab unavailable");
    const r=await page.goto(item.url,{waitUntil:"domcontentloaded",timeout:15500});
    if (!r) throw Error("no response");
    result.http=r.status();
    if (!r.ok()) throw Error("HTTP "+r.status());
    if (!/html/i.test(r.headers()["content-type"]||"")) throw Error("not HTML");
    await page.waitForTimeout(1750);
    if (await page.evaluate(()=> (document.body?.innerText||"").length<140)) await page.waitForTimeout(1800);
    const final=new URL(page.url());
    result.final=final.origin+final.pathname.slice(0,120);
    if (siteKey(final.hostname)!==domain) throw Error("redirect");
    const state=await page.evaluate(audit=>{
      const body=document.body?.innerText.trim()||"";
      const items=[];
      for(const a of document.querySelectorAll("a[href]")) {
        if (!(a instanceof HTMLAnchorElement) || a.isContentEditable ||
            !/^https?:$/.test(a.protocol) || (a.href.includes("#") && a.href.split("#")[0]===location.href.split("#")[0])) continue;
        const b=a.getBoundingClientRect();
        if (!b.width || !b.height || b.bottom<0 || b.top>innerHeight || b.left>innerWidth || b.right<0 ||
            !a.checkVisibility({visibilityProperty:true,opacityProperty:true})) continue;
        const item={host:a.hostname,level:a.dataset.scamsenseLink||"unmarked"};
        if(audit && a.dataset.scamsenseLink) {
          const label=(a.innerText.trim()||a.getAttribute("aria-label")||a.querySelector("img")?.alt||"").slice(0,350);
          const p=a.closest("p, li, article, [role=listitem], td, figcaption, blockquote, div");
          const context=p && !p.isContentEditable && p.childElementCount<=12 &&
            !p.querySelector("[contenteditable],input,textarea,[role=textbox],select") &&
            p.querySelectorAll("a[href]").length===1 && p.innerText.length<=400 ? p.innerText.replace(label," ") : "";
          item.feature={label,context};
        }
        items.push(item);
      }
      return {title:document.title.trim().slice(0,100),chars:body.replace(/\s/g,"").length,
              first:body.slice(0,240),items};
    },audit);
    result.title=state.title;
    result.chars=state.chars;
    if (!state.title || state.chars<80) throw Error("thin");
    if (flagRE.test(state.title)|| (state.chars<800 && flagRE.test(state.first))) throw Error("error or challenge");
    const report=await worker.evaluate(id=>chrome.tabs.sendMessage(id,{type:"report"},{frameId:0}),tab);
    if (!report || report.loading || report.listed===null || report.host!==final.hostname) throw Error("no matched extension report");
    result.score=report.score;
    result.reasons=report.reasons.map(r=>r.code);
    result.ms=+report.initialMs.toFixed(1);
    result.links={total:state.items.length,high:0,review:0,same:0,sameHigh:0,sameReview:0,marked:[]};
    for (const {host,level} of state.items){
      const same=host===final.hostname;
      if (same) result.links.same++;
      if (["high","review"].includes(level)){
        result.links[level]++;
        if (same) result.links[level==="high"?"sameHigh":"sameReview"]++;
        result.links.marked.push({host,level});
      }
    }
    if (audit) {
      result.evidence=state.items.filter(it=>it.feature).map(it=>{
        const r=require("../extension/link-risk.js").inspect({url:new URL("https://"+it.host),...it.feature,listed:false});
        return {host:it.host,level:it.level,codes:r.reasons.map(x=>x.code)};
      });
      if (result.score>=70) {
        const dialog=page.getByRole("dialog");
        result.modalVisible=await dialog.isVisible() || await page.evaluate(()=>document.activeElement?.tagName==="DIV");
        await page.screenshot({path:path.join(root,v04Plus?"docs/v"+verTag+"/false-positive.png":"docs/field-03/false-positive.png")});
      }
    }
  } catch(e) {result.error=e.message.split("\n")[0].split(" at https:")[0].slice(0,95);}
  finally { await page.close().catch(()=>{}); }
  return result;
}

async function main() {
  if (!v04Plus && manifest.version!=="0.3.0") throw Error("Expected extension 0.3.0, 0.4.0 or 0.5.0");
  fs.mkdirSync(path.dirname(output),{recursive:true});
  const done=new Set(fs.existsSync(output)?fs.readFileSync(output,"utf8").trim().split("\n").filter(Boolean).map(s=>JSON.parse(s).url):[]);
  let todo=plan.filter(x=>!done.has(x.url));
  if(v04Plus) {
    const valid=new Set(require("../docs/field-03/public.json").filter(r=>!r.error).map(r=>r.url));
    todo=todo.filter(x=>valid.has(x.url));
  }
  if (audit) {
    const baseFile=path.join(root,".local","live"+verTag+".jsonl");
    const flagged=fs.readFileSync(fs.existsSync(baseFile)?baseFile:path.join(root,".local/live04.jsonl"),"utf8").trim().split("\n").map(JSON.parse)
      .filter(r=>r.score>=70 || r.links?.marked.length).map(r=>r.url);
    todo=todo.filter(x=>flagged.includes(x.url));
  }
  if (process.argv.includes("--pilot")) todo=todo.filter((_,i)=>[0,24,46,68,82,97,117].includes(i));
  const active=new Set();
  async function lane(){
    const ctx=await chromium.launchPersistentContext("",{channel:"chromium",headless:true,chromiumSandbox:true,
      locale:"zh-TW",viewport:{width:1366,height:900},acceptDownloads:false,serviceWorkers:"allow",
      args:["--disable-extensions-except="+ext,"--load-extension="+ext]});
    try{
      const worker=ctx.serviceWorkers()[0]||await ctx.waitForEvent("serviceworker",{timeout:9000});
      let current="";
      // No form submissions, external redirects, third-party frames, ad/tracker scripts, or downloads.
      await ctx.route("**/*",route=>{
        const r=route.request(), u=new URL(r.url());
        if (u.protocol==="chrome-extension:") return route.continue();
        if (u.protocol!=="https:" || u.port || !["GET","HEAD"].includes(r.method()) ||
            !["document","script","stylesheet","xhr","fetch"].includes(r.resourceType()) ||
            siteKey(u.hostname)!==current || (r.resourceType()==="document" && r.frame().parentFrame()))
          return route.abort();
        return route.continue();
      });
      await ctx.routeWebSocket(/.*/,ws=>ws.close());
      while (todo.length) {
        const i=todo.findIndex(x=>!active.has(siteKey(new URL(x.url).hostname)));
        if (i<0) break;
        const item=todo.splice(i,1)[0];
        current=siteKey(new URL(item.url).hostname);
        active.add(current);
        const row=await sample(ctx,worker,item);
        row.chrome=ctx.browser().version();
        fs.appendFileSync(output,JSON.stringify(row)+"\n");
        console.log(todo.length,new URL(item.url).hostname,row.error || [row.score,row.chars,row.links.total].join("/"));
        await ctx.clearCookies();
        await pause(350);
        active.delete(current);
      }
    } finally {await ctx.close();}
  }
  await Promise.all(Array.from({length:4},()=>lane()));
}
main().catch(e=>{console.error(e);process.exitCode=1;});
