const {withDemo}=require("../demo/launch.cjs");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const folder=path.join(__dirname,"../docs/v04");

withDemo({headless:true},async({page,ctx,worker,url})=>{
  fs.mkdirSync(folder,{recursive:true});
  page.setDefaultTimeout(5500);
  const errors=[];
  page.on("pageerror",err=>errors.push(err.message));
  await page.goto(url);
  await page.locator("a.local").click();
  const links=await page.locator(".tw-grid a").evaluateAll(els=>els.map(a=>a.href));
  assert.equal(links.length,24);
  await page.waitForTimeout(400);
  await page.screenshot({path:path.join(folder,"local-lab.png"),fullPage:true});
  const results=[];
  for (const link of links){
    await page.goto(link);
    const risk=link.endsWith("-risk");
    let result;
    for(let i=0;i<30;i++){
      result=await worker.evaluate(async()=>{
        const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
        return chrome.tabs.sendMessage(tab.id,{type:"report"}).catch(()=>null);
      });
      if (result && !result.loading && result.host==="casebook.localhost") break;
      await page.waitForTimeout(80);
    }
    assert.equal(result?.loading,false);
    const key=new URL(link).pathname.slice(1);
    const open=await page.evaluate(()=>document.activeElement?.tagName==="DIV");
    results.push({key,score:result.score,level:result.level,reasons:result.reasons.map(r=>r.code),open});
    assert.equal(result.level==="high",risk,JSON.stringify(results.at(-1)));
    assert.equal(open,risk,key);
    if(key==="tw-seller-risk") await page.screenshot({path:path.join(folder,"seller.png")});
  }
  assert.equal(ctx.pages().length,1);
  assert.deepEqual(errors,[]);
  fs.writeFileSync(path.join(folder,"pairs.json"),JSON.stringify(results,null,2)+"\n");
  console.log("PASS 12 local pairs with 12 alerts and 12 normal pages");
}).catch(e=>{console.error(e);process.exitCode=1;});
