const assert = require("node:assert/strict");
const {withDemo} = require("../demo/launch.cjs");
const shots = process.argv.includes("--screenshots");
withDemo({headless:true}, async ({ctx,page,url})=>{
  page.setDefaultTimeout(4500);
  const errors=[], requests=[], traffic=[];
  page.on("pageerror",e=>errors.push(e.message));
  ctx.on("request",r=>{
    if (r.isNavigationRequest()) requests.push(r.url());
    if (/^https?:/.test(r.url())) traffic.push(r.url());
  });
  const start = url + "links";
  const risk = page.locator("#mismatch");
  const tip = page.locator('[data-scamsense-ui="hover"]');
  const modal = page.locator('[data-scamsense-ui="confirm"]');
  const screenshot = name=>shots && page.screenshot({path:"docs/"+name+".png"});
  await page.goto(start);
  await page.locator("#mismatch[data-scamsense-link=high]").waitFor();
  await page.locator("#review[data-scamsense-link=review]").waitFor();
  assert.equal(await page.locator("#ordinary").getAttribute("data-scamsense-link"),null);
  await screenshot("link-lab");
  const destination = await risk.evaluate(a=>a.href);
  await risk.hover();
  await page.mouse.move(10,10);
  await page.waitForTimeout(380);
  assert.equal(await tip.count(),0);
  await risk.hover();
  await tip.waitFor({state:"attached"});
  await screenshot("link-hover");
  await risk.click();
  await modal.waitFor({state:"attached"});
  await screenshot("link-confirm");
  await page.keyboard.press("Enter"); // default action: stay
  await modal.waitFor({state:"detached"});
  await page.waitForTimeout(100);
  assert.equal(page.url(), start);
  assert.deepEqual(requests,[start]);
  assert.equal(traffic.filter(h=>h===destination).length,0);
  console.log("PASS scan, hover, click & cancel: zero destination navigation requests");

  await page.mouse.move(10,10);
  await page.locator("#review").focus();
  await page.keyboard.press("Tab");
  await tip.waitFor({state:"attached"});
  await page.keyboard.press("Enter");
  await modal.waitFor({state:"attached"});
  await page.keyboard.press("Escape");
  await modal.waitFor({state:"detached"});

  for (const options of [{modifiers:["Control"]},{button:"middle"}]) {
    await risk.click(options);
    await modal.waitFor({state:"attached"});
    await page.keyboard.press("Escape");
    await modal.waitFor({state:"detached"});
  }
  assert.equal(ctx.pages().length,1);
  assert.deepEqual(requests,[start]);
  console.log("PASS keyboard, Ctrl+click, middle click");

  // Neither a changed href nor a brand-new, never-hovered link may bypass the check.
  await risk.click();
  await modal.waitFor({state:"attached"});
  await risk.evaluate(a=>a.href="/links?changed");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await modal.waitFor({state:"detached"});
  assert.deepEqual(requests,[start]);
  await page.evaluate(() => {
    const a=document.createElement("a");
    a.href="https://starbann.example.test/";
    a.textContent="starbank.example.test";
    a.id="dynamic";
    document.body.append(a);
    a.click();
  });
  await modal.waitFor({state:"attached"});
  await page.keyboard.press("Escape");
  await page.locator("#dynamic[data-scamsense-link=high]").waitFor();
  await page.locator("#dynamic").evaluate(a=>a.textContent="普通資訊");
  await page.locator("#dynamic:not([data-scamsense-link])").waitFor();
  assert.deepEqual(requests,[start]);
  console.log("PASS stale target guard, dynamic link and activation before scan");

  await risk.evaluate((a,href)=>{ a.href=href; a.target="_blank"; },destination);
  await risk.click();
  await modal.waitFor({state:"attached"});
  const tab = ctx.waitForEvent("page",{timeout:5000});
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  const target=await tab;
  await target.waitForURL(destination,{timeout:4500});
  assert.equal(await target.evaluate(()=>window.opener===null),true);
  await target.close();
  await page.bringToFront();
  assert.equal(page.url(),start);
  assert.equal(requests.filter(h=>h===destination).length,1);

  await risk.evaluate(a=>a.removeAttribute("target"));
  await risk.click();
  await modal.waitFor({state:"attached"});
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await page.waitForURL(destination);
  await page.waitForFunction(()=>document.activeElement?.tagName==="DIV");
  assert.equal(requests.filter(h=>h===destination).length,2);
  console.log("PASS one request per confirmation in new & same tab, post-load warning retained");

  await page.goto(start);
  await page.locator("#ordinary").click();
  await page.waitForURL("**/bank-normal");
  assert.equal(await modal.count(),0);
  await page.goto(start);
  await page.locator("#review").click();
  await page.waitForURL("**/shop-risk");
  console.log("PASS normal and review links stay navigable");
  await page.goto(start);
  const before=requests.length;
  await page.evaluate(()=>{
    const items=document.createDocumentFragment();
    for (let i=0;i<500;i++) {
      const a=document.createElement("a");
      a.style.cssText="position:absolute;top:10px;left:10px;width:2px;height:2px;overflow:hidden";
      a.href="https://link"+(i%100)+".example.test/path?case="+i;
      a.textContent="unrelated.example.test";
      a.className="mass";
      items.append(a);
    }
    document.body.append(items);
  });
  await page.waitForFunction(()=>document.querySelectorAll("a.mass[data-scamsense-link=review]").length===500);
  assert.equal(requests.length,before);
  assert.equal(traffic.filter(h=>h.includes(".example.test")).length,0);
  assert.deepEqual(errors,[]);
  console.log("PASS 500 dynamic links, 100 unique hosts, zero navigation requests");
}).catch(e=>{console.error(e);process.exitCode=1;});
