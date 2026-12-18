// All synthetic HTTPS pages are fulfilled by Playwright, never a live site.
const assert = require("node:assert/strict");
const {spawn} = require("node:child_process");
const {once} = require("node:events");
const {withDemo} = require("../demo/launch.cjs");
const helper = spawn(process.env.PYTHON || "python",
    ["-c","import runpy; runpy.run_path('tests/test_service.py',run_name='__main__')","--serve"],
    {stdio:["ignore","pipe","inherit"]});

async function main() {
  await Promise.race([once(helper.stdout,"data"),once(helper,"exit").then(()=>{throw Error("Helper failed to start");})]);
  await withDemo({headless:true},async ({ctx,worker,page}) => {
    const report = () => worker.evaluate(async () => {
      const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
      return chrome.tabs.sendMessage(tab.id,{type:"report"}).catch(()=>null);
    });
    async function waitFor(condition) {
      let last;
      for (let i=0;i<100;i++) {
        last=await report();
        if (last && !last.loading && condition(last)) return last;
        await page.waitForTimeout(100);
      }
      throw Error("Unexpected report: "+JSON.stringify(last));
    }
    await page.route("https://**/*", route => {
      const url = new URL(route.request().url());
      const pages = {
        "/delivery":'<title>中華郵政</title>包裹未能配送，請補繳郵資。<input autocomplete="cc-csc" disabled>',
        "/otp":'<title>台新銀行</title><input type="password" disabled><input autocomplete="one-time-code" disabled>',
        "/idn":'<title>星嶼銀行</title><input type="password" disabled>',
        "/iframe-host":'<title>玉山銀行</title><h1>網路銀行安全確認</h1><iframe src="https://embed.other.test/iframe-login" width="320" height="180"></iframe>',
        "/iframe-login":'<form><input type="password" disabled><input autocomplete="one-time-code" disabled></form>',
        "/news-with-ad":'<title>科技新聞</title><p>今日產業動態整理。</p><iframe src="https://ads.other.test/passive-ad" width="300" height="100"></iframe>',
        "/passive-ad":'<div>投資理財保證獲利宣傳橫幅</div>',
        "/embed-listed":'<title>一般部落格</title><p>文章內容。</p><iframe src="https://listed.example.test/frame" width="300" height="120"></iframe>',
        "/frame":'<div>內嵌框架內容</div>'
      };
      const body = pages[url.pathname] || (url.hostname.endsWith(".example.com") ?
        '<title>玉山銀行</title><input type="password" disabled>' : '<title>一般資訊</title>');
      return route.fulfill({contentType:"text/html; charset=utf-8",body});
    });
    for (const [url, code] of [
      ["https://checkout.example.test/delivery","delivery"],
      ["https://account.example.test/otp","otp"],
      ["https://stаrbаnk.localhost/idn","homograph"],
      ["https://portal.example.test/iframe-host","otp"]
    ]) {
      await page.goto(url);
      await waitFor(r=>r.level==="high" && r.reasons.some(reason=>reason.code===code));
    }
    await page.goto("https://news.example.test/news-with-ad");
    await waitFor(r=>r.host==="news.example.test" && r.score===0 && r.level==="low");
    await page.goto("https://login.example.com/start?private=discard");
    await waitFor(r=>r.score===55 && r.age?.status==="off");
    let destinationRequests=0;
    page.on("request",request=>{
      if (new URL(request.url()).hostname==="listed.example.test") destinationRequests++;
    });
    await page.evaluate(()=>{
      const link=document.createElement("a");
      link.id="watch-list";
      link.href="https://listed.example.test/new";
      link.textContent="一般資訊連結";
      document.body.append(link);
    });
    await page.locator("#watch-list").hover();
    await page.locator('[data-scamsense-ui="hover"]').waitFor({state:"attached",timeout:3000});
    assert.equal(await page.locator("#watch-list").getAttribute("data-scamsense-link"),null);
    await page.mouse.move(0,0);
    const popup=await ctx.newPage();
    await page.bringToFront();
    await popup.goto(new URL("popup.html",worker.url()).href);
    await popup.locator("main section").first().waitFor({timeout:4000});
    await popup.locator("summary").click();
    await popup.locator("#rdap").check();
    const first=await waitFor(r=>r.score===70 && r.age?.status==="ok");
    assert.equal(first.age.cached,false);
    assert.equal(first.age.domain,"example.com");
    await popup.locator("#auto165").check();
    await waitFor(r=>r.month==="11512");
    await page.locator("#watch-list[data-scamsense-link=high]").waitFor({timeout:3000});
    await popup.locator("#syncState").filter({hasText:"已檢查"}).waitFor({timeout:4000});
    if (process.argv.includes("--screenshots")) {
      await popup.locator("section").filter({hasText:"7 天"}).waitFor({timeout:4000});
      await popup.locator("body").screenshot({path:"docs/settings.png"});
    }
    await popup.locator("#sync button").click();
    await popup.locator("#syncState").filter({hasText:"失敗"}).waitFor({timeout:4000});
    await popup.close();
    await page.bringToFront();
    await page.keyboard.press("Escape");
    await page.locator("#watch-list").click({timeout:3000});
    await page.locator('[data-scamsense-ui="confirm"]').waitFor({state:"attached",timeout:3000});
    await page.keyboard.press("Escape");
    assert.equal(destinationRequests,0);
    console.log("PASS live index replacement reclassifies existing links and blocks listed host before navigation");
    await page.goto("https://other.example.com/new");
    const second=await waitFor(r=>r.host==="other.example.com" && r.age?.status==="ok");
    assert.equal(second.age.cached,true);
    if (process.argv.includes("--benchmark")) {
      const times = [];
      for (let i=0; i<30; i++) {
        const host = "cache"+i+".example.com";
        await page.goto("https://"+host+"/bench");
        const result = await waitFor(r=>r.host===host && r.age?.cached && r.score===70);
        times.push(+result.age.fromStartMs.toFixed(2));
      }
      const ordered = [...times].sort((a,b)=>a-b);
      const stats = {scenario:"Chrome local fixture, simulated 7-day RDAP, warm cache, scan to modal request (ms)",
        browser:ctx.browser()?.version(), n:times.length, median:(ordered[14]+ordered[15])/2,
        p95:ordered[28], max:ordered[29], overOneSecond:times.filter(t=>t>1000).length, times};
      console.log(stats);
      require("node:fs").writeFileSync("docs/cache-results.json",JSON.stringify(stats,null,2)+"\n");
    }
    await worker.evaluate(()=>chrome.storage.local.set({rdap:false}));
    await waitFor(r=>r.score===55 && r.age?.status==="off");
    await page.goto("https://listed.example.test/new");
    await waitFor(r=>r.listed===true && r.score===100);
    await page.goto("https://blog.example.test/embed-listed");
    await waitFor(r=>r.host==="blog.example.test" && r.score===100 && r.reasons.some(x=>x.code==="listedFrame"));
    const exit = once(helper,"exit");
    helper.kill();
    await exit;
    await worker.evaluate(()=>chrome.storage.local.set({rdap:true}));
    await page.goto("https://login.example.com/offline");
    await waitFor(r=>r.host==="login.example.com" && r.score===55 && r.age?.status==="unavailable");
    console.log("PASS opt-in, stripped domain, 55 -> 70, cache, update, corrupt snapshot, opt-out, offline");
  });
}
main().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>helper.kill());
