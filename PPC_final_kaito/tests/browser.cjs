// Real unpacked MV3 extension, temporary profile and only loopback demo pages.
const {withDemo} = require("../demo/launch.cjs");
const assert = require("node:assert/strict");
const path = require("node:path");
const base = path.resolve(__dirname, "..");
const shots = process.argv.includes("--screenshots");
const screenshot = (page, name) => shots && page.screenshot({path:path.join(base,"docs",name+".png")});

withDemo({headless:true}, async ({ctx,worker,page,url}) => {
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    const report = () => worker.evaluate(async () => {
      const [tab] = await chrome.tabs.query({active:true, currentWindow:true});
      return chrome.tabs.sendMessage(tab.id, {type:"report"}, {frameId:0}).catch(() => null);
    });
    async function waitFor(predicate) {
      let r;
      for (let i=0; i<60; i++) {
        r = await report();
        if (r && !r.loading && predicate(r)) return r;
        await page.waitForTimeout(100);
      }
      throw Error("Unexpected page result " + JSON.stringify(r));
    }
    const popup = async () => {
      const p = await ctx.newPage();
      await page.bringToFront();
      await p.goto(new URL("popup.html",worker.url()).href);
      await p.locator("main section").first().waitFor({timeout:4000});
      return p;
    };
    await page.goto(url);
    await waitFor(r => r.host === "127.0.0.1" && r.level === "low");
    await screenshot(page,"demo");
    const links = await page.locator("article a").evaluateAll(els => els.map(el => el.href));
    assert.equal(links.length,6);
    const durations = [];
    for (const link of links) {
      const expected = link.endsWith("-risk");
      await page.goto(link);
      const result = await waitFor(r => r.host === new URL(link).hostname);
      const isOpen = () => page.evaluate(() => document.activeElement?.shadowRoot == null && document.activeElement?.tagName === "DIV");
      assert.equal(result.listed, false, "Index failed");
      assert.equal(result.level === "high", expected, link);
      assert.equal(await isOpen(),expected,link);
      durations.push(result.initialMs);
      console.log(link.split("/").pop(), result.level, result.score, result.initialMs.toFixed(1)+"ms");
      if (link.endsWith("bank-risk")) {
        await screenshot(page,"warning");
        const p = await popup();
        assert.match(await p.locator("h1").innerText(),/高風險/);
        if (shots) await p.locator("body").screenshot({path:path.join(base,"docs","popup.png")});
        await p.close();
        await page.keyboard.press("Tab");
        await page.keyboard.press("Enter");
        await page.waitForTimeout(300);
        assert.equal(await isOpen(), false, "Dismiss");
        await page.evaluate(() => {
          history.pushState({}, "", "/dynamic");
          document.querySelector("input").remove();
        });
        await waitFor(r => r.level === "review");
        await page.evaluate(() => {
          const input = document.createElement("input");
          input.type = "password"; input.disabled = true; document.body.append(input);
        });
        await waitFor(r => r.level === "high");
        assert.equal(await isOpen(),true,"Recheck after SPA and delayed field");
        await page.evaluate(() => document.querySelector("input").remove());
        await waitFor(r => r.level === "review");
        assert.equal(await isOpen(),false,"Remove stale warning");
      } else if (expected && link.endsWith("fund-risk")) {
        const closed = page.waitForEvent("close", {timeout:4000});
        await page.keyboard.press("Enter").catch(error => {
          if (!page.isClosed()) throw error;
        });
        await closed;
      } else if (expected) {
        await page.keyboard.press("Escape");
        assert.equal(await isOpen(),false);
      }
    }
    assert.deepEqual(errors, []);
    console.log("PASS 6 pages, popup, dismiss, re-scan, close. Max warm check", Math.max(...durations).toFixed(1), "ms");
}).catch(e=>{console.error(e);process.exitCode=1;});
