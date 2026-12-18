// The demo and browser tests use the same throwaway Chrome profile configuration.
const {spawn} = require("node:child_process");
const {once} = require("node:events");
const path = require("node:path");
const {chromium} = require("playwright");
const base = path.resolve(__dirname, "..");
const ext = path.join(base, "extension");

async function withDemo(options, run) {
  const server = spawn(process.env.PYTHON || "python", ["demo/server.py", "--port", "0"],
    {cwd:base, stdio:["ignore","pipe","inherit"]});
  let ctx;
  try {
    const [line] = await Promise.race([once(server.stdout, "data"),
      once(server, "exit").then(() => {throw Error("Local demo server stopped");})]);
    const url = line.toString().trim();
    ctx = await chromium.launchPersistentContext("", {
      channel:"chromium", args:["--disable-extensions-except="+ext,"--load-extension="+ext],
      viewport:{width:1152,height:762}, ...options
    });
    const worker = ctx.serviceWorkers()[0] || await ctx.waitForEvent("serviceworker",{timeout:10000});
    const page = ctx.pages()[0] || await ctx.newPage();
    await run({ctx,worker,page,url});
  } finally {
    try { await ctx?.close(); } finally { server.kill(); }
  }
}
module.exports = {withDemo};

if (require.main === module) {
  const record = process.argv.includes("--record");
  const options = {headless:record};
  if (record) options.recordVideo = {dir:path.join(base,".local"), size:{width:1152,height:762}};
  withDemo(options, async ({ctx,page,url}) => {
    console.log("ScamSense Lab", url);
    await page.goto(url);
    if (!record) {
      await ctx.waitForEvent("close", {timeout:0});
      return;
    }
    const video = page.video();
    await page.waitForTimeout(1800);
    await page.locator('a[href="/links"]').click();
    await page.waitForTimeout(2200);
    for (const id of ["ordinary","review","mismatch"]) {
      await page.locator("#"+id).hover();
      await page.waitForTimeout(id==="mismatch" ? 4100 : 2300);
      await page.mouse.move(100,100);
      await page.waitForTimeout(350);
    }
    const risk = page.locator("#mismatch");
    const modal = page.locator('[data-scamsense-ui="confirm"]');
    await risk.click();
    await modal.waitFor({state:"attached",timeout:4000});
    await page.waitForTimeout(3300);
    await page.keyboard.press("Enter");
    await page.waitForTimeout(1600);
    await risk.click();
    await modal.waitFor({state:"attached",timeout:4000});
    await page.keyboard.press("Tab");
    await page.waitForTimeout(1800);
    await page.keyboard.press("Enter");
    await page.waitForURL("**/bank-risk",{timeout:4000});
    await page.waitForTimeout(3000);
    await page.keyboard.press("Escape");
    await page.waitForTimeout(800);
    await page.locator(".back").click();
    await page.waitForTimeout(1200);
    await page.locator("a.local").click();
    await page.waitForURL("**/taiwan",{timeout:4000});
    await page.waitForTimeout(1800);
    await page.locator('a[href$="/tw-seller-risk"]').click();
    await page.waitForURL("**/tw-seller-risk",{timeout:4000});
    await page.waitForTimeout(2800);
    await page.keyboard.press("Escape");
    await page.waitForTimeout(900);
    await page.close();
    await video.saveAs(path.join(base,"docs","ScamSense-demo.webm"));
    await video.delete();
  }).catch(e => { console.error(e); process.exitCode = 1; });
}
