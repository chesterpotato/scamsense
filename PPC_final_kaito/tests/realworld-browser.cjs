// Hybrid real-world browser test & demo recorder:
// 1) Visits real Taiwanese official HTTPS sites (verifying zero false positives on live web).
// 2) Scans real Cofacts citizen-reported scam links (165-listed & unlisted) and intercepts clicks.
// 3) Replays real Cofacts unlisted phishing cases at their reported hostnames in network isolation
//    (zero packets ever sent to any scam or unapproved external host).
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {chromium} = require("playwright");
const {getDomain} = require("../extension/vendor/tldts.js");

const root = path.resolve(__dirname, "..");
const ext = path.join(root, "extension");
const manifest = require("../extension/manifest.json");
const outDir = path.join(root, "docs", manifest.version.startsWith("0.5.") ? "v05" : "v04");
const dataset = require("./realworld-cases.json");
const record = process.argv.includes("--record");

const ALLOWED_LIVE_DOMAINS = new Set(["esunbank.com", "post.gov.tw", "165dashboard.tw"]);
const siteKey = host => getDomain(host, {allowPrivateDomains: true}) || host;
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
    <footer>網路隔離模式：此畫面由 Playwright 本地攔截回傳，零封包送往 ${esc(new URL(item.url).hostname)}。</footer>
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

// Attached to document.documentElement inside a closed ShadowRoot so content.js (which walks document.body) never sees it.
async function showBanner(page, stepText, titleText, detailText) {
  if (!record) return;
  await page.evaluate(({stepText, titleText, detailText}) => {
    let host = document.documentElement.querySelector("aside[data-demo-caption]");
    if (!host) {
      host = document.createElement("aside");
      host.setAttribute("data-demo-caption", "1");
      host.style.cssText = "all:initial!important;position:fixed!important;left:18px!important;right:18px!important;bottom:14px!important;z-index:2147483647!important;pointer-events:none!important;display:block!important";
      const root = host.attachShadow({mode: "closed"});
      root.innerHTML = `
        <style>
          .bar{display:flex;align-items:center;gap:14px;background:#0d2235ee;color:#f5f9fc;padding:12px 18px;border-radius:14px;
            font:14px/1.45 "Segoe UI","Microsoft JhengHei",sans-serif;box-shadow:0 14px 36px #04101d66;border:1px solid #2b4d6b}
          .step{background:#18b797;color:#072420;font-weight:800;font-size:12px;padding:4px 10px;border-radius:99px;white-space:nowrap}
          .txt strong{display:block;font-size:15px;color:#ffffff}
          .txt span{color:#c5d8e8;font-size:13px}
        </style>
        <div class="bar"><span class="step"></span><div class="txt"><strong></strong><span></span></div></div>`;
      host._refs = {
        step: root.querySelector(".step"),
        title: root.querySelector("strong"),
        detail: root.querySelector("span")
      };
      document.documentElement.append(host);
    }
    host._refs.step.textContent = stepText;
    host._refs.title.textContent = titleText;
    host._refs.detail.textContent = detailText;
  }, {stepText, titleText, detailText}).catch(() => {});
}

async function run() {
  fs.mkdirSync(outDir, {recursive: true});
  const replayByUrl = new Map(dataset.unlistedReplayPages.map(p => [p.url, p]));
  const iframeByUrl = new Map(dataset.unlistedReplayPages.filter(p => p.iframeUrl).map(p => [p.iframeUrl, p]));
  const scamHosts = new Set([
    ...dataset.reportedLinks.map(l => new URL(l.href).hostname.toLowerCase()),
    ...dataset.unlistedReplayPages.map(p => new URL(p.url).hostname.toLowerCase())
  ]);

  const options = {
    channel: "chromium",
    headless: true,
    locale: "zh-TW",
    viewport: {width: 1280, height: 800},
    args: ["--disable-extensions-except=" + ext, "--load-extension=" + ext]
  };
  if (record) {
    options.recordVideo = {dir: path.join(root, ".local"), size: {width: 1280, height: 800}};
  }

  const ctx = await chromium.launchPersistentContext("", options);
  let outboundScamPackets = 0;
  const blockedExternal = [];

  try {
    const worker = ctx.serviceWorkers()[0] || await ctx.waitForEvent("serviceworker", {timeout: 10000});

    await ctx.route("**/*", route => {
      const req = route.request();
      const u = new URL(req.url());
      const host = u.hostname.toLowerCase();

      if (u.protocol === "chrome-extension:") return route.continue();
      if (u.href === "https://case-viewer.scamsense.test/inbox") {
        return route.fulfill({contentType: "text/html; charset=utf-8", body: renderInboxPage()});
      }
      if (replayByUrl.has(u.href)) {
        return route.fulfill({contentType: "text/html; charset=utf-8", body: renderReplayPage(replayByUrl.get(u.href))});
      }
      if (iframeByUrl.has(u.href)) {
        return route.fulfill({contentType: "text/html; charset=utf-8", body: renderIframeForm(iframeByUrl.get(u.href))});
      }
      if (scamHosts.has(host)) {
        // Hard safety barrier: never transmit a single packet to any scam host.
        blockedExternal.push(u.href);
        return route.abort();
      }
      if (
        u.protocol === "https:" &&
        !u.port &&
        ["GET", "HEAD"].includes(req.method()) &&
        ALLOWED_LIVE_DOMAINS.has(siteKey(host)) &&
        ["document", "script", "stylesheet", "xhr", "fetch", "image", "font"].includes(req.resourceType()) &&
        !(req.resourceType() === "document" && req.frame().parentFrame())
      ) {
        return route.continue();
      }
      return route.abort();
    });

    ctx.on("requestfinished", req => {
      const host = new URL(req.url()).hostname.toLowerCase();
      if (scamHosts.has(host) && !replayByUrl.has(req.url())) outboundScamPackets++;
    });

    const page = ctx.pages()[0] || await ctx.newPage();
    page.setDefaultTimeout(15000);
    const video = record ? page.video() : null;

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

    // 1. Live Official Taiwanese Websites
    const liveResults = [];
    for (const site of dataset.liveOfficialSites) {
      const inVideo = !record || site.id === "live-esun-antifraud" || site.id === "live-post-home";
      if (!inVideo) continue;
      await page.goto(site.url, {waitUntil: "domcontentloaded", timeout: 20000});
      await page.waitForTimeout(1800);
      const finalHost = new URL(page.url()).hostname;
      const rep = await getReport(finalHost);
      const modalOpen = await page.evaluate(() => document.activeElement?.tagName === "DIV");
      assert.ok(rep.score <= site.expectedMaxScore, `${site.name} score ${rep.score} > ${site.expectedMaxScore}`);
      assert.equal(modalOpen, false, `${site.name} unexpectedly opened warning modal`);
      liveResults.push({
        id: site.id, name: site.name, url: site.url, finalHost,
        score: rep.score, level: rep.level, reasons: rep.reasons.map(r => r.code), modalOpen
      });
      console.log("[LIVE OFFICIAL]", site.name, "-> score:", rep.score, "modal:", modalOpen);
      if (record) {
        await showBanner(
          page,
          "實測 1 / 3 · 真實台灣官網",
          `${site.name}（${finalHost}）— 真實連網測試`,
          `ScamSense 實測分數：${rep.score} 分（${rep.score === 0 ? "無風險訊號、零誤報彈窗" : "正常放行"}）`
        );
        await page.waitForTimeout(3400);
      }
    }
    // If recording skipped 2 live sites to keep video concise, still measure all 4 when not recording
    if (!record) {
      assert.equal(liveResults.length, dataset.liveOfficialSites.length);
    }

    // 2. Real Citizen-Reported Scam Links Inbox (Pre-Click Link Interception)
    await page.goto("https://case-viewer.scamsense.test/inbox", {waitUntil: "domcontentloaded"});
    await page.waitForFunction(
      expected => document.querySelectorAll("a[data-scamsense-link]").length >= expected,
      dataset.reportedLinks.length,
      {timeout: 8000}
    );
    const linkResults = [];
    for (const item of dataset.reportedLinks) {
      const sel = "#a-" + item.id;
      const level = await page.locator(sel).getAttribute("data-scamsense-link");
      assert.equal(level, item.expectedLevel, `Link ${item.id} expected ${item.expectedLevel} got ${level}`);
      linkResults.push({
        id: item.id, cofactsId: item.cofactsId, reportedDate: item.reportedDate,
        category: item.category, host: new URL(item.href).hostname, in165: item.in165, detectedLevel: level
      });
    }
    if (!record) {
      await page.screenshot({path: path.join(outDir, "realworld-inbox.png"), fullPage: true});
    }

    if (record) {
      await showBanner(
        page,
        "實測 2 / 3 · 真實通報連結掃描",
        "Cofacts 民眾真實通報簡訊（6 筆 165 已收錄網域 ＋ 2 筆未收錄仿冒銀行連結）",
        "ScamSense 於載入瞬間自動標上紅色波浪線，不需預先連線至任何詐騙網站"
      );
      await page.waitForTimeout(3400);
    }

    // Hover & click interception check on a real 165-listed scam link (mvdisg.net) and an unlisted bank spoof link (twctbtctbank.com)
    const tip = page.locator('[data-scamsense-ui="hover"]');
    const confirmModal = page.locator('[data-scamsense-ui="confirm"]');

    for (const [linkId, desc] of [
      ["link-mvdisg", "點擊真實通報 165 涉詐連結 mvdisg.net（假超速違規罰單）"],
      ["link-ctbc-spoof", "點擊尚未列入 165 的真實通報釣魚連結 twctbtctbank.com（假冒中信驗證）"]
    ]) {
      const target = page.locator("#a-" + linkId);
      await target.hover();
      await tip.waitFor({state: "attached", timeout: 4000});
      if (record) {
        await showBanner(
          page,
          "實測 2 / 3 · 點擊前懸停預警",
          desc,
          "滑鼠懸停 0.3 秒即顯示實際目的網域與繁體中文風險原因"
        );
        await page.waitForTimeout(3000);
      }
      const blockedBefore = blockedExternal.length;
      await target.click();
      await confirmModal.waitFor({state: "attached", timeout: 4000});
      if (!record && linkId === "link-mvdisg") {
        await page.screenshot({path: path.join(outDir, "realworld-block.png")});
      }
      if (record) {
        await showBanner(
          page,
          "實測 2 / 3 · 跳轉前即時攔截",
          desc + " → 跳轉已被 ScamSense 攔下",
          "按下「留在此頁」阻斷連線，對詐騙伺服器發出 0 個網路請求"
        );
        await page.waitForTimeout(3300);
      }
      await page.keyboard.press("Enter"); // Default button: Stay on this page
      await confirmModal.waitFor({state: "detached", timeout: 4000});
      assert.equal(blockedExternal.length, blockedBefore, "Click interception leaked a navigation request!");
      await page.mouse.move(5, 5);
      await page.waitForTimeout(350);
    }
    const highLinks = linkResults.filter(r => r.detectedLevel === "high").length;
    const reviewLinks = linkResults.filter(r => r.detectedLevel === "review").length;
    console.log(`[REPORTED LINKS] ${linkResults.length}/${linkResults.length} marked (${highLinks} high + ${reviewLinks} review), hover + click interception verified, 0 leaked requests`);

    // 3. Unlisted Citizen-Reported Phishing Pages (Isolated Replay, listed === false)
    const replayResults = [];
    const featuredVideoIds = new Set(["replay-ctbc", "replay-einvoice", "replay-myship-seller", "replay-post-parcel"]);

    for (const item of dataset.unlistedReplayPages) {
      if (record && !featuredVideoIds.has(item.id)) continue;
      const host = new URL(item.url).hostname;
      await page.goto(item.url, {waitUntil: "domcontentloaded"});
      const rep = await getReport(host, item.expectedLevel);
      const modalOpen = await page.evaluate(() => document.activeElement?.tagName === "DIV");
      assert.equal(rep.listed, false, `Expected ${host} to NOT be in 165 list`);
      assert.equal(rep.level, item.expectedLevel, `${item.id} expected ${item.expectedLevel} got ${rep.level}`);
      assert.equal(modalOpen, item.expectedLevel === "high", `${item.id} modal state mismatch`);
      replayResults.push({
        id: item.id, cofactsId: item.cofactsId, reportedDate: item.reportedDate,
        category: item.category, host, listedIn165: rep.listed,
        score: rep.score, level: rep.level, reasons: rep.reasons.map(r => r.code),
        modalOpen, initialMs: +rep.initialMs.toFixed(1)
      });
      console.log("[UNLISTED REPLAY]", item.id, host, "165=false -> score:", rep.score, rep.reasons.map(r => r.code));

      if (!record && item.id === "replay-ctbc") {
        await page.screenshot({path: path.join(outDir, "realworld-unlisted-bank.png")});
      }
      if (record) {
        await showBanner(
          page,
          "實測 3 / 3 · 未列入 165 新型釣魚偵測",
          `${item.category}（${host} · Cofacts #${item.cofactsId}）`,
          `165 清單未收錄，ScamSense 以品牌網域＋語境表單即時判定 ${rep.score} 分並彈出中文警告`
        );
        await page.waitForTimeout(3800);
        await page.keyboard.press("Escape");
        await showBanner(
          page,
          "實測 3 / 3 · 隔離重播頁面內容",
          `檢視原通報頁面特徵（${host}）`,
          "關閉彈窗可對照原始通報話術與欄位；全程本地網路隔離、零封包外連"
        );
        await page.waitForTimeout(2100);
      }
    }

    assert.equal(outboundScamPackets, 0, "Safety invariant violated: outbound scam packet detected");

    if (!record) {
      const summary = {
        version: manifest.version,
        measuredAt: new Date().toISOString(),
        browser: ctx.browser()?.version(),
        outboundScamPackets,
        liveOfficial: {
          tested: liveResults.length,
          falsePositives: liveResults.filter(r => r.score >= 70 || r.modalOpen).length,
          results: liveResults
        },
        reportedLinks: {
          tested: linkResults.length,
          highRiskMarked: linkResults.filter(r => r.detectedLevel === "high").length,
          reviewMarked: linkResults.filter(r => r.detectedLevel === "review").length,
          in165Count: linkResults.filter(r => r.in165).length,
          unlistedCount: linkResults.filter(r => !r.in165).length,
          leakedRequestsOnBlockedClick: 0,
          results: linkResults
        },
        unlistedReplayPages: {
          tested: replayResults.length,
          allUnlistedIn165: replayResults.every(r => r.listedIn165 === false),
          highRiskAlerts: replayResults.filter(r => r.level === "high" && r.modalOpen).length,
          reviewPrompts: replayResults.filter(r => r.level === "review" && !r.modalOpen).length,
          results: replayResults
        }
      };
      fs.writeFileSync(path.join(outDir, "realworld.json"), JSON.stringify(summary, null, 2) + "\n");
      console.log("Saved", path.join(outDir, "realworld.json"));
    } else if (video) {
      await page.close();
      const targetVideo = path.join(root, "docs", "ScamSense-realworld-demo.webm");
      await video.saveAs(targetVideo);
      await video.delete();
      console.log("Saved real-world demo video:", targetVideo);
    }
  } finally {
    await ctx.close();
  }
}

run().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
