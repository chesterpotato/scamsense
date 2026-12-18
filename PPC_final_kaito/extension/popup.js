const $ = selector => document.querySelector(selector);
const main = $("main");
let refresh;

function row(key, value) {
  const line = document.createElement("section");
  const strong = document.createElement("b");
  strong.textContent = value;
  line.append(key, strong);
  main.append(line);
}

function ageText(age) {
  if (!age) return $("#rdap").checked ? "未達查詢條件" : "未啟用";
  if (age.status === "ok") return age.ageDays + " 天" + (age.cached ? " · 快取" : "");
  return {off:"未啟用", pending:"查詢中…", unavailable:"無法連線", unknown:"日期不明",
    unsupported:"未支援此網域", skipped:"略過此網域"}[age.status] || "無法查核";
}

async function settings() {
  const data = await chrome.storage.local.get(["rdap","auto165","syncState","syncedAt"]);
  $("#rdap").checked = !!data.rdap;
  $("#auto165").checked = !!data.auto165;
  $("header small").textContent = data.rdap ? "本機分析 + RDAP" : "裝置端分析";
  $("#sync").hidden = !data.auto165;
  const time = data.syncedAt ? new Date(data.syncedAt).toLocaleString("zh-TW",
    {month:"numeric",day:"numeric",hour:"2-digit",minute:"2-digit"}) : "";
  $("#syncState").textContent = {checking:"檢查中…", ok:"已檢查 " + time,
    failed:"失敗，沿用原清單"}[data.syncState] || "等待檢查";
}

async function display() {
  clearTimeout(refresh);
  try {
    const [tab] = await chrome.tabs.query({active:true, currentWindow:true});
    const r = await chrome.tabs.sendMessage(tab.id, {type:"report"}, {frameId:0});
    if (r.loading) { refresh = setTimeout(display, 250); return; }
    const level = r.listed === null && r.level === "low" ? "unknown" : r.level;
    main.dataset.level = level;
    $("h1").textContent = {high:"偵測到高風險", review:"建議先查證", low:"未達警告門檻", unknown:"僅完成頁面分析"}[level];
    $("code").textContent = r.host;
    $("ul").replaceChildren();
    main.querySelectorAll("section").forEach(el => el.remove());
    for (const reason of r.reasons) {
      const li = document.createElement("li");
      const points = document.createElement("strong");
      points.textContent = "+" + reason.points;
      li.append(points, reason.label);
      $("ul").append(li);
    }
    $("main p").textContent = r.reasons.length ? "" : "目前未發現符合規則的頁面特徵。";
    row("風險分數", r.score + " / 100");
    row("165 清單" + (r.month ? "（民國 " + r.month.slice(0,3) + " 年 " + r.month.slice(3) + " 月）" : ""),
        r.listed === null ? "無法查核" : r.listed ? "已收錄" : "未命中");
    row("網域註冊天數", ageText(r.age));
    if (r.age?.status === "pending") refresh = setTimeout(display, 300);
  } catch {
    $("h1").textContent = "無法分析這個分頁";
    $("main p").textContent = "請開啟一般 HTTP 或 HTTPS 網頁。剛載入擴充功能時，請先重新整理網頁。";
  }
}
for (const field of document.querySelectorAll("input")) {
  field.onchange = () => chrome.storage.local.set({[field.id]:field.checked});
}
$("#sync button").onclick = async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try { await chrome.runtime.sendMessage({type:"sync"}); }
  finally { button.disabled = false; }
};
chrome.storage.onChanged.addListener(async () => {
  await settings();
  clearTimeout(refresh);
  refresh = setTimeout(display, 150);
});
settings().then(display);
