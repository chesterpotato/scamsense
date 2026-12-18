const assert = require("node:assert/strict");
const test = require("node:test");
const {inspect, displayedHost} = require("../extension/link-risk.js");
const link = (host,label,context="",listed=false) => inspect({url:new URL("https://"+host),label,context,listed});

test("ordinary link and www equivalent", () => {
  assert.equal(link("www.example.com","https://EXAMPLE.com/path").score,0);
  assert.equal(link("starbank.localhost","starbank.localhost","星嶼銀行").level,"low");
  assert.equal(displayedHost("說明 abc.com 其他文字"),"");
  assert.equal(displayedHost("https://example.com/ ↗"),"example.com");
});
test("actual and displayed hosts differ, but an unrelated redirect alone only prompts review", () => {
  assert.equal(link("other.test","https://example.com").level,"review");
  assert.equal(link("starbann.localhost","starbank.localhost","星嶼銀行").level,"high");
  assert.equal(link("starbann.localhost","starbank.localhost").level,"high");
  assert.equal(link("starbank.localhost.other.test","starbank.localhost").level,"high");
});
test("brand, sign-in action, nearby context and lookalike", () => {
  assert.equal(link("starbann.localhost","登入","星嶼銀行").level,"high");
  assert.equal(link("sunmall.localhost","查看訂單","晴林購物").level,"low");
  assert.equal(link("other.localhost","查看訂單","晴林購物").level,"review");
  assert.equal(link("other.test","了解更多","保證獲利，立即入金").level,"high");
  assert.equal(link("other.test","了解更多","請勿私下匯款").level,"low");
});
test("credentials are never displayed, list hit always warns", () => {
  const result=link("www.example.com:secret@other.test","查詢");
  assert.equal(result.level,"high");
  assert.equal(JSON.stringify(result).includes("secret"),false);
  assert.equal(link("example.test","普通連結","",true).level,"high");
});
test("unavailable lookup doesn't erase local evidence", () => {
  assert.equal(link("starbann.localhost","starbank.localhost","",null).level,"high");
});
test("URL shorteners add risk only when paired with suspicious lure or brand signals", () => {
  assert.equal(link("reurl.cc","下載課程簡報","期末專題報告投影片").score,0);
  assert.equal(link("pse.is","活動報名","校園講座資訊").score,0);
  const telecom = link("t.ly","https://t.ly/cht-tw","【中華電信通知】您的會員點數即將到期，請立即登入兌換禮品");
  assert.equal(telecom.level,"high");
  assert.ok(telecom.reasons.some(r=>r.code==="shortener"));
  const parcel = link("reurl.cc","https://reurl.cc/pkg99","您的包裹投遞失敗，請補繳運費");
  assert.equal(parcel.level,"review");
  assert.ok(parcel.reasons.some(r=>r.code==="shortener"));
});
