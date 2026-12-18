const test = require("node:test");
const assert = require("node:assert/strict");
const {assess, similar} = require("../extension/engine.js");
const {openIndex} = require("../extension/index.js");
const fs = require("node:fs");
const {registrable} = require("../extension/domain.js");

test("RDAP strips subdomains, respects Taiwan suffixes and excludes private or local hosts", () => {
  assert.equal(registrable("login.example.com.tw"), "example.com.tw");
  assert.equal(registrable("shop.account.example.com"), "example.com");
  for (const host of ["a.localhost", "127.0.0.1", "::1", "com.tw", "a.github.io", "a.internal", "intranet"])
    assert.equal(registrable(host), null);
});

test("IDN confusable is scored only with a corresponding title", () => {
  const host = new URL("https://stаrbаnk.localhost").hostname; // Two Cyrillic a characters
  assert.ok(host.startsWith("xn--"));
  const result = assess({host, identity:"星嶼銀行", password:true});
  assert.equal(result.score,85);
  assert.ok(result.reasons.some(r=>r.code==="homograph"));
  assert.equal(assess({host}).score,0);
  assert.equal(assess({host:"xn--fiqs8s.example",identity:"玉山銀行"}).score,35);
});

test("new domain requires corroborating local signals, and age is never a trust signal", () => {
  const page = {host:"new.example",identity:"玉山銀行",password:true};
  for (const ageDays of [null,-1,30,10000,"0"]) assert.equal(assess({...page,ageDays}).score,55);
  for (const ageDays of [0,29]) assert.equal(assess({...page,ageDays}).score,70);
  assert.equal(assess({host:"other.test",ageDays:1,password:true,card:true}).needsAge,false);
  assert.equal(assess({...page,ageDays:1,listed:true}).needsAge,false);
  assert.equal(assess({...page,host:"login.esunbank.com",ageDays:1}).score,20);
});

test("single features and internationalized names do not trigger high risk", () => {
  for (const data of [{password:true},{card:true},{text:"限時優惠"},{text:"加入私人群組"},{text:"保證獲利"}]) {
    assert.notEqual(assess({host:"xn--fiqs8s.example",...data}).level,"high");
  }
});
test("edit distance includes insertion, deletion and substitution", () => {
  for (const s of ["starbank","starban","starbanks","starbann"]) assert.ok(similar(s,"starbank"));
  assert.ok(!similar("stirbann","starbank"));
});
test("brand boundaries and normalization", () => {
  const bank = {identity:"中國信託", password:true};
  assert.equal(assess({...bank,host:"Online.CTBCBANK.com."}).score,20);
  assert.equal(assess({...bank,host:"ctbcbank.com.other.test"}).level,"high");
  assert.equal(assess({...bank,host:"ctbcbankk.test"}).level,"high");
  assert.equal(assess({host:"other.test",identity:"ＭＯＭＯ 購物網",text:"要求私下轉帳"}).level,"high");
});
test("advisory and negation regressions", () => {
  for (const text of ["辨識私下匯款與限時促銷","禁止私下轉帳","請勿私下匯款"])
    assert.ok(!assess({host:"demo.test",text}).reasons.some(r=>r.code==="private"));
  const page = {host:"demo.test",identity:"防詐宣導", text:"切勿相信保證獲利和加入私人群組"};
  assert.equal(assess(page).score,0);
  assert.equal(assess({...page,text:page.text+" 立即入金"}).level,"high");
  assert.equal(assess({...page,listed:true}).level,"high");
});
test("quoted news is contextual, does not suppress other sentences or sensitive fields", () => {
  const news = {host:"news.example",identity:"新聞報導",text:"警方提醒常見詐騙話術有穩賺不賠、立即入金。"};
  assert.equal(assess(news).score,0);
  assert.equal(assess({...news,card:true}).level,"high");
  assert.equal(assess({...news,text:news.text+"保證獲利，立即入金。"}).level,"high");
  assert.equal(assess({...news,text:"基金不保證獲利，請勿立即入金。"}).score,0);
  assert.equal(assess({...news,text:"包裹配送無須補繳運費。"}).score,0);
});
test("missing lookup is not treated as a hit", () => {
  assert.equal(assess({host:"demo.test",listed:null}).score,0);
});
test("index handles exact hosts, first and last entries, rejects damaged data", async () => {
  const names = ["a.test","b.test","c.test","d.test"];
  const hash = data => require("node:crypto").createHash("sha256").update(data).digest();
  const bytes = Buffer.concat(names.map(n => hash(n).subarray(0,16)).sort(Buffer.compare));
  const meta = {count:names.length,indexSHA256:hash(bytes).toString("hex")};
  const contains = await openIndex(bytes,meta);
  for (const name of names) assert.ok(await contains(name.toUpperCase()+"."));
  assert.equal(await contains("other.a.test"),false);
  await assert.rejects(openIndex(bytes.subarray(1),meta),/integrity/);
  const bundled = await openIndex(fs.readFileSync(require.resolve("../extension/data/165.bin")),
    require("../extension/data/165.json"));
  assert.equal(await bundled("localhost"),false);
});
