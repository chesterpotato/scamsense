const test=require("node:test");
const assert=require("node:assert/strict");
const {assess}=require("../extension/engine.js");
const {inspect}=require("../extension/link-risk.js");
const {brands}=require("../extension/taiwan.js");
const pairs=require("./taiwan-pairs.json");

test("brand aliases recognize known sites only on DNS label boundaries",()=>{
  const all=brands.filter(b=>!b.demo);
  assert.equal(all.length,48);
  for(const b of all) for(const alias of b.aliases) for(const domain of b.domains) {
    assert.equal(assess({host:"login."+domain,identity:alias}).score,0,alias);
    assert.ok(assess({host:domain+".example",identity:alias}).reasons.some(r=>r.code==="brand"),alias);
  }
  assert.equal(assess({host:"www.bot.com.tw",identity:"臺灣銀行"}).score,0);
  assert.equal(assess({host:"www.cathay-cube.com.tw",identity:"國泰世華銀行"}).score,0);
  assert.equal(assess({host:"compare.example",identity:"中國信託與玉山銀行評比"}).score,0);
});
for(const [code,name,bad,normal] of pairs) {
  test("context pair: "+name,()=>{
    const opts={host:"sample.example",card:code==="parcelData"};
    const r=assess({...opts,text:bad});
    assert.ok(r.reasons.some(x=>x.code===code),JSON.stringify(r));
    assert.equal(r.level,"high",name);
    assert.notEqual(assess({...opts,text:normal}).level,"high",name);
    if(!opts.card) assert.equal(inspect({url:new URL("https://sample.example"),label:"查閱",context:bad}).level,"high");
  });
}
test("account restrictions require an identity conflict and action",()=>{
  const data={identity:"第一銀行",text:"帳戶遭停用，請重新登入。"};
  assert.equal(assess({...data,host:"unknown.example"}).level,"high");
  assert.equal(assess({...data,host:"www.firstbank.com.tw"}).score,0);
  assert.equal(assess({host:"unknown.example",identity:"第一銀行",text:"帳戶異常"}).score,35);
});
test("known institution education is contextual and never suppresses a 165 or sensitive alert",()=>{
  const demo={host:"www.esunbank.com",identity:"防範詐騙專區 - 玉山銀行",text:"請提高警覺。保證獲利，立即入金。"};
  assert.equal(assess(demo).score,0);
  for(const change of [{listed:true},{otp:true},{action:true},{host:"example.test"}])
    assert.equal(assess({...demo,...change}).level,"high");
  assert.notEqual(assess({host:"news.test",text:"穩賺不賠。另一則訊息請付款。"}).level,"high");
  assert.equal(assess({host:"news.test",text:"求職者在家兼職。請先儲值。"}).score,0);
});
test("v0.5 boundary refinements: gov.tw peer, co-branded press release, social link, hyphen lookalike and listed iframe",()=>{
  // Subordinate gov.tw agency domain is not flagged as brand impersonation
  assert.equal(assess({host:"www.sfb.gov.tw",identity:"金融監督管理委員會證期局"}).score,0);
  assert.ok(assess({host:"sfb-gov-tw.example",identity:"金融監督管理委員會"}).reasons.some(r=>r.code==="brand"));
  // Co-branded partnership headline without sensitive forms/actions does not trigger brand mismatch
  assert.equal(assess({
    host:"www.trendmicro.com",
    identity:"公私聯防，打詐進化！趨勢科技攜手內政部警政署刑事警察局啟動防詐守護戰"
  }).score,0);
  assert.ok(assess({
    host:"www.trendmicro.com",
    identity:"趨勢科技攜手內政部警政署刑事警察局",
    password:true
  }).reasons.some(r=>r.code==="brand"));
  // Official passive YouTube/FB channel link vs private LINE lure or phishing login prompt
  assert.equal(inspect({url:new URL("https://www.youtube.com/@NPA"),label:"警政署官方頻道"}).score,0);
  assert.equal(inspect({url:new URL("https://lin.ee/5AUvXJ7"),label:"聯繫客服",context:"【蝦皮購物】請加入官方 LINE 取消訂單"}).level,"review");
  assert.ok(inspect({url:new URL("https://www.facebook.com/fake"),label:"登入驗證",context:"【中國信託】帳戶凍結請立即登入"}).score>=50);
  // Sinopac overseas group domain
  assert.equal(assess({host:"www.sinopac.com.cn",identity:"永豐金控"}).score,0);
  // Hyphen-suffixed lookalike domain (Cofacts #eBnltJoBElZarx-VL59u: taishibnbank-tw.com)
  const taishin=inspect({
    url:new URL("https://taishibnbank-tw.com/help"),
    label:"https://taishibnbank-tw.com/help",
    context:"【台新銀行】帳戶異常，請點擊連結登入驗證帳戶"
  });
  assert.equal(taishin.level,"high");
  assert.ok(taishin.reasons.some(r=>r.code==="lookalike"));
  // Embedded 165-listed child iframe
  const framed=assess({host:"clean.example",listedFrame:"malicious-embed.test"});
  assert.equal(framed.score,100);
  assert.ok(framed.reasons.some(r=>r.code==="listedFrame"));
});
