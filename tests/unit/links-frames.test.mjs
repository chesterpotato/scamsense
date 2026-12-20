import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createEngine } from '../../extension/src/core/engine.js';
import { mergeFrameFields } from '../../extension/src/background/frames.js';
import { BLOCKLIST_FORMAT, domainPrefix } from '../../extension/src/background/blocklist.js';
import { openIndex } from '../../extension/src/background/offline-index.js';
import { MSG } from '../../extension/src/shared/protocol.js';
import { createHarness,jsonResponse,signalsFor } from '../fixtures/background/harness.mjs';
import { contentSender,pageSender,OPTIONS_PAGE } from '../fixtures/background/fake-chrome.mjs';

const load=f=>JSON.parse(readFileSync(new URL('../fixtures/'+f,import.meta.url)));
const cases=load('tw-reports.json').reportedLinks;
const top=contentSender(5,'https://example.org',{documentId:'root'});
const child=contentSender(5,'https://example.org',{frameId:3,documentId:'child'});
const options=pageSender(OPTIONS_PAGE);
const item=(host,label='',context='')=>({host,label,context,userinfo:false,decoy:false});
const check=(h,items,sender=top)=>h.send({type:MSG.LINK_CHECK,items},sender);
const harness=(args={})=>createHarness({engineFactory:createEngine,...args});

test('offline fixture: 6 list matches and 3 contextual alerts, no reputation request or tab warning',async()=>{
  const h=await harness();
  const {results}=await check(h,cases.map(c=>item(new URL(c.href).hostname,c.label,c.snippet)));
  assert.equal(results.length,9);
  assert.equal(results.filter(v=>v.listed).length,6);
  assert.ok(results.every(v=>v.level==='high'));
  assert.deepEqual(results.slice(-3).map(v=>v.score),[95,75,100]);
  assert.equal(h.backendCalls().length,0);
  assert.equal(h.tabUpdates.length,0);
  assert.equal(JSON.stringify(await h.storage.local.get(null)).includes(cases[0].snippet),false);
});

test('preview, child and manual messages are separated and bounded',async()=>{
  const h=await harness();
  for(const from of [child,options]) assert.equal((await check(h,[],from)).error,'forbidden');
  assert.equal((await h.send({type:MSG.FRAME_FIELDS},top)).error,'forbidden');
  assert.equal((await h.send({type:MSG.CHECK_URL,input:'example.org'},top)).error,'forbidden');
  for(const invalid of [null,[null],[item('x.org/secret')],[item('x.org','', 'a'.repeat(401))],Array(65).fill(item('x.org'))])
    assert.equal((await check(h,invalid)).error,'invalid_message');
  assert.equal(h.backendCalls().length,0);
});

test('a clear domain mismatch earns a yellow mark, while non-TLD dotted labels like e.Fingo do not',async()=>{
  const h=await harness();
  const {results}=await check(h,[
    item('efingo.bank','esunbank.com'),
    item('www.esunbank.com','e.Fingo'),
    item('nodejs.org','Node.js'),
    item('www.esunbank.com','玉山銀行'),
    item('www.youtube.com','內政部警政署'),
    item('www.sfb.gov.tw','金管會'),
  ]);
  assert.equal(results[0].score,45);
  assert.equal(results[0].level,'review');
  assert.equal(results[1].score,0);
  assert.equal(results[2].score,0);
  assert.ok(results.slice(1).every(r=>r.level==='low'));
});

test('local additions are names for comparison, not blanket trust',async()=>{
  const h=await harness();
  for (const [label,host] of [['104人力銀行','104.com.tw'],['1111人力銀行','1111.com.tw'],['台北捷運','metro.taipei'],['Pinkoi','pinkoi.com']]) {
    const {results:[a,b]}=await check(h,[item(host,label),item('example.org',label,'請登入驗證帳戶')]);
    assert.ok(!a.reasons.some(r=>r.code==='brand'));
    assert.ok(b.reasons.some(r=>r.code==='brand'));
  }
});

test('disabled protection, relaxed thresholds and the allowlist apply to previews',async()=>{
  const h=await harness({settings:{protectionEnabled:false}});
  assert.equal((await check(h,[item('example.org')])).enabled,false);
  const h2=await harness({settings:{sensitivity:'relaxed'}});
  const a=item('example.org','信用卡','國泰世華銀行 登入驗證帳戶');
  await h2.send({type:MSG.ALLOWLIST_ADD,input:'example.org'},options);
  assert.equal((await check(h2,[a])).results[0].score,0);
  assert.equal((await check(h2,[item('efingo.bank','esunbank.com')])).results[0].level,'low');
});

test('offline index verifies its checksum and matches exact hosts only',async()=>{
  const meta=JSON.parse(readFileSync(new URL('../../extension/data/165.json',import.meta.url)));
  const raw=readFileSync(new URL('../../extension/data/165.bin',import.meta.url));
  const has=await openIndex(raw,meta),host=new URL(cases[0].href).hostname;
  assert.equal(await has(host),true);
  assert.equal(await has('different.'+host),false);
  raw[0]^=1;
  await assert.rejects(openIndex(raw,meta),/integrity/);
});

test('synced blocklist and offline 165 index work in union, and reset restores offline-only',async()=>{
  const bytes=Buffer.alloc(4);
  bytes.writeUInt32BE(await domainPrefix('example.org',crypto.subtle));
  const payload={version:'test',updated_at:'2026-12-18T00:00:00Z',format:BLOCKLIST_FORMAT,count:1,window_months:12,sources:[],prefixes:bytes.toString('base64')};
  const h=await harness({routes:{'/api/v1/blocklist':()=>jsonResponse(payload)}});
  const inputs=[item(new URL(cases[0].href).hostname),item('example.org')];
  const hits=async()=> (await check(h,inputs)).results.map(v=>v.listed);
  assert.deepEqual(await hits(),[true,false]);
  await h.send({type:MSG.SYNC_BLOCKLIST},options);
  assert.deepEqual(await hits(),[true,true]);
  const statusAfterSync=await h.send({type:MSG.GET_STATUS},options);
  assert.equal(statusAfterSync.blocklist.count,1);
  assert.ok(statusAfterSync.offlineIndex?.count>100000);
  h.routes['/api/v1/blocklist']=()=>jsonResponse({}, {status:500});
  await h.send({type:MSG.SYNC_BLOCKLIST},options);
  assert.deepEqual(await hits(),[true,true]);
  await h.send({type:MSG.RESET_BLOCKLIST},options);
  assert.deepEqual(await hits(),[true,false]);
});

test('only flags from direct children of the correct parent document enter the engine',async()=>{
  const called=[];
  const mock={webNavigation:{getAllFrames:async()=>[{frameId:0,documentId:'root'},
    {url:'https://example.net',frameId:3,parentFrameId:0,documentId:'child'},
    {url:'https://example.net',frameId:4,parentFrameId:3,documentId:'nested'}]},
    tabs:{sendMessage:async (id,msg,target)=>{called.push(target.documentId);return {card:true,otp:true,password:'true',value:'never-copy',text:'ignore'};}}};
  const input=signalsFor();input.iframes.count=2;
  await mergeFrameFields(mock,{...top,documentId:'old'},input);
  assert.equal(called.length,0);
  await mergeFrameFields(mock,top,input);
  assert.deepEqual(called,['child']);
  assert.deepEqual(input.inputs.slice(1).map(x=>x.autocomplete),['cc-number','one-time-code']);
  assert.ok(!JSON.stringify(input).includes('never-copy'));
});
test('two fast-path events cannot open duplicate warning pages',async()=>{
  const h=await harness({settings:{backendEnabled:false}});
  const url=cases[0].href;
  await h.background.onBeforeNavigate({frameId:0,tabId:7,url});
  await h.background.onCommitted({frameId:0,tabId:7,url});
  assert.equal(h.tabUpdates.length,1);
});
const real=await harness();
const engine=(await real.background.ready()).engine;
for(const [id,title,risk,control] of load('tw-pairs.json')){
  test('台灣配對 '+title,()=>{
    const inputs=id==='parcelData'?[{type:'text',form:-1,autocomplete:'cc-number',visible:true}]:[];
    const analyse=text=>engine.analyze({url:'https://example.org/',signals:{v:1,text,inputs}});
    assert.equal(analyse(risk).level,'high');
    assert.ok(analyse(control).score<40);
    assert.ok(!analyse('防詐宣導，請勿相信以下通知。'+risk).findings.some(f=>f.id==='taiwan_action'));
  });
}
