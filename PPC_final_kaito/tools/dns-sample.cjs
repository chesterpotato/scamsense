// No network. Use the packaged index and the same link rules as the extension.
const fs=require("node:fs");
const {createHash}=require("node:crypto");
const {getDomain}=require("../extension/vendor/tldts.js");
const {openIndex}=require("../extension/index.js");
const {inspect}=require("../extension/link-risk.js");
const meta=require("../extension/data/165.json");
const version=require("../extension/manifest.json").version;
const group=h=>getDomain(h,{allowPrivateDomains:true})||h;
const hash=h=>createHash("sha256").update("scamsense-v04-dns/"+h).digest("hex");

async function sample(first){
  const entries=Object.entries(first);
  if(!/^0\.[45]\.0$/.test(version) || entries.length!==meta.count) throw Error("Expected v0.4.0+ study inputs");
  const old=new Set(entries.filter(([,m])=>m<meta.latestMonth).map(([h])=>group(h)));
  const fresh=entries.filter(([h,m])=>m===meta.latestMonth&&!old.has(group(h))).map(([h])=>h);
  const selected=new Map();
  for(const host of fresh.sort((a,b)=>hash(a).localeCompare(hash(b)))){
    const key=group(host);
    if(!selected.has(key)) selected.set(key,host);
  }
  const publicHosts=[...new Set(require("../docs/field-03/public.json")
    .filter(r=>!r.error).map(r=>new URL(r.final).hostname))].sort();
  const contains=await openIndex(fs.readFileSync("extension/data/165.bin"),meta);
  const rows=[];
  for(const [cohort,hosts] of [["165",[...selected.values()].slice(0,200)],["public",publicHosts]]){
    for(const host of hosts){
      const url=new URL("https://"+host+"/");
      const listed=await contains(host);
      const score=inspect({url,label:host,listed}).score;
      const noList=inspect({url,label:host,listed:false}).score;
      rows.push({host,cohort,score,noList,id:hash(host).slice(0,20)});
    }
  }
  if(rows.length!==288 || new Set(rows.map(r=>r.id)).size!==288) throw Error("Sample size changed");
  return {version,month:meta.latestMonth,sha256:meta.csvSHA256,eligible:fresh.length,groups:selected.size,rows};
}
sample(JSON.parse(fs.readFileSync(0,"utf8"))).then(data=>process.stdout.write(JSON.stringify(data)));
