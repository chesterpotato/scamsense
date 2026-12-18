// Reads extracted features on stdin. Only publishes counts and non-reversible row identifiers.
const fs=require("node:fs"), readline=require("node:readline");
const {assess}=require("../extension/engine.js");
const {openIndex}=require("../extension/index.js");
const meta=require("../extension/data/165.json");
const hash=s=>require("node:crypto").createHash("sha256").update(s).digest("hex").slice(0,20);
async function main(){
  const contains=await openIndex(fs.readFileSync("extension/data/165.bin"),meta);
  const rows=[];
  let info;
  for await (const line of readline.createInterface({input:process.stdin})) {
    const item=JSON.parse(line);
    if(item.end){info=item;continue;}
    const listed=await contains(item.host);
    const result=assess({...item,listed});
    rows.push({id:hash(String(item.key)),hostId:hash(item.host),label:item.label,lang:item.lang,date:item.date,
      informative:!!(item.text.trim()||item.password||item.otp||item.card),listed,score:result.score,
      reasons:result.reasons.map(r=>r.code)});
  }
  if (!info || rows.length+Object.values(info.errors).reduce((s,n)=>s+n,0)!==info.sourceRows) throw Error("Incomplete run");
  function summarize(part) {
    return {rows:part.length,hosts:new Set(part.map(r=>r.hostId)).size,
      listed:part.filter(r=>r.listed).length, review:part.filter(r=>r.score>=35&&r.score<70).length,
      high:part.filter(r=>r.score>=70).length, max:Math.max(0,...part.map(r=>r.score)),
      password:part.filter(r=>r.reasons.includes("password")).length};
  }
  const summary={};
  for (const label of ["phish","benign"]) {
    const sample=rows.filter(r=>r.label===label);
    summary[label]=summarize(sample);
    summary[label+"Content"]=summarize(sample.filter(r=>r.informative));
    summary[label+"ZH"]=summarize(sample.filter(r=>r.lang==="zh"));
  }
  console.log(info,summary);
  fs.mkdirSync("docs/field-03",{recursive:true});
  fs.writeFileSync("docs/field-03/archive.json",JSON.stringify({info,summary,rows})+"\n");
}
main().catch(e=>{console.error(e);process.exitCode=1;});
