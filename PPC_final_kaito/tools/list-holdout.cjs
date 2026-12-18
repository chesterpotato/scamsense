const {openIndex}=require("../extension/index.js");
const {inspect}=require("../extension/link-risk.js");
const {getDomain}=require("../extension/vendor/tldts.js");
const fs=require("node:fs"), path=require("node:path");
const meta=require("../extension/data/165.json");
const group=h=>getDomain(h,{allowPrivateDomains:true})||h;
async function main(){
  const target=process.argv[2]||"docs/field-03/holdout.json";
  const hosts=Object.entries(JSON.parse(fs.readFileSync(0,"utf8")));
  const prev=new Set(hosts.filter(([,m])=>m<meta.latestMonth).map(([h])=>group(h)));
  const contains=await openIndex(fs.readFileSync("extension/data/165.bin"),meta);
  let indexed=0,warnings=0,holdout=0,unknownWarnings=0,unknownReview=0;
  const unique=new Set();
  for(let i=0;i<hosts.length;i+=64) {
    await Promise.all(hosts.slice(i,i+64).map(async ([host,m])=>{
      const listed=await contains(host);
      const url=new URL("https://"+host+"/");
      if(listed) indexed++;
      if(inspect({url,label:host,listed}).level==="high") warnings++;
      if(m===meta.latestMonth && !prev.has(group(host))){
        holdout++;
        unique.add(group(host));
        const level=inspect({url,label:host,listed:false}).level;
        if(level==="high") unknownWarnings++;
        else if(level==="review") unknownReview++;
      }
    }));
  }
  const data={sourceSHA256:meta.csvSHA256,latestMonth:meta.latestMonth,
    n:hosts.length,indexed,warnings,holdout,holdoutGroups:unique.size,unknownWarnings,unknownReview};
  fs.mkdirSync(path.dirname(target),{recursive:true});
  fs.writeFileSync(target,JSON.stringify(data,null,2)+"\n");
  console.log(data);
}
main().catch(e=>{console.error(e);process.exitCode=1;});
