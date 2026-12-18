// Deterministic feature-level ablation. No DNS or external traffic.
const fs = require("node:fs");
const path = require("node:path");
const {assess} = require("../extension/engine.js");
const {openIndex} = require("../extension/index.js");
const meta = require("../extension/data/165.json");
const root = path.resolve(__dirname, "..");

async function evaluate() {
  const cases = JSON.parse(fs.readFileSync(process.argv[2] || path.join(root, "tests/scenarios.json"),"utf8"));
  if (!Array.isArray(cases) || !cases.length || new Set(cases.map(c=>c.id)).size !== cases.length)
    throw Error("Expected unique cases");
  const contains = await openIndex(fs.readFileSync(path.join(root,"extension/data/165.bin")),meta);
  const rows = [];
  for (const {id, risk, host, identity, text, password, card, otp, ageDays} of cases) {
    if (typeof risk !== "boolean" || !id || typeof host !== "string") throw Error("Invalid case");
    const listed = await contains(host);
    const tiers = [
      {host,listed},
      {host,listed,identity},
      {host,listed,identity,text},
      {host,listed,identity,text,password,card,otp},
      {host,listed,identity,text,password,card,otp,ageDays}
    ];
    const results = tiers.map(data => assess(data));
    rows.push({id,risk,listed,scores:results.map(r=>r.score),
      reasons:results.at(-1).reasons.map(r=>r.code)});
  }
  const names = ["165", "+ brand", "+ text", "+ forms", "+ simulated age"];
  const summary = names.map((name,i) => {
    const missed = [], falseAlerts = [];
    let tp=0, tn=0;
    for (const row of rows) {
      const predicted = row.scores[i] >= 70;
      if (row.risk && predicted) tp++;
      else if (row.risk) missed.push(row.id);
      else if (predicted) falseAlerts.push(row.id);
      else tn++;
    }
    const fp=falseAlerts.length, fn=missed.length;
    const ratio=(n,d)=>d ? +(n/d).toFixed(4) : null;
    return {name,tp,fp,tn,fn,recall:ratio(tp,tp+fn),falsePositiveRate:ratio(fp,fp+tn),
      precision:ratio(tp,tp+fp),f1:ratio(2*tp,2*tp+fp+fn),missed,falseAlerts};
  });
  console.table(summary.map(({missed,falseAlerts,...stats})=>stats));
  console.log("Last tier misses:",summary.at(-1).missed, "False alerts:",summary.at(-1).falseAlerts);
  const report = {description:"Offline feature inputs. Ages simulated. Not a live product benchmark.",
    indexSHA256:meta.indexSHA256,threshold:70,summary,rows};
  if (process.argv[3]) fs.writeFileSync(process.argv[3],JSON.stringify(report,null,2)+"\n");
}
evaluate().catch(e=>{console.error(e);process.exitCode=1;});
