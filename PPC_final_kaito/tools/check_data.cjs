const fs = require("node:fs");
const {openIndex} = require("../extension/index.js");
const {assess} = require("../extension/engine.js");
const meta = require("../extension/data/165.json");

async function main() {
  const contains = await openIndex(fs.readFileSync("extension/data/165.bin"), meta);
  const sets = JSON.parse(fs.readFileSync(0, "utf8"));
  for (const [name, hosts] of Object.entries(sets)) {
    let matches = 0, warnings = 0;
    for (const host of hosts) {
      const listed = await contains(host);
      if (listed) matches++;
      if (assess({host,listed}).level === "high") warnings++;
    }
    console.log(JSON.stringify({name, rows:hosts.length, matches, warnings}));
    if (name === "known" && matches !== hosts.length) process.exitCode = 1;
  }
}
main().catch(e => {console.error(e); process.exitCode = 1;});
