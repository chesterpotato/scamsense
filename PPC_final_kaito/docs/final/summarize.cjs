// Run with node docs/final/summarize.cjs at the project root.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto')
const base=path.resolve(process.argv[2]||path.join(__dirname,'../..'))
const data=file=>JSON.parse(fs.readFileSync(path.join(base,file),'utf8').replace(/^\uFEFF/,''))
const rows=fs.readFileSync(path.join(__dirname,'evidence/first.jsonl'),'utf8').trim().split(/\r?\n/).map(JSON.parse)
const old=data('docs/field-03/public.json').filter(x=>!x.error), mid=data('docs/v04/public.json').filter(x=>!x.error)
const now=rows.filter(r=>!r.error), common=new Set(now.map(r=>r.url))
assert.deepEqual([...new Set(rows.map(r=>r.url))].sort(),old.map(x=>x.url).sort())
assert.equal(rows.length,old.length)
const ext=path.join(base,'extension'),hash=crypto.createHash('sha256')
function walk(dir){return fs.readdirSync(dir,{withFileTypes:true}).flatMap(e=>{const p=path.join(dir,e.name);return e.isDirectory()?walk(p):[p]})}
for(const f of walk(ext).sort()){hash.update(path.relative(ext,f).replaceAll('\\','/')+'\0');hash.update(fs.readFileSync(f))}
const stamp=hash.digest('hex')
assert(rows.every(x=>x.stamp===stamp))
const sum=(rs,key)=>rs.reduce((t,r)=>t+r.links[key],0)
const calc=rs=>({n:rs.length,hosts:new Set(rs.map(r=>new URL(r.url).hostname)).size,red:rs.filter(r=>r.score>=70).length,review:rs.filter(r=>r.score>=35&&r.score<70).length,links:sum(rs,'total'),redLinks:sum(rs,'high'),reviewLinks:sum(rs,'review')})
const paired=[old,mid,now].map(rs=>calc(rs.filter(x=>common.has(x.url))))
assert(paired.every(r=>r.n===common.size))
const byCategory=Object.fromEntries([...new Set(now.map(r=>r.category))].map(c=>[c,calc(now.filter(r=>r.category===c))]))
const out={stamp,chrome:now[0].chrome,attempted:rows.length,errors:rows.filter(r=>r.error).map(r=>[r.url,r.error]),full:[old,mid,now].map(calc),paired,byCategory}
console.log(JSON.stringify(out,null,2))