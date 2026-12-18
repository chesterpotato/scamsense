"""Offline 165 recheck against historical DNS sample IDs. No DNS queries."""
from pathlib import Path
import sys, hashlib, json, subprocess, csv
base=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[2]
sys.path.insert(0,str(base/'tools'))
from build_165 import normalize
raw=base/'.local/165.csv'
dns=json.loads((base/'docs/v04/dns.json').read_bytes())
assert hashlib.sha256(raw.read_bytes()).hexdigest()==dns['sha256']
first={}
with raw.open(encoding='utf-8-sig') as f:
    for row in csv.DictReader(f):
        h=normalize(row['網域'].strip())
        m=row['民國年月'].strip()
        if h:first[h]=min(m,first.get(h,m))
new=json.loads(subprocess.check_output(['node','tools/dns-sample.cjs'],input=json.dumps(first).encode(),cwd=base))
assert {r['id'] for r in new['rows']}=={r['id'] for r in dns['rows']}
out={'version':new['version'],'source':new['sha256'],'sameIds':True}
for group in ('165','public'):
    rows=[r for r in new['rows'] if r['cohort']==group]
    out[group]=dict(n=len(rows),alerts=sum(r['score']>=70 for r in rows),withoutList=sum(r['noList']>=70 for r in rows))
print(json.dumps(out,indent=2))