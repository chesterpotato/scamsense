"""Check 165 membership and month holdout with no network. Emit only aggregate data."""
from build_165 import normalize, OUT
from pathlib import Path
import argparse
import csv
import hashlib
import json
import subprocess

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output",default="docs/field-03/holdout.json")
args=parser.parse_args()

base=OUT.parents[1]
source=base / ".local" / "165.csv"
meta=json.loads((OUT/"165.json").read_bytes())
if hashlib.sha256(source.read_bytes()).hexdigest()!=meta["csvSHA256"]:
    raise ValueError("CSV snapshot mismatch")
first={}
with source.open(encoding="utf-8-sig") as f:
    for row in csv.DictReader(f):
        host=normalize(row["網域"].strip())
        month=row["民國年月"].strip()
        if host:
            first[host]=min(first.get(host,month),month)
if len(first)!=meta["count"]:
    raise ValueError("Domain count mismatch")
subprocess.run(["node","tools/list-holdout.cjs",args.output],cwd=base,input=json.dumps(first),text=True,check=True)
