"""Paired A-record study: two fixed DoH resolvers, no requests to sampled sites."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import time

import requests

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "docs" / "v04" / "dns.json"
RESOLVERS = ("https://cloudflare-dns.com/dns-query", "https://security.cloudflare-dns.com/dns-query")
CONTROLS = {"example.com": ("public", "public"), "malware.testcategory.com": ("public", "zero")}
def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def samples():
    from build_165 import normalize, OUT
    source = ROOT / ".local" / "165.csv"
    meta = json.loads((OUT / "165.json").read_bytes())
    if hashlib.sha256(source.read_bytes()).hexdigest() != meta["csvSHA256"]:
        raise ValueError("Incorrect 165 snapshot")
    first = {}
    with source.open(encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            host = normalize(row["網域"].strip())
            m = row["民國年月"].strip()
            if host:
                first[host] = min(first.get(host,m),m)
    p = subprocess.run(["node","tools/dns-sample.cjs"],cwd=ROOT,input=json.dumps(first),
                       text=True,encoding="utf-8",capture_output=True,check=True)
    return json.loads(p.stdout)


def classify(reply, expected):
    questions = reply.get("Question", [])
    if (len(questions) != 1 or questions[0]["name"].lower().rstrip(".") != expected
            or questions[0]["type"] != 1 or reply.get("TC")):
        return "invalid"
    code = reply.get("Status")
    if code == 3:
        return "nxdomain"
    if code != 0:
        return "rcode_" + str(code)
    records = [ipaddress.IPv4Address(a["data"]) for a in reply.get("Answer", []) if a["type"] == 1]
    if not records:
        return "no_a"
    if all(int(addr) == 0 for addr in records):
        return "zero"
    if all(addr.is_global and not addr.is_multicast for addr in records):
        return "public"
    return "other"


def query(session, endpoint, host):
    try:
        with session.get(endpoint,params={"name":host,"type":"A"},
                         headers={"Accept":"application/dns-json"},allow_redirects=False,timeout=(4,7)) as r:
            if r.status_code != 200:
                return "http_" + str(r.status_code)
            return classify(r.json(),host)
    except requests.Timeout:
        return "timeout"
    except requests.RequestException:
        return "transport_error"
    except (ValueError, TypeError, KeyError, AttributeError):
        return "invalid"


def outcome(standard,families):
    if standard == "public":
        if families == "zero":
            return "filtered"
        if families == "public":
            return "both_public"
    if standard in {"nxdomain","no_a"} and families in {"nxdomain","no_a"}:
        return "both_no_a"
    if standard in {"nxdomain","no_a"} and families == "zero":
        return "zero_without_baseline"
    if any(s not in {"public","zero","other","nxdomain","no_a"} for s in (standard,families)):
        return "error"
    return "other"


def summary(rows):
    result = {}
    for group in ("165","public"):
        part = [r for r in rows if r["cohort"]==group]
        counts = Counter(r["outcome"] for r in part)
        result[group] = dict(n=len(part),decisive=counts["both_public"]+counts["filtered"],
            counts=dict(counts),standard=dict(Counter(r["standard"] for r in part)),
            families=dict(Counter(r["families"] for r in part)),
            listedWarnings=sum(r["score"]>=70 for r in part),
            noListWarnings=sum(r["noList"]>=70 for r in part))
    return result


def run(path):
    if path.exists():
        raise FileExistsError("Choose a fresh --output path to preserve the earlier run")
    data = samples()
    samples_in = data.pop("rows")
    samples_in.sort(key=lambda r:r["id"])
    data.update(start=now(),resolvers=RESOLVERS,queryType="A",controls=[],rows=[],complete=False)
    path.parent.mkdir(parents=True,exist_ok=True)
    def checkpoint():
        data["end"] = now()
        data["summary"] = summary(data["rows"])
        temp=path.with_suffix(".partial")
        temp.write_text(json.dumps(data,indent=2)+"\n",encoding="utf-8")
        os.replace(temp,path)
    with ThreadPoolExecutor(2) as pool, requests.Session() as left, requests.Session() as right:
        def pair(host):
            tic=time.monotonic()
            futures=[pool.submit(query,s,e,host) for s,e in zip([left,right],RESOLVERS)]
            result=tuple(f.result() for f in futures)
            time.sleep(max(0,0.38-(time.monotonic()-tic)))
            if "http_429" in result:
                raise RuntimeError("Resolver rate limited. Stopped.")
            return result
        def controls():
            for host,expected in CONTROLS.items():
                answer=pair(host)
                data["controls"].append(dict(time=now(),name=host,answer=answer))
                if answer!=expected:
                    raise RuntimeError("Resolver control failed: "+host+" "+str(answer))
        try:
            controls()
            for i,row in enumerate(samples_in,1):
                host=row.pop("host")
                a,b=pair(host)
                data["rows"].append(dict(**row,standard=a,families=b,outcome=outcome(a,b),time=now()))
                if i%25==0:
                    checkpoint()
                    print(i,"pairs processed",flush=True)
            controls()
            data["complete"]=True
        finally:
            checkpoint()
    print(data["summary"])


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=DEFAULT)
    run(parser.parse_args().output)
