"""Build an offline exact-host index. Never resolve or visit listed hosts."""
import argparse
import csv
import hashlib
import io
import json
import re
from collections import Counter
from pathlib import Path
from urllib.request import urlopen
from urllib.parse import urlsplit

SOURCE = "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/42A430A9-AAF6-41C5-A27E-DDEA5BE3435E/download"
OUT = Path(__file__).resolve().parents[1] / "extension" / "data"


def normalize(value):
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        if parsed.username is not None or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            return None
        host = (parsed.hostname or "").rstrip(".").encode("idna").decode().lower()
    except (ValueError, UnicodeError):
        return None
    if len(host) > 253 or "." not in host:
        return None
    if all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")):
        return host


def compile_index(raw):
    rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    months = Counter()
    hosts = set()
    skipped = 0
    for row in rows:
        month = row["民國年月"].strip()
        host = normalize(row["網域"].strip())
        if not host or not re.fullmatch(r"\d{3}(0[1-9]|1[0-2])", month):
            skipped += 1
            continue
        months[month] += 1
        hosts.add(host)
    if len(hosts) < 200 or skipped > sum(months.values()) / 10:
        raise ValueError("Unexpected dataset size or format. Check the input CSV.")
    hashes = sorted(hashlib.sha256(h.encode()).digest()[:16] for h in hosts)
    payload = b"".join(hashes)
    meta = dict(source="https://data.gov.tw/dataset/176455", publisher="內政部警政署",
                license="政府資料開放授權條款第1版", latestMonth=max(months),
                rows=sum(months.values()) + skipped, rejected=skipped, count=len(hosts),
                csvSHA256=hashlib.sha256(raw).hexdigest(), indexSHA256=hashlib.sha256(payload).hexdigest())
    return meta, payload


def build(raw):
    meta, payload = compile_index(raw)
    OUT.mkdir(exist_ok=True, parents=True)
    (OUT / "165.bin").write_bytes(payload)
    (OUT / "165.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(meta)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, nargs="?", help="existing government CSV (default: download)")
    args = parser.parse_args()
    if args.csv:
        build(args.csv.read_bytes())
    else:
        with urlopen(SOURCE, timeout=45) as response:
            build(response.read())
