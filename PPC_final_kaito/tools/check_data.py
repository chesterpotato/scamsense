"""Check a fixed sample against the actual JS engine. No network requests."""
import csv
import hashlib
import itertools
import json
import subprocess
from pathlib import Path
from build_165 import normalize, OUT

root = OUT.parents[1]
source = root / ".local" / "165.csv"
ranking = root / ".local" / "tranco-5635N.csv"
meta = json.loads((OUT / "165.json").read_text(encoding="utf-8"))
if hashlib.sha256(source.read_bytes()).hexdigest() != meta["csvSHA256"]:
    raise ValueError("165.csv and the bundled index must use the same snapshot")
if hashlib.sha256(ranking.read_bytes()).hexdigest() != "cd9e6e8069e1a181c9a7c93e03736a27811936ee896930d0d53afcb3bff9a394":
    raise ValueError("Expected the unmodified Tranco 5635N CSV")
with source.open(encoding="utf-8-sig") as file:
    known = {normalize(row["網域"].strip()) for row in csv.DictReader(file)} - {None}
if len(known) != meta["count"]:
    raise ValueError("165 host count differs from metadata")
# Hash ordering gives a deterministic, order-independent sample.
sample = sorted(known, key=lambda host: hashlib.sha256(("scamsense-v1/" + host).encode()).digest())[:200]
with ranking.open(encoding="utf-8-sig") as file:
    popular = [normalize(row[1]) for row in itertools.islice(csv.reader(file), 1000)]
if len(set(popular)) != 1000 or None in popular:
    raise ValueError("Check Tranco input")
run = subprocess.run(["node", "tools/check_data.cjs"], cwd=root, check=True, capture_output=True,
                     input=json.dumps({"known": sample, "popular": popular}), text=True, encoding="utf-8")
print(run.stdout.strip())
