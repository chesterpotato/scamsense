"""Static, offline PhreshPhish assessment. No HTTP, scripting or rendering of archived HTML."""
import argparse
from collections import Counter
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit
from zipfile import ZipFile
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
IGNORE = set("script style noscript select textarea svg template".split())
VOID = set("area base br col embed hr img input link meta param source track wbr".split())

class Extractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []
        self.title, self.text = [], []
        self.size = self.count = 0
        self.password = self.card = self.otp = False

    def handle_starttag(self, name, attrs):
        a = dict(attrs)
        hidden = bool(self.stack and self.stack[-1][1]) or name in IGNORE or "hidden" in a or (
            "contenteditable" in a and a.get("contenteditable") != "false") or a.get("role") == "textbox" or bool(
            re.search(r"(?:display\s*:\s*none|visibility\s*:\s*hidden)", a.get("style") or "", re.I))
        identity = name in ("title","h1") or a.get("role") == "banner" or bool(self.stack and self.stack[-1][2])
        if name not in VOID:
            self.stack.append((name, hidden, identity))
        if name != "input" or hidden:
            return
        kind = (a.get("type") or "").lower()
        if kind == "hidden":
            return
        auto = (a.get("autocomplete") or "").lower().split()
        self.password |= kind == "password"
        self.otp |= "one-time-code" in auto
        self.card |= bool({"cc-number","cc-csc"}.intersection(auto) or
                         re.search(r"card.?number|信用卡號|^cc[-_]?num$|^cv[vn]2?$|^csc$",a.get("name") or "",re.I))

    def handle_endtag(self, name):
        if name in VOID:
            return
        for i in range(len(self.stack)-1, -1, -1):
            if self.stack[i][0] == name:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if not self.stack or self.stack[-1][1]:
            return
        if self.stack[-1][0] == "title":
            self.title.append(data[:512])
            return
        if self.count >= 2500 or self.size >= 32000:
            return
        self.count += 1
        text = data[:32000-self.size].strip()
        if text:
            self.text.append(text)
            self.size += len(text)
            if self.stack[-1][2]:
                self.title.append(text)

def run(file):
    with ZipFile(ROOT / "ScamSense-extension-v0.3.0.zip") as archive:
        assert all(archive.read(n) == (ROOT / "extension" / n).read_bytes() for n in archive.namelist())
    source = pq.ParquetFile(file)
    errors = Counter()
    with file.open("rb") as f:
        checksum = hashlib.file_digest(f, "sha256").hexdigest()
    print(checksum,source.metadata.num_rows,flush=True)
    proc = subprocess.Popen(["node","tools/archive-score.cjs"], cwd=ROOT, stdin=subprocess.PIPE,
                            text=True, encoding="utf-8")
    with proc.stdin:
        for batch in source.iter_batches(batch_size=32,columns=["sha256","url","label","lang","date","html"]):
            for row in batch.to_pylist():
                try:
                    url = urlsplit(row["url"])
                    if url.scheme not in ("http","https") or not url.hostname or row["label"] not in ("benign","phish"):
                        raise ValueError("metadata")
                    p = Extractor()
                    p.feed(row["html"])
                    p.close()
                    info = dict(key=row["sha256"],lang=row["lang"],date=str(row["date"]),label=row["label"],
                                host=url.hostname.encode("idna").decode(),identity=" ".join(p.title)[:32000],
                                text=" ".join(p.text),password=p.password,otp=p.otp,card=p.card)
                except (TypeError,ValueError,AssertionError,UnicodeError,AttributeError) as err:
                    errors[type(err).__name__] += 1
                    continue
                proc.stdin.write(json.dumps(info)+"\n")
        proc.stdin.write(json.dumps(dict(end=True,sourceSHA256=checksum,sourceRows=source.metadata.num_rows,errors=errors))+"\n")
    if proc.wait():
        raise RuntimeError("Scoring failed")

if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("file", type=Path)
    run(args.parse_args().file)
