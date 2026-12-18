#!/usr/bin/env python3
"""Build extension/data/confusables.json from Unicode's confusables.txt.

Keeps single-code-point, non-ASCII sources whose (lower-cased) prototype is a
single ASCII letter or digit. These are the characters an attacker can put in
an internationalised domain name so that it *looks* like an ASCII brand name
(e.g. Cyrillic "а" U+0430 looks like Latin "a").

Usage:
    curl -sSO https://www.unicode.org/Public/security/latest/confusables.txt
    python3 scripts/build_confusables.py confusables.txt extension/data/confusables.json
"""
import json
import sys
import unicodedata

ASCII_ALNUM = set("abcdefghijklmnopqrstuvwxyz0123456789")

# ASCII look-alikes and multi-letter tricks used by typosquatters. Applied by
# the skeleton function before comparing a label with a brand label.
ASCII_SEQUENCES = {"rn": "m", "vv": "w", "0": "o", "1": "l"}


def main(src: str, dst: str) -> None:
    direct: dict[str, str] = {}
    date = ""
    with open(src, encoding="utf-8-sig") as fh:
        for line in fh:
            if line.startswith("# Date:"):
                date = line[len("# Date:"):].strip()
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = [p.strip() for p in line.split(";")]
            if len(parts) < 2:
                continue
            source_cps = parts[0].split()
            target_cps = parts[1].split()
            if len(source_cps) != 1 or len(target_cps) != 1:
                continue
            source = chr(int(source_cps[0], 16))
            target = chr(int(target_cps[0], 16)).lower()
            if source.isascii() or target not in ASCII_ALNUM:
                continue
            # Skip characters that NFKC already folds to ASCII: the browser
            # does that itself (UTS #46) before we ever see the hostname.
            if unicodedata.normalize("NFKC", source).isascii():
                continue
            direct[source] = target
    # Domain names are lower-cased (UTS #46). A capital letter's own entry
    # must not override the entry of its lower-case form (e.g. Greek capital
    # NU looks like "N" but small nu looks like "v"), so lower-case forms of
    # capitals are only added where no direct entry exists.
    mapping: dict[str, str] = {}
    for ch, target in direct.items():
        if ch == ch.lower():
            mapping[ch] = target
    for ch, target in direct.items():
        low = ch.lower()
        if len(low) == 1 and not low.isascii() and low not in mapping:
            mapping[low] = target
    out = {
        "source": "https://www.unicode.org/Public/security/latest/confusables.txt",
        "sourceDate": date,
        "license": "Unicode License v3 (https://www.unicode.org/license.txt)",
        "asciiSequences": ASCII_SEQUENCES,
        "map": dict(sorted(mapping.items(), key=lambda kv: ord(kv[0]))),
    }
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=0, sort_keys=False)
        fh.write("\n")
    print(f"wrote {len(mapping)} confusable characters to {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
