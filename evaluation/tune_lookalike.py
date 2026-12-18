#!/usr/bin/env python3
"""Offline tuning helper for the URL look-alike rules (design spec §3.1, §4.1).

A standard-library-only Python port of the REGISTRABLE-DOMAIN part of
``extension/src/core/brand-index.js`` (``findLookalikes`` without the homoglyph
and subdomain tests, which need the confusables skeleton and full host names),
plus the public-suffix lookup of ``extension/src/core/psl.js``. The JavaScript
engine is the reference: ``tests/unit/eval-lookalike-parity.test.mjs`` compares
this port with ``engine.brandIndex.findLookalikes`` on a committed fixture.

Commands::

    python3 -I evaluation/tune_lookalike.py stopwords [--words FILE] [--tranco-raw CSV] [--write]
        Regenerates the ``lookalikeStopWords`` candidates of extension/data/brands.json
        (dictionary words + Tranco ranks 1,001-100,000) and prints the difference
        with the committed list. ``--write`` replaces the list in brands.json and
        keeps the rest of the file byte for byte; it refuses to run when the
        regenerated list is empty.
    python3 -I evaluation/tune_lookalike.py stats
        Look-alike hit statistics on the 165 lists, Tranco 1,001-100,000 (the
        tuning range) and the untouched Tranco top 1,000.
    python3 -I evaluation/tune_lookalike.py dump [--input FILE]
        JSON object {domain: [match, ...]} for registrable domains read from FILE
        or stdin (one per line); used by the parity test.

Inputs: the bundled PSL (extension/data/public_suffix_list.dat), brands.json and
the normalised dataset CSVs in evaluation/data/datasets/. Scam domains are only
handled as strings.

Semantics follow the JavaScript engine, not the earlier exploratory scripts:
an equal hyphenated label is only a TLD-swap candidate, the hyphen-free
comparison applies the length guards to the compared strings, platform domains
skip the registrable-domain tests, and official labels that are generic tokens
are never typo targets.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "extension" / "data"
BRANDS_PATH = DATA_DIR / "brands.json"
PSL_PATH = DATA_DIR / "public_suffix_list.dat"
DATASETS_DIR = ROOT / "evaluation" / "data" / "datasets"
RAW_TRANCO_PATH = ROOT / "evaluation" / "data" / "raw" / "tranco_N4J7W_top1m.csv"
DEFAULT_WORDS = Path("/usr/share/dict/words")

# Mirrors DEFAULT_CONFIG.lookalike and the look-alike rule points of
# extension/src/core/config.js (the parity test fails if they drift apart).
GUARDS = {
    "homoglyphMinLength": 4,
    "typoDistance1MinLength": 5,
    "typoDistance2MinLength": 10,
    "tldSwapMinLength": 5,
    "tokenMinLength": 5,
    "wholePartTokenLength": 4,
    "comboTypoMinLength": 6,
}
POINTS = {
    "lookalike_homoglyph": 55,
    "lookalike_typo": 45,
    "lookalike_combo": 35,
    "lookalike_subdomain": 35,
    "lookalike_combo_typo": 30,
    "lookalike_tld_swap": 30,
}
LOOKALIKE_TYPES = [
    "lookalike_homoglyph",
    "lookalike_typo",
    "lookalike_combo",
    "lookalike_subdomain",
    "lookalike_combo_typo",
    "lookalike_tld_swap",
]

BRAND_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
TOKEN = re.compile(r"^[a-z0-9][a-z0-9-]*$")
HOSTNAME = re.compile(r"^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$")
PART_SEPARATORS = re.compile(r"[-0-9]+")
MAX_LIST_ITEMS = 20_000
# Characters a host label can contain after cleanHostname(): DL-1 neighbourhoods
# over this alphabet are exact.
LABEL_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-_"
DICTIONARY_WORD = re.compile(r"[A-Za-z]{4,}")
TRANCO_ENTRY = re.compile(r"[a-z0-9.-]+")
# Match types that make a string a stop-word candidate (as the original generator):
# typo, combo with a token of >= tokenMinLength characters, combo_typo.
CANDIDATE_TYPES = ("lookalike_typo", "lookalike_combo", "lookalike_combo_typo")


# ---------------------------------------------------------------------------
# Punycode / PSL (mirrors extension/src/core/punycode.js#toASCII and psl.js)


def to_ascii(domain: str) -> str:
    """Non-ASCII labels -> "xn--" Punycode; no case mapping (like punycode.js)."""
    out = []
    for label in domain.split("."):
        if label.isascii():
            out.append(label)
            continue
        try:
            out.append("xn--" + label.encode("punycode").decode("ascii"))
        except UnicodeError:
            out.append(label)
    return ".".join(out)


class PublicSuffixList:
    """Trie of PSL rules keyed by label from the right (ICANN + PRIVATE sections)."""

    def __init__(self, text: str):
        self.root = self._node()
        for raw in text.split("\n"):
            line = raw.strip()
            if not line or line.startswith("//"):
                continue
            self._add(line.split()[0])

    @staticmethod
    def _node():
        return {"children": {}, "rule": False, "wildcard": False, "exception": False}

    def _add(self, text: str) -> None:
        rule = text.lower()
        exception = rule.startswith("!")
        if exception:
            rule = rule[1:]
        labels = to_ascii(rule).split(".")
        wildcard = labels[0] == "*"
        if wildcard:
            labels = labels[1:]
        if not labels or (exception and wildcard):
            return
        if any(label == "" or "*" in label or "!" in label for label in labels):
            return
        node = self.root
        for label in reversed(labels):
            node = node["children"].setdefault(label, self._node())
        node["exception" if exception else "wildcard" if wildcard else "rule"] = True

    def suffix_length(self, labels: list[str]) -> int:
        length = 1  # implicit "*" rule
        node = self.root
        for depth in range(1, len(labels) + 1):
            if node["wildcard"]:
                length = depth
            child = node["children"].get(labels[len(labels) - depth])
            if child is None:
                break
            if child["exception"]:
                return depth - 1
            if child["rule"]:
                length = depth
            node = child
        return length

    def split(self, host: str):
        """(public suffix, registrable domain or None), or None for a malformed host."""
        name = host.lower()
        if name.endswith("."):
            name = name[:-1]
        if not name:
            return None
        if not name.isascii():
            name = to_ascii(name)
        labels = name.split(".")
        if any(label == "" for label in labels):
            return None
        n = self.suffix_length(labels)
        suffix = ".".join(labels[len(labels) - n:])
        registrable = ".".join(labels[len(labels) - n - 1:]) if len(labels) > n else None
        return suffix, registrable

    def public_suffix(self, host: str):
        result = self.split(host)
        return None if result is None else result[0]

    def registrable(self, host: str):
        result = self.split(host)
        return None if result is None else result[1]


def clean_hostname(raw):
    """brand-index.js#cleanHostname: trimmed, lower-case, ASCII host name or None."""
    if not isinstance(raw, str):
        return None
    host = raw.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    host = to_ascii(host)
    return host if len(host) <= 253 and HOSTNAME.match(host) else None


# ---------------------------------------------------------------------------
# String similarity (mirrors extension/src/core/similarity.js#damerauLevenshtein)


def damerau_levenshtein(a: str, b: str, max_distance: float = float("inf")) -> float:
    """Optimal string alignment distance; ``max_distance + 1`` once it must exceed it."""
    if a == b:
        return 0
    n, m = len(a), len(b)
    if abs(n - m) > max_distance:
        return max_distance + 1
    if n == 0 or m == 0:
        return max(n, m)
    before = [0] * (m + 1)
    previous = list(range(m + 1))
    current = [0] * (m + 1)
    for i in range(1, n + 1):
        current[0] = i
        row_min = i
        si = a[i - 1]
        for j in range(1, m + 1):
            cost = 0 if si == b[j - 1] else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and si == b[j - 2] and a[i - 2] == b[j - 1] and before[j - 2] + 1 < value:
                value = before[j - 2] + 1
            current[j] = value
            if value < row_min:
                row_min = value
        if row_min > max_distance:
            return max_distance + 1
        before, previous, current = previous, current, before
    distance = previous[m]
    return max_distance + 1 if distance > max_distance else distance


def neighbours1(word: str) -> set[str]:
    """Every string at optimal-string-alignment distance exactly 1 (label alphabet)."""
    out = set()
    for i in range(len(word)):
        out.add(word[:i] + word[i + 1:])
        for c in LABEL_ALPHABET:
            if c != word[i]:
                out.add(word[:i] + c + word[i + 1:])
        if i + 1 < len(word) and word[i] != word[i + 1]:
            out.add(word[:i] + word[i + 1] + word[i] + word[i + 2:])
    for i in range(len(word) + 1):
        for c in LABEL_ALPHABET:
            out.add(word[:i] + c + word[i:])
    out.discard(word)
    return out


def deletions(word: str, depth: int) -> set[str]:
    """Strings obtained by deleting up to ``depth`` characters (symmetric-delete filter)."""
    out = {word}
    frontier = {word}
    for _ in range(depth):
        frontier = {w[:i] + w[i + 1:] for w in frontier for i in range(len(w))}
        out |= frontier
    return out


def parts_of(label: str) -> list[str]:
    return [part for part in PART_SEPARATORS.split(label) if part]


# ---------------------------------------------------------------------------
# Brand index (mirrors createBrandIndex / findLookalikes, registrable part)


def _list(value):
    return value[:MAX_LIST_ITEMS] if isinstance(value, list) else []


def _lower_strings(value):
    return [s for s in (item.strip().lower() for item in _list(value) if isinstance(item, str)) if s]


class _DistanceIndex:
    """Exact candidate index for typo distances 1 and 2 against a list of strings."""

    def __init__(self):
        self.d1 = collections.defaultdict(list)  # neighbour -> [entry index]
        self.d2 = collections.defaultdict(set)  # deletion variant -> {entry index}
        self.equal = collections.defaultdict(list)  # string -> [entry index]

    def add(self, key: str, index: int, *, d1: bool, d2: bool, equal: bool) -> None:
        if d1:
            for variant in neighbours1(key):
                self.d1[variant].append(index)
        if d2:
            for variant in deletions(key, 2):
                self.d2[variant].add(index)
        if equal:
            self.equal[key].append(index)

    def within2(self, s: str) -> set[int]:
        found = set()
        if len(s) < GUARDS["typoDistance2MinLength"] - 2:
            return found  # no indexed string is long enough for a distance-2 typo of s
        for variant in deletions(s, 2):
            found |= self.d2.get(variant, set())
        return found


class BrandIndex:
    """Registrable-domain look-alike matcher with the semantics of brand-index.js."""

    def __init__(self, brands_json: dict, psl: PublicSuffixList, stop_words=None):
        source = brands_json if isinstance(brands_json, dict) else {}
        self.psl = psl
        self.generic = set(_lower_strings(source.get("genericTokens")))
        self.stop_words = set(_lower_strings(source.get("lookalikeStopWords"))) if stop_words is None else set(stop_words)
        self.platform_domains = {h for h in (clean_hostname(v) for v in _list(source.get("platformDomains"))) if h}
        self.brands = []
        self.brand_by_domain = {}
        self.official_entries = []
        self.entries_by_label = collections.defaultdict(list)
        self.token_entries = []

        def usable(token):
            return bool(TOKEN.match(token)) and len(token) >= GUARDS["wholePartTokenLength"] and token not in self.generic

        seen_ids = set()
        for raw in _list(source.get("brands")):
            if not isinstance(raw, dict):
                continue
            brand_id = raw.get("id").strip()[:64] if isinstance(raw.get("id"), str) else ""
            if not BRAND_ID.match(brand_id) or brand_id in seen_ids:
                continue
            taken = set()

            def take(values):
                out = []
                for value in _list(values):
                    host = clean_hostname(value)
                    domain = None if host is None else psl.registrable(host)
                    if domain is None or domain in self.platform_domains or domain in self.brand_by_domain or domain in taken:
                        continue
                    taken.add(domain)
                    out.append(domain)
                return out

            domains = take(raw.get("domains"))
            if not domains:
                continue
            infra = take(raw.get("infraDomains"))
            seen_ids.add(brand_id)

            def split(domain):
                suffix = psl.public_suffix(domain)
                return {"domain": domain, "suffix": suffix, "label": domain[: len(domain) - len(suffix) - 1]}

            labels = [split(d) for d in domains]
            explicit = raw.get("tokens") if isinstance(raw.get("tokens"), list) else None
            tokens = []
            for token in _lower_strings(explicit) if explicit is not None else [e["label"].lower() for e in labels]:
                if token not in tokens and usable(token):
                    tokens.append(token)
            no_typo = _lower_strings(raw.get("noTypo"))
            brand = {
                "id": brand_id,
                "name": (raw.get("name").strip()[:200] if isinstance(raw.get("name"), str) else "") or brand_id,
                "domains": domains,
                "tokens": tokens,
                "tldSwap": raw.get("tldSwap") is not False,
            }
            self.brands.append(brand)
            for domain in domains + infra:
                self.brand_by_domain[domain] = brand
            brand_labels = {e["label"] for e in labels} | {split(d)["label"] for d in infra}
            for e in labels:
                entry = {
                    "brand": brand,
                    "domain": e["domain"],
                    "suffix": e["suffix"],
                    "label": e["label"],
                    "labelNoHyphen": e["label"].replace("-", ""),
                    "typoTarget": e["label"] not in no_typo and e["label"] not in self.generic,
                    "index": len(self.official_entries),
                }
                self.official_entries.append(entry)
                self.entries_by_label[e["label"]].append(entry)
            for token in tokens:
                self.token_entries.append({"brand": brand, "brandLabels": brand_labels, "token": token, "official": domains[0], "index": len(self.token_entries)})

        g = GUARDS
        self._typo = _DistanceIndex()  # on official labels
        self._typo_nh = _DistanceIndex()  # on hyphen-free official labels
        for entry in self.official_entries:
            if not entry["typoTarget"]:
                continue
            label, nh = entry["label"], entry["labelNoHyphen"]
            self._typo.add(label, entry["index"], d1=len(label) >= g["typoDistance1MinLength"], d2=len(label) >= g["typoDistance2MinLength"], equal=False)
            self._typo_nh.add(nh, entry["index"], d1=len(nh) >= g["typoDistance1MinLength"], d2=len(nh) >= g["typoDistance2MinLength"], equal=len(nh) >= g["typoDistance1MinLength"])
        self._token_d1 = collections.defaultdict(list)  # part -> [token entry index] at distance 1
        for entry in self.token_entries:
            if len(entry["token"]) >= g["comboTypoMinLength"]:
                for variant in neighbours1(entry["token"]):
                    self._token_d1[variant].append(entry["index"])
        self.long_tokens = [e for e in self.token_entries if len(e["token"]) >= g["tokenMinLength"]]
        self.part_tokens = collections.defaultdict(list)
        for e in self.token_entries:
            if len(e["token"]) == g["wholePartTokenLength"]:
                self.part_tokens[e["token"]].append(e)

    # -- helpers ------------------------------------------------------------

    def is_token_neighbour(self, part: str) -> bool:
        """True when ``part`` is at distance 1 of a brand token of >= comboTypoMinLength."""
        return part in self._token_d1

    def protected(self) -> set[str]:
        """Strings that must never become stop words: brand tokens and official labels."""
        return {e["token"] for e in self.token_entries} | {e["label"] for e in self.official_entries}

    def _typo_distance(self, s: str, label: str) -> float:
        if abs(len(s) - len(label)) > 2:
            return float("inf")
        d = damerau_levenshtein(s, label, 2)
        if (d == 1 and len(label) >= GUARDS["typoDistance1MinLength"]) or (d == 2 and len(label) >= GUARDS["typoDistance2MinLength"]):
            return d
        return float("inf")

    def _typo_entries(self, s: str) -> dict[int, float]:
        """Official entries (index -> distance) that `s` is a typo of (JS typo test)."""
        found = {}
        direct = set(self._typo.d1.get(s, ())) | self._typo.within2(s)
        for index in direct:
            entry = self.official_entries[index]
            if s == entry["label"]:
                continue
            d = self._typo_distance(s, entry["label"])
            if d != float("inf"):
                found[index] = d
        s_nh = s.replace("-", "")
        hyphen_free = set(self._typo_nh.equal.get(s_nh, ())) | set(self._typo_nh.d1.get(s_nh, ())) | self._typo_nh.within2(s_nh)
        for index in hyphen_free:
            entry = self.official_entries[index]
            if index in found or s == entry["label"] or (s_nh == s and entry["labelNoHyphen"] == entry["label"]):
                continue
            long_enough = len(entry["labelNoHyphen"]) >= GUARDS["typoDistance1MinLength"]
            if (s_nh == entry["labelNoHyphen"] and long_enough) or self._typo_distance(s_nh, entry["labelNoHyphen"]) != float("inf"):
                found[index] = damerau_levenshtein(s, entry["label"])
        return found

    def find(self, registrable: str, sld: str | None = None, suffix: str | None = None) -> list[dict]:
        """Strongest match per brand for a registrable domain (JS order and tie-breaking)."""
        if suffix is None or sld is None:
            suffix = self.psl.public_suffix(registrable)
            if suffix is None or len(registrable) <= len(suffix):
                return []
            sld = registrable[: len(registrable) - len(suffix) - 1]
        if registrable in self.brand_by_domain or registrable in self.platform_domains:
            return []
        g = GUARDS
        events = []  # (order key, type, entry, token, matched, distance)
        stop = sld in self.stop_words

        # Official entries, in order: TLD swap for an equal label, else typo.
        for entry in self.entries_by_label.get(sld, ()):
            brand = entry["brand"]
            if brand["tldSwap"] and suffix != entry["suffix"] and len(entry["label"]) >= g["tldSwapMinLength"] and entry["label"] not in self.generic:
                events.append(((1, entry["index"], 0), "lookalike_tld_swap", entry, entry["label"], sld, 0))
        if not stop:
            for index, distance in self._typo_entries(sld).items():
                entry = self.official_entries[index]
                events.append(((1, index, 0), "lookalike_typo", entry, entry["label"], sld, distance))
        if not stop:
            parts = parts_of(sld)
            for entry in self.long_tokens:
                if sld not in entry["brandLabels"] and entry["token"] in sld:
                    events.append(((2, entry["index"], 0), "lookalike_combo", entry, entry["token"], sld, 0))
            for part in set(parts):
                for entry in self.part_tokens.get(part, ()):
                    if sld not in entry["brandLabels"]:
                        events.append(((2, entry["index"], 0), "lookalike_combo", entry, entry["token"], sld, 0))
            for j, part in enumerate(parts):
                if part in self.stop_words:
                    continue
                for index in self._token_d1.get(part, ()):
                    entry = self.token_entries[index]
                    if part != entry["token"]:
                        events.append(((2, index, 1 + j), "lookalike_combo_typo", entry, entry["token"], part, 1))
        events.sort(key=lambda e: e[0])

        best = {}
        for _, kind, entry, token, matched, distance in events:
            brand = entry["brand"]
            match = {
                "type": kind,
                "brandId": brand["id"],
                "official": entry.get("official") or entry["domain"],
                "token": token,
                "matched": matched,
                "distance": int(distance),
            }
            current = best.get(brand["id"])
            if current is None or _stronger(match, current):
                best[brand["id"]] = match
        return sorted(best.values(), key=_rank_key)


def _rank_key(match):
    return (-POINTS[match["type"]], LOOKALIKE_TYPES.index(match["type"]))


def _stronger(a, b):
    return _rank_key(a) < _rank_key(b)


# ---------------------------------------------------------------------------
# Data loading


def load_psl(path: Path = PSL_PATH) -> PublicSuffixList:
    return PublicSuffixList(path.read_text(encoding="utf-8"))


def load_brands(path: Path = BRANDS_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def read_dataset(name: str, datasets_dir: Path = DATASETS_DIR) -> list[dict]:
    path = datasets_dir / f"{name}.csv"
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def tranco_tuning_domains(psl: PublicSuffixList, raw_path: Path | None = None, datasets_dir: Path = DATASETS_DIR):
    """Registrable domains of Tranco ranks 1,001-100,000 and where they came from.

    With the raw Tranco CSV (rank,domain) every listed entry is reduced to its
    registrable domain, exactly like the original generator. Without it, the
    normalised evaluation/data/datasets/tranco_train_negatives.csv is used: one row
    per registrable domain with its best rank, minus the benign evaluation domains
    and listed scam domains (see evaluation/README.md).
    """
    domains = []
    if raw_path is not None and raw_path.exists():
        with raw_path.open(encoding="utf-8", newline="") as handle:
            for i, row in enumerate(csv.reader(handle)):
                if i >= 100_000:
                    break
                if i < 1000 or len(row) < 2:
                    continue
                entry = row[1].strip().lower()
                if not TRANCO_ENTRY.fullmatch(entry):
                    continue
                registrable = psl.registrable(entry)
                if registrable:
                    domains.append(registrable)
        return domains, f"raw:{raw_path.name}"
    for row in read_dataset("tranco_train_negatives", datasets_dir):
        try:
            rank = int(row["rank"])
        except (TypeError, ValueError):
            continue
        if 1001 <= rank <= 100_000 and TRANCO_ENTRY.fullmatch(row["domain"]):
            domains.append(row["domain"])
    return domains, "normalised:tranco_train_negatives.csv (rank 1,001-100,000)"


def dictionary_words(path: Path) -> list[str]:
    words = set()
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            word = line.strip()
            if DICTIONARY_WORD.fullmatch(word):
                words.add(word.lower())
    return sorted(words)


# ---------------------------------------------------------------------------
# Stop-word generation


def is_candidate(match: dict) -> bool:
    if match["type"] not in CANDIDATE_TYPES:
        return False
    # Combos through 4-character tokens (whole-part matches) are deliberate and rare.
    return not (match["type"] == "lookalike_combo" and len(match["token"]) < GUARDS["tokenMinLength"])


def generate_stop_words(index: BrandIndex, words, tranco_domains):
    """Candidates and a reason per candidate, with the stop-word list disabled."""
    assert not index.stop_words, "generate with stop words disabled"
    why = {}
    for word in words:
        for match in index.find(word + ".example", sld=word, suffix="example"):
            if is_candidate(match):
                why.setdefault(word, {"source": "dictionary", "type": match["type"], "brandId": match["brandId"], "token": match["token"]})
    for registrable in tranco_domains:
        suffix = index.psl.public_suffix(registrable)
        sld = registrable[: len(registrable) - len(suffix) - 1]
        for match in index.find(registrable, sld=sld, suffix=suffix):
            if not is_candidate(match):
                continue
            reason = {"source": "tranco", "domain": registrable, "type": match["type"], "brandId": match["brandId"], "token": match["token"]}
            if match["type"] == "lookalike_combo_typo":
                # Stop the colliding part, not the whole label.
                for part in parts_of(sld):
                    if index.is_token_neighbour(part):
                        why.setdefault(part, reason)
            else:
                why.setdefault(sld, reason)
    protected = index.protected()
    return sorted(w for w in why if w not in protected), why


STOP_LIST = re.compile(r'("lookalikeStopWords"\s*:\s*)\[(.*?)\]', re.S)


def replace_stop_words(text: str, words: list[str]) -> str:
    """brands.json text with only the lookalikeStopWords array replaced (same layout)."""
    match = STOP_LIST.search(text)
    if match is None:
        raise ValueError("brands.json has no lookalikeStopWords array")
    body = match.group(2)
    if "\n" in body:
        item_indent = re.search(r"\n([ \t]*)\"", body)
        close_indent = re.search(r"\n([ \t]*)$", body)
        indent = item_indent.group(1) if item_indent else "    "
        closing = close_indent.group(1) if close_indent else ""
        new_body = "\n" + ",\n".join(f"{indent}{json.dumps(w)}" for w in words) + "\n" + closing
    else:
        new_body = ", ".join(json.dumps(w) for w in words)
    return text[: match.start(2)] + new_body + text[match.end(2):]


def command_stopwords(args) -> int:
    psl = load_psl()
    brands_text = BRANDS_PATH.read_text(encoding="utf-8")
    brands = json.loads(brands_text)
    committed = _lower_strings(brands.get("lookalikeStopWords"))
    index = BrandIndex(brands, psl, stop_words=())
    words_path = Path(args.words)
    if not words_path.exists():
        print(f"找不到字典檔 {words_path}（可用 --words 指定）", file=sys.stderr)
        return 1
    words = dictionary_words(words_path)
    raw = Path(args.tranco_raw) if args.tranco_raw else RAW_TRANCO_PATH
    tranco, tranco_source = tranco_tuning_domains(psl, raw)
    candidates, why = generate_stop_words(index, words, tranco)
    added = [w for w in candidates if w not in set(committed)]
    removed = [w for w in committed if w not in set(candidates)]
    print(f"dictionary words: {len(words)} ({words_path}); Tranco 1,001-100,000 domains: {len(tranco)} ({tranco_source})")
    print(f"regenerated: {len(candidates)}; committed: {len(committed)}; identical: {candidates == committed}")
    for word in added:
        print(f"  + {word}  {json.dumps(why[word], ensure_ascii=False)}")
    for word in removed:
        print(f"  - {word}")
    if args.why:
        Path(args.why).write_text(json.dumps({w: why[w] for w in candidates}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    if args.write:
        if not candidates:
            print("refusing to write an empty list", file=sys.stderr)
            return 1
        new_text = replace_stop_words(brands_text, candidates)
        json.loads(new_text)  # must stay valid JSON
        BRANDS_PATH.write_text(new_text, encoding="utf-8")
        print(f"wrote {len(candidates)} stop words to {BRANDS_PATH.relative_to(ROOT)}")
    return 0


# ---------------------------------------------------------------------------
# Statistics


def _summarise(index: BrandIndex, name: str, domains, examples: bool) -> dict:
    types = collections.Counter()
    sample = collections.defaultdict(list)
    flagged = 0
    for domain in sorted(set(domains)):
        matches = index.find(domain)
        if matches:
            flagged += 1
        for match in matches:
            types[match["type"]] += 1
            if examples and len(sample[match["type"]]) < 8:
                sample[match["type"]].append(f"{domain}~{match['brandId']}")
    n = len(set(domains))
    result = {"name": name, "n": n, "flagged": flagged, "rate": round(flagged / n, 6) if n else None, "types": dict(types.most_common())}
    if examples:
        result["examples"] = dict(sample)
    return result


def command_stats(args) -> int:
    psl = load_psl()
    index = BrandIndex(load_brands(), psl)
    scam = set()
    for name in ("165_dns_suspended", "165_fake_investment"):
        scam |= {row["domain"] for row in read_dataset(name) if row.get("domain")}
    top1k = {row["domain"] for row in read_dataset("tranco_top1000") if row.get("domain")} - scam
    tune = set()
    for row in read_dataset("tranco_train_negatives"):
        try:
            rank = int(row["rank"])
        except (TypeError, ValueError):
            continue
        if 1001 <= rank <= 100_000:
            tune.add(row["domain"])
    tune -= scam | top1k
    results = [
        _summarise(index, "165 lists (176455 + 160055)", scam, examples=False),
        _summarise(index, "Tranco 1,001-100,000 (tuning range of the stop words)", tune, examples=True),
        _summarise(index, "Tranco top 1,000 (untouched test set)", top1k, examples=True),
    ]
    for r in results:
        print(f"== {r['name']}: n={r['n']} any look-alike={r['flagged']} ({(r['rate'] or 0):.2%}) {r['types']}")
        for kind, ex in r.get("examples", {}).items():
            print(f"    {kind}: {', '.join(ex)}")
    if args.json:
        Path(args.json).write_text(json.dumps(results, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return 0


def command_dump(args) -> int:
    psl = load_psl()
    index = BrandIndex(load_brands(), psl)
    text = Path(args.input).read_text(encoding="utf-8") if args.input else sys.stdin.read()
    out = {}
    for line in text.splitlines():
        domain = line.strip().lower()
        if domain:
            out[domain] = index.find(domain)
    json.dump(out, sys.stdout, ensure_ascii=False, sort_keys=True)
    sys.stdout.write("\n")
    return 0


def brands_sha256(path: Path = BRANDS_PATH) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("stopwords", help="regenerate lookalikeStopWords and print the diff")
    p.add_argument("--words", default=str(DEFAULT_WORDS), help="dictionary file (default /usr/share/dict/words)")
    p.add_argument("--tranco-raw", help=f"raw Tranco CSV (default {RAW_TRANCO_PATH.relative_to(ROOT)} when present, else the normalised CSV)")
    p.add_argument("--why", help="write the reason of every candidate to this JSON file")
    p.add_argument("--write", action="store_true", help="replace the list in brands.json")
    p.set_defaults(run=command_stopwords)
    p = sub.add_parser("stats", help="look-alike hit statistics")
    p.add_argument("--json", help="also write the statistics to this JSON file")
    p.set_defaults(run=command_stats)
    p = sub.add_parser("dump", help="matches of registrable domains (parity test)")
    p.add_argument("--input", help="file with one registrable domain per line (default stdin)")
    p.set_defaults(run=command_dump)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
