#!/usr/bin/env python3
"""Fetch (or reuse) the raw evaluation datasets and write the normalised CSVs.

  evaluation/.venv/bin/python -I evaluation/prepare_datasets.py          # download, then normalise
  evaluation/.venv/bin/python -I evaluation/prepare_datasets.py --offline # reuse evaluation/data/raw/

Writes evaluation/data/datasets/*.csv, evaluation/data/MANIFEST.json and
evaluation/data/prepare-report.json. Scam and phishing URLs are handled as strings only: nothing
listed in them is ever resolved, fetched or opened.

Deviation from the assigned negative set (Tranco ranks 1,001-200,000): tranco_train_negatives.csv
also holds the .tw domains of Tranco ranks 200,001-1,000,000 (category 台灣長尾網站). Holding
the popular Taiwanese sites (tw_sites.csv) out of training removes 357 of the 663 .tw domains in
ranks 1,001-200,000, which left 259 .tw training negatives against 679 .tw positives; the first
model then treated the .tw suffix as a scam signal and flagged 21 % of tw_sites. See
evaluation/README.md (訓練負例) for the before/after numbers.
"""

import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # lets `python -I` find lib/

from lib import paths, sources  # noqa: E402
from lib.csvio import write_rows  # noqa: E402
from lib.download import DownloadError, download, sha256_file  # noqa: E402
from lib.listings import Listing, NormalisedList, date_key, normalise_entries  # noqa: E402
from lib.manifest import load_manifest, record_raw_file, save_manifest  # noqa: E402
from lib.psl import PublicSuffixes  # noqa: E402
from lib.splits import eval_split, hash_split, temporal_split  # noqa: E402
from lib.tranco import TrancoIndex, build_tranco_index  # noqa: E402

TOP_SITES_MAX_RANK = 1000
NEGATIVE_MIN_RANK, NEGATIVE_MAX_RANK = 1001, 200_000
TAIWAN_TOP_SITES = 300
# Fraud-listed domains this popular are hosting platforms or abused services (google.com via a
# Google Play link, amazonaws.com, zendesk.com, …): neither a clean positive nor a clean negative.
AMBIGUOUS_MAX_RANK = NEGATIVE_MAX_RANK
TAIPEI = timezone(timedelta(hours=8))

OUTPUT_FILES = {
    "165_dns_suspended": "165_dns_suspended.csv",
    "165_fake_investment": "165_fake_investment.csv",
    "moda_fraud_urls": "moda_fraud_urls.csv",
    "openphish": "openphish.csv",
    "phishtank": "phishtank.csv",
}


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--offline", action="store_true",
                        help="do not download; use the files already in --raw-dir")
    parser.add_argument("--raw-dir", type=Path, default=paths.RAW_DIR)
    parser.add_argument("--out-dir", type=Path, default=paths.DATASETS_DIR)
    return parser.parse_args(argv)


def acquire_raw_files(raw_dir: Path, manifest: dict, offline: bool) -> None:
    """Download every source (or verify the offline copies) and record provenance."""
    for source in sources.SOURCES.values():
        raw_path = raw_dir / source.raw_file
        if offline:
            if not raw_path.exists():
                raise SystemExit(f"missing {raw_path}: run without --offline to download it")
            known = manifest.get("sources", {}).get(source.key, {})
            if known.get("sha256") == sha256_file(raw_path):
                retrieved = known["retrieved"]
            else:
                modified = datetime.fromtimestamp(raw_path.stat().st_mtime, TAIPEI)
                retrieved = modified.date().isoformat()
                print(f"  note: {source.key}: no matching MANIFEST entry, retrieved date taken "
                      f"from the file modification time ({retrieved})")
        else:
            print(f"  downloading {source.key} from {source.url}")
            try:
                download(source.url, raw_path)
            except (DownloadError, OSError) as error:
                raise SystemExit(f"download of {source.key} failed: {error} (use --offline to reuse raw files)")
            retrieved = datetime.now(TAIPEI).date().isoformat()
        record_raw_file(manifest, source, raw_path, retrieved)


def _row(listing: Listing, source: str, *, rank: int | None = None, ml_split: str = "") -> dict:
    return {
        "domain": listing.domain, "host": listing.host, "url": listing.url, "source": source,
        "category": listing.category, "listed_date": listing.listed_date,
        "created_date": listing.created_date, "rank": "" if rank is None else str(rank),
        "ml_split": ml_split, "eval_split": eval_split(listing.domain or listing.host),
    }


def _tranco_listing(index: TrancoIndex, domain: str, category: str = "") -> Listing:
    return Listing(domain, index.entry_by_domain[domain], "", category, "", "")


def _first_listings(lists: dict[str, NormalisedList]) -> dict[str, str]:
    """Earliest listing date of every domain across the Taiwanese fraud lists."""
    first: dict[str, str] = {}
    for key in sources.TAIWAN_FRAUD_SOURCES:
        for domain, listing in lists[key].domains.items():
            if domain not in first or date_key(listing.listed_date) < date_key(first[domain]):
                first[domain] = listing.listed_date
    return first


def _is_taiwanese(domain: str) -> bool:
    return domain.endswith(".tw")


def _merge_tw_sites(index: TrancoIndex, fsc: NormalisedList, gov: NormalisedList) -> dict[str, tuple[Listing, list[str]]]:
    popular = [d for _, d in index.ranked() if _is_taiwanese(d)][:TAIWAN_TOP_SITES]
    merged: dict[str, tuple[Listing, list[str]]] = {}
    for source_key, listings in (
        ("tranco", {d: _tranco_listing(index, d, sources.TAIWAN_POPULAR_CATEGORY) for d in popular}),
        ("fsc_financial_institutions", fsc.domains),
        ("gov_tw_agencies", gov.domains),
    ):
        for domain, listing in listings.items():
            if domain in merged:
                merged[domain][1].append(source_key)
            else:
                merged[domain] = (listing, [source_key])
    return merged


def build_datasets(psl: PublicSuffixes, raw_dir: Path, manifest: dict) -> tuple[dict[str, list[dict]], dict]:
    """Normalise every source; return ``(rows per output file, report)``."""
    raw = {key: raw_dir / source.raw_file for key, source in sources.SOURCES.items()}
    snapshot = manifest["sources"]["openphish"]["retrieved"]
    lists = {
        "165_dns_suspended": normalise_entries(sources.read_165_dns_suspended(raw["165_dns_suspended"]), psl),
        "165_fake_investment": normalise_entries(sources.read_165_fake_investment(raw["165_fake_investment"]), psl),
        "moda_fraud_urls": normalise_entries(sources.read_moda_fraud_urls(raw["moda_fraud_urls"]), psl),
        "openphish": normalise_entries(sources.read_openphish(raw["openphish"], snapshot), psl),
        "phishtank": normalise_entries(sources.read_phishtank(raw["phishtank"]), psl),
    }
    fsc = normalise_entries(sources.read_fsc_financial_institutions(raw["fsc_financial_institutions"]), psl)
    gov = normalise_entries(sources.read_gov_tw_agencies(raw["gov_tw_agencies"]), psl)
    index = build_tranco_index(sources.read_tranco(raw["tranco"]), psl)
    rank = index.rank_by_domain

    fraud_first = _first_listings(lists)
    top_sites = {d: _tranco_listing(index, d) for r, d in index.ranked() if r <= TOP_SITES_MAX_RANK}
    tw_sites = _merge_tw_sites(index, fsc, gov)
    benign = set(top_sites) | set(tw_sites)

    flagged = []
    for set_name, domains in (("tranco_top1000", top_sites), ("tw_sites", tw_sites)):
        for domain in sorted(d for d in domains if d in fraud_first):
            flagged.append({
                "set": set_name, "domain": domain, "rank": rank.get(domain),
                "listedIn": [
                    {"source": key, "host": lists[key].domains[domain].host,
                     "url": lists[key].domains[domain].url, "listed_date": lists[key].domains[domain].listed_date}
                    for key in sources.TAIWAN_FRAUD_SOURCES if domain in lists[key].domains
                ],
            })
    flagged_domains = {item["domain"] for item in flagged}

    def fraud_split(domain: str) -> str:
        if rank.get(domain, AMBIGUOUS_MAX_RANK + 1) <= AMBIGUOUS_MAX_RANK or domain in benign:
            return ""
        return temporal_split(fraud_first[domain]) if fraud_first[domain] else ""

    outputs: dict[str, list[dict]] = {}
    for key, file_name in OUTPUT_FILES.items():
        is_fraud = key in sources.TAIWAN_FRAUD_SOURCES
        outputs[file_name] = [
            _row(listing, key, rank=rank.get(domain), ml_split=fraud_split(domain) if is_fraud else "")
            for domain, listing in sorted(lists[key].domains.items())
        ]
    outputs["ip_literals.csv"] = [
        _row(listing, key) for key in OUTPUT_FILES for _, listing in sorted(lists[key].ips.items())
    ]
    outputs["tranco_top1000.csv"] = [
        _row(listing, "tranco", rank=rank[domain])
        for domain, listing in top_sites.items() if domain not in flagged_domains
    ]
    outputs["tw_sites.csv"] = [
        _row(listing, ";".join(origin), rank=rank.get(domain))
        for domain, (listing, origin) in sorted(tw_sites.items()) if domain not in flagged_domains
    ]

    excluded = Counter()
    negatives = []
    for r, domain in index.ranked():
        long_tail = r > NEGATIVE_MAX_RANK and _is_taiwanese(domain)
        if not (NEGATIVE_MIN_RANK <= r <= NEGATIVE_MAX_RANK or long_tail):
            continue
        if domain in benign:
            excluded["benign_evaluation_domain"] += 1
        elif domain in fraud_first:
            excluded["listed_by_taiwan_fraud_lists"] += 1
        else:
            category = sources.TAIWAN_LONG_TAIL_CATEGORY if long_tail else ""
            negatives.append(_row(_tranco_listing(index, domain, category), "tranco", rank=r,
                                  ml_split=hash_split(domain)))
    outputs["tranco_train_negatives.csv"] = negatives

    ambiguous = sorted(
        (rank[d], d) for d in fraud_first if rank.get(d, AMBIGUOUS_MAX_RANK + 1) <= AMBIGUOUS_MAX_RANK
    )
    report = {
        "generatedBy": "evaluation/prepare_datasets.py",
        "pslVersion": _psl_version(paths.PSL_PATH),
        "sources": {key: normalised.report() for key, normalised in lists.items()}
        | {"fsc_financial_institutions": fsc.report(), "gov_tw_agencies": gov.report(), "tranco": index.report()},
        "taiwanFraudUnion": {
            "domains": len(fraud_first),
            "withoutListingDate": sum(1 for d in fraud_first.values() if not d),
            "excludedFromModelAsPopular": [
                {"domain": d, "rank": r,
                 "sources": [k for k in sources.TAIWAN_FRAUD_SOURCES if d in lists[k].domains]}
                for r, d in ambiguous
            ],
        },
        "flaggedBenignDomains": flagged,
        "negatives": {
            "rankRange": [NEGATIVE_MIN_RANK, NEGATIVE_MAX_RANK],
            "taiwanLongTail": {"rankRange": [NEGATIVE_MAX_RANK + 1, max(rank.values())],
                               "suffix": ".tw", "category": sources.TAIWAN_LONG_TAIL_CATEGORY,
                               "rows": sum(1 for row in negatives if row["category"] == sources.TAIWAN_LONG_TAIL_CATEGORY)},
            "excluded": dict(sorted(excluded.items())),
        },
    }
    return outputs, report


def _psl_version(path: Path) -> str:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            match = re.match(r"// VERSION: (\S+)", line)
            if match:
                return match.group(1)
    return "unknown"


def _summarise(rows: list[dict]) -> dict:
    return {
        "rows": len(rows),
        "ml_split": dict(sorted(Counter(r["ml_split"] or "(none)" for r in rows).items())),
        "eval_split": dict(sorted(Counter(r["eval_split"] for r in rows).items())),
    }


def print_summary(report: dict) -> None:
    for key, info in report["sources"].items():
        skipped = ", ".join(f"{reason}={count}" for reason, count in info["skipped_by_reason"].items()) or "none"
        unique = info.get("unique_domains")
        print(f"  {key:28} rows={info['input_rows']:>9,}  domains={unique:>8,}  skipped: {skipped}")
    for name, info in report["outputs"].items():
        print(f"  -> {name:28} {info['rows']:>8,} rows  ml_split={info['ml_split']}")
    for item in report["flaggedBenignDomains"]:
        print(f"  flagged benign domain (excluded): {item['domain']} [{item['set']}] "
              f"listed in {', '.join(x['source'] for x in item['listedIn'])}")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest = load_manifest(paths.MANIFEST_PATH)
    print("Raw files:")
    acquire_raw_files(args.raw_dir, manifest, args.offline)
    save_manifest(paths.MANIFEST_PATH, manifest)

    print("Normalising (string processing only; no listed URL is contacted)...")
    outputs, report = build_datasets(PublicSuffixes(), args.raw_dir, manifest)
    report["outputs"] = {}
    for name, rows in outputs.items():
        write_rows(args.out_dir / name, rows)
        report["outputs"][name] = _summarise(rows)
    paths.PREPARE_REPORT_PATH.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print_summary(report)
    print(f"Report: {paths.PREPARE_REPORT_PATH.relative_to(paths.REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
