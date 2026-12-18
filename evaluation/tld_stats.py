#!/usr/bin/env python3
"""Reproduce extension/data/tlds.json "suspiciousTlds" and diff it against the committed file.

  evaluation/.venv/bin/python -I evaluation/tld_stats.py              # unit: unique hosts (as committed)
  evaluation/.venv/bin/python -I evaluation/tld_stats.py --unit domain # unit: unique registrable domains

ratio = (share of the TLD among unique hosts of the 165 lists 176455 + 160055)
        / (share of the TLD among the Tranco top-1M entries, add-one smoothed);
TLDs with >= 40 scam hosts and ratio >= 3 are listed. Reads evaluation/data/raw/ (run
prepare_datasets.py first). Prints only; tlds.json is never modified.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # lets `python -I` find lib/

from lib import paths, sources  # noqa: E402
from lib.hostnames import RejectedValue, parse_list_value  # noqa: E402
from lib.psl import PublicSuffixes  # noqa: E402
from lib.tld_ratios import diff_tlds, suspicious_tlds  # noqa: E402


def scam_hosts(raw_dir: Path) -> set[str]:
    """Unique normalised hostnames (IP literals excluded) of the two 165 lists."""
    readers = (
        (sources.read_165_dns_suspended, "165_dns_suspended"),
        (sources.read_165_fake_investment, "165_fake_investment"),
    )
    hosts = set()
    for reader, key in readers:
        for entry in reader(raw_dir / sources.SOURCES[key].raw_file):
            try:
                parsed = parse_list_value(entry.value)
            except RejectedValue:
                continue
            if parsed.kind == "domain":
                hosts.add(parsed.host)
    return hosts


def print_table(table: dict[str, dict]) -> None:
    print(f"{'tld':12} {'ratio':>8} {'scam':>8} {'tranco':>8}")
    for tld, info in table.items():
        print(f"{tld:12} {info['ratio']:>8.2f} {info['scamDomains']:>8,} {info['trancoDomains']:>8,}")


def print_diff(diff: dict) -> None:
    print(f"added   (not in committed file): {', '.join(diff['added']) or 'none'}")
    print(f"removed (only in committed file): {', '.join(diff['removed']) or 'none'}")
    if not diff["changed"]:
        print("changed: none")
    for tld, fields in diff["changed"].items():
        changes = ", ".join(f"{name} {old} -> {new}" for name, (old, new) in fields.items())
        print(f"changed {tld}: {changes}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--unit", choices=("host", "domain"), default="host",
                        help="count unique hostnames (method of the committed file) or unique registrable domains")
    parser.add_argument("--raw-dir", type=Path, default=paths.RAW_DIR)
    args = parser.parse_args(argv)

    hosts = scam_hosts(args.raw_dir)
    if args.unit == "domain":
        psl = PublicSuffixes()
        hosts = {d for d in map(psl.registrable_domain, hosts) if d}
    tranco = [entry for _, entry in sources.read_tranco(args.raw_dir / sources.SOURCES["tranco"].raw_file)]
    recomputed = suspicious_tlds(hosts, tranco)
    committed = json.loads(paths.TLDS_PATH.read_text(encoding="utf-8"))["suspiciousTlds"]

    print(f"Scam {args.unit}s: {len(hosts):,} (165 datasets 176455 + 160055); Tranco entries: {len(tranco):,}")
    print_table(recomputed)
    print(f"\nDiff against {paths.TLDS_PATH.relative_to(paths.REPO_ROOT)} (committed -> recomputed):")
    diff = diff_tlds(recomputed, committed)
    print_diff(diff)
    print(f"membership identical: {'yes' if not diff['added'] and not diff['removed'] else 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
