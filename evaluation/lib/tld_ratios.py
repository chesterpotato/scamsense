"""Over-representation of TLDs in scam lists relative to the Tranco ranking (tlds.json)."""

from collections import Counter
from collections.abc import Iterable

MIN_SCAM_DOMAINS = 40
MIN_RATIO = 3.0


def tld_of(host: str) -> str:
    """Last label of a hostname."""
    return host.rsplit(".", 1)[-1]


def suspicious_tlds(scam_hosts: Iterable[str], tranco_entries: Iterable[str],
                    min_scam: int = MIN_SCAM_DOMAINS, min_ratio: float = MIN_RATIO) -> dict[str, dict]:
    """Return ``{tld: {ratio, scamDomains, trancoDomains}}`` sorted by ratio, descending.

    ``ratio = (scam count / scam total) / ((Tranco count + 1) / Tranco total)``: add-one smoothing
    keeps TLDs absent from Tranco finite. A TLD is kept when it has at least ``min_scam`` scam
    hosts and an (unrounded) ratio of at least ``min_ratio``.
    """
    scam = Counter(tld_of(h) for h in scam_hosts)
    tranco = Counter(tld_of(h) for h in tranco_entries)
    scam_total, tranco_total = sum(scam.values()), sum(tranco.values())
    if not scam_total or not tranco_total:
        raise ValueError("both host lists must be non-empty")
    kept = []
    for tld, count in scam.items():
        ratio = (count / scam_total) / ((tranco[tld] + 1) / tranco_total)
        if count >= min_scam and ratio >= min_ratio:
            kept.append((ratio, tld, count))
    kept.sort(key=lambda item: (-item[0], item[1]))
    return {
        tld: {"ratio": round(ratio, 2), "scamDomains": count, "trancoDomains": tranco[tld]}
        for ratio, tld, count in kept
    }


def diff_tlds(recomputed: dict[str, dict], committed: dict[str, dict]) -> dict:
    """Compare two ``suspiciousTlds`` objects: added, removed and changed TLDs."""
    changed = {}
    for tld in sorted(recomputed.keys() & committed.keys()):
        fields = {
            name: [committed[tld].get(name), recomputed[tld][name]]
            for name in ("ratio", "scamDomains", "trancoDomains")
            if committed[tld].get(name) != recomputed[tld][name]
        }
        if fields:
            changed[tld] = fields
    return {
        "added": sorted(recomputed.keys() - committed.keys()),
        "removed": sorted(committed.keys() - recomputed.keys()),
        "changed": changed,
    }
