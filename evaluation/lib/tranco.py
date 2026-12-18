"""The Tranco ranking indexed by registrable domain (PSL incl. private section)."""

from collections.abc import Iterable
from dataclasses import dataclass, field

from .hostnames import RejectedValue, parse_list_value
from .listings import ListingStats
from .psl import PublicSuffixes


@dataclass
class TrancoIndex:
    """Best (lowest) Tranco rank of every registrable domain in the list."""

    rank_by_domain: dict[str, int] = field(default_factory=dict)
    entry_by_domain: dict[str, str] = field(default_factory=dict)  # Tranco entry with that rank
    stats: ListingStats = field(default_factory=ListingStats)

    def ranked(self) -> list[tuple[int, str]]:
        """``(rank, domain)`` pairs sorted by rank."""
        return sorted((rank, domain) for domain, rank in self.rank_by_domain.items())

    def report(self) -> dict:
        """Row accounting for prepare-report.json."""
        return {
            "input_rows": self.stats.input_rows,
            "skipped_by_reason": dict(sorted(self.stats.skipped.items())),
            "skipped_examples": dict(sorted(self.stats.skipped_examples.items())),
            "unique_domains": len(self.rank_by_domain),
        }


def build_tranco_index(entries: Iterable[tuple[int, str]], psl: PublicSuffixes) -> TrancoIndex:
    """Index ``(rank, entry)`` pairs. Entries that are public suffixes (``github.io``, …) have
    no registrable domain and are skipped with reason ``host_is_public_suffix``."""
    index = TrancoIndex()
    for rank, entry in entries:
        index.stats.input_rows += 1
        try:
            parsed = parse_list_value(entry)
        except RejectedValue as rejected:
            index.stats.skip(rejected.reason, entry)
            continue
        domain = psl.registrable_domain(parsed.host) if parsed.kind == "domain" else None
        if domain is None:
            index.stats.skip("host_is_public_suffix" if parsed.kind == "domain" else "ip_literal", entry)
            continue
        if rank < index.rank_by_domain.get(domain, rank + 1):
            index.rank_by_domain[domain] = rank
            index.entry_by_domain[domain] = parsed.host
    return index
