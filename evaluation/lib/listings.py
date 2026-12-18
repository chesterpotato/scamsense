"""Normalise raw entries and collapse them to one listing per registrable domain."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from .csvio import clean_text, strip_unsafe
from .hostnames import RejectedValue, parse_list_value
from .psl import PublicSuffixes
from .sources import RawEntry

MAX_EXAMPLES_PER_REASON = 3
EXAMPLE_LENGTH = 80
_UNKNOWN_DATE = "9999-12-31"


def date_key(iso_date: str) -> str:
    """Sort key that orders unknown ("") dates after every real date."""
    return iso_date or _UNKNOWN_DATE


@dataclass(frozen=True)
class Listing:
    """The earliest accepted row of one registrable domain (or of one IP literal)."""

    domain: str  # ASCII registrable domain; "" for IP literals
    host: str
    url: str
    category: str
    listed_date: str
    created_date: str


@dataclass
class ListingStats:
    """Row accounting for one source, reported by prepare_datasets.py."""

    input_rows: int = 0
    accepted_rows: int = 0
    rows_without_date: int = 0
    skipped: Counter = field(default_factory=Counter)
    skipped_examples: dict = field(default_factory=dict)
    hosts: set = field(default_factory=set)

    def skip(self, reason: str, value: str) -> None:
        """Count a rejected row and keep a few (sanitised, truncated) examples."""
        self.skipped[reason] += 1
        examples = self.skipped_examples.setdefault(reason, [])
        if len(examples) < MAX_EXAMPLES_PER_REASON:
            examples.append(clean_text(value, EXAMPLE_LENGTH))


@dataclass
class NormalisedList:
    """Deduplicated listings of one source plus its row accounting."""

    domains: dict[str, Listing]
    ips: dict[str, Listing]
    stats: ListingStats

    def report(self) -> dict:
        """Counts, skipped rows and reasons, as stored in prepare-report.json."""
        stats = self.stats
        return {
            "input_rows": stats.input_rows,
            "accepted_rows": stats.accepted_rows,
            "skipped_rows": sum(stats.skipped.values()),
            "skipped_by_reason": dict(sorted(stats.skipped.items())),
            "skipped_examples": dict(sorted(stats.skipped_examples.items())),
            "rows_without_date": stats.rows_without_date,
            "unique_hosts": len(stats.hosts),
            "unique_domains": len(self.domains),
            "ip_literals": len(self.ips),
            "rows_collapsed_by_dedup": stats.accepted_rows - len(self.domains) - len(self.ips),
        }


def normalise_entries(entries: Iterable[RawEntry], psl: PublicSuffixes) -> NormalisedList:
    """Parse every entry and keep the earliest listing per registrable domain / IP literal.

    Ties on the listing date keep the row that appears first in the source file. Rows whose host
    is itself a public suffix (e.g. ``github.io``) have no registrable domain and are skipped.
    """
    domains: dict[str, Listing] = {}
    ips: dict[str, Listing] = {}
    stats = ListingStats()
    for entry in entries:
        stats.input_rows += 1
        try:
            parsed = parse_list_value(entry.value)
        except RejectedValue as rejected:
            stats.skip(rejected.reason, entry.value)
            continue
        if parsed.kind == "domain":
            domain = psl.registrable_domain(parsed.host)
            if domain is None:
                stats.skip("host_is_public_suffix", entry.value)
                continue
            target, key = domains, domain
        else:
            domain = ""
            target, key = ips, parsed.host
        stats.accepted_rows += 1
        stats.hosts.add(parsed.host)
        if not entry.listed_date:
            stats.rows_without_date += 1
        listing = Listing(
            domain, parsed.host, strip_unsafe(parsed.url), clean_text(entry.category),
            entry.listed_date, entry.created_date,
        )
        current = target.get(key)
        if current is None or date_key(listing.listed_date) < date_key(current.listed_date):
            target[key] = listing
    return NormalisedList(domains, ips, stats)
