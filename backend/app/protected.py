"""Domains that the 165 blocklist must never list (spec section 6.1).

The set is the built-in list ``app/data/protected_domains.txt`` (major platforms and
multi-tenant hosts) plus every official domain in the extension's ``brands.json``.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterable
from pathlib import Path

from .psl import PublicSuffixList
from .validation import InvalidDomain, normalize_hostname

logger = logging.getLogger(__name__)

BUILTIN_LIST_PATH = Path(__file__).resolve().parent / "data" / "protected_domains.txt"
MAX_BRANDS_BYTES = 5_000_000
_SUFFIX_RE = re.compile(r"[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*")


class ProtectedDomains:
    """Exact registrable domains plus suffixes under which every domain is protected."""

    def __init__(self, domains: Iterable[str] = (), suffixes: Iterable[str] = ()) -> None:
        self._domains = frozenset(domains)
        self._suffixes = frozenset(suffixes)

    def __contains__(self, registrable_domain: object) -> bool:
        if not isinstance(registrable_domain, str):
            return False
        if registrable_domain in self._domains:
            return True
        labels = registrable_domain.split(".")
        return any(".".join(labels[i:]) in self._suffixes for i in range(1, len(labels)))

    def __len__(self) -> int:
        return len(self._domains) + len(self._suffixes)

    def union(self, domains: Iterable[str]) -> ProtectedDomains:
        """A copy that also protects ``domains``."""
        return ProtectedDomains(self._domains | frozenset(domains), self._suffixes)


def _registrable(value: object, psl: PublicSuffixList) -> str | None:
    try:
        hostname = normalize_hostname(value)
    except InvalidDomain:
        return None
    return psl.registrable_domain(hostname)


def parse_protected_list(text: str, psl: PublicSuffixList) -> ProtectedDomains:
    """Parse the ``protected_domains.txt`` format (see the file header)."""
    domains: set[str] = set()
    suffixes: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        entry = line.split("#", 1)[0].strip().lower()
        if not entry:
            continue
        if entry.startswith("."):
            if _SUFFIX_RE.fullmatch(entry[1:]):
                suffixes.add(entry[1:])
                continue
        elif (domain := _registrable(entry, psl)) is not None:
            domains.add(domain)
            continue
        logger.warning("ignoring invalid protected-domain entry on line %d", number)
    return ProtectedDomains(domains, suffixes)


def _string_list(container: object, key: str) -> list[object]:
    values = container.get(key) if isinstance(container, dict) else None
    return values if isinstance(values, list) else []


def load_brand_domains(path: Path, psl: PublicSuffixList) -> set[str]:
    """Official and platform domains from ``brands.json`` (spec section 4.1): every brand's
    ``domains`` and ``infraDomains`` plus the top-level ``platformDomains``. Returns an
    empty set when the file is missing or unusable."""
    try:
        if path.stat().st_size > MAX_BRANDS_BYTES:
            raise ValueError("file too large")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        logger.info("brands.json not found at %s; using the built-in protected list", path)
        return set()
    except (OSError, ValueError) as exc:
        logger.warning("brands.json at %s is unusable (%s); using the built-in list", path, exc)
        return set()
    values = list(_string_list(data, "platformDomains"))
    for brand in _string_list(data, "brands"):
        values += _string_list(brand, "domains") + _string_list(brand, "infraDomains")
    domains = {domain for value in values if (domain := _registrable(value, psl)) is not None}
    logger.info("protecting %d official and platform domains from brands.json", len(domains))
    return domains


def load_protected_domains(
    brands_json: Path | None,
    psl: PublicSuffixList,
    builtin_path: Path = BUILTIN_LIST_PATH,
) -> ProtectedDomains:
    """Built-in protected list plus the official domains in ``brands_json`` (if given)."""
    protected = parse_protected_list(builtin_path.read_text(encoding="utf-8"), psl)
    if brands_json is not None:
        protected = protected.union(load_brand_domains(brands_json, psl))
    return protected
