"""Validation of untrusted domain names (spec section 6.2).

Every domain that crosses a trust boundary (API request bodies, blocklist rows, brands.json)
goes through :func:`normalize_hostname`. It either returns a canonical ASCII hostname that only
contains ``[a-z0-9.-]`` (safe to put into an RDAP URL path or a hash) or raises
:class:`InvalidDomain`. The error never echoes the input.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

import idna

from .psl import PublicSuffixList

MAX_INPUT_LENGTH = 512
MAX_HOSTNAME_LENGTH = 253

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# A last label that a URL parser would read as an IPv4 number (decimal or 0x-hex).
_NUMERIC_TLD_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")
# Control, format (zero-width characters, bidi overrides), surrogate and private-use characters
# are rejected anywhere in the input, including at its ends.
_REJECTED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co"})

# Special-use and never-delegated names (RFC 2606, 6761, 6762, 7686, 9476 and ICANN's
# name-collision list): nothing under them is a public website.
SPECIAL_USE_TLDS = frozenset(
    {
        "localhost",
        "local",
        "internal",
        "test",
        "example",
        "invalid",
        "arpa",
        "onion",
        "alt",
        "home",
        "corp",
        "mail",
        "lan",
        "localdomain",
    }
)


class InvalidDomain(ValueError):
    """The input is not an acceptable public domain name."""

    def __init__(self) -> None:
        super().__init__("invalid domain")


@dataclass(frozen=True)
class ValidatedDomain:
    """A validated request target: the ASCII hostname and its registrable domain."""

    hostname: str
    registrable_domain: str


def _is_valid_a_label(label: str) -> bool:
    """True if an ``xn--`` label decodes to a non-ASCII string of visible characters."""
    try:
        decoded = label[4:].encode("ascii").decode("punycode")
    except UnicodeError:
        return False
    return (
        bool(decoded)
        and not decoded.isascii()
        and all(unicodedata.category(ch)[0] in "LMNPS" for ch in decoded)
    )


def _normalize_ascii(text: str) -> str:
    host = text.lower()
    if host.endswith("."):
        host = host[:-1]
    for label in host.split("."):
        if label.startswith("xn--") and not _is_valid_a_label(label):
            raise InvalidDomain
    return host


def _normalize_unicode(text: str) -> str:
    try:
        host = idna.encode(text, uts46=True, std3_rules=True, transitional=False)
    except (UnicodeError, ValueError):
        raise InvalidDomain from None
    ascii_host = host.decode("ascii")
    return ascii_host[:-1] if ascii_host.endswith(".") else ascii_host


def _check_hostname(host: str) -> None:
    if not host or len(host) > MAX_HOSTNAME_LENGTH:
        raise InvalidDomain
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL_RE.fullmatch(label) for label in labels):
        raise InvalidDomain
    tld = labels[-1]
    if _NUMERIC_TLD_RE.fullmatch(tld) or tld in SPECIAL_USE_TLDS:
        raise InvalidDomain


def normalize_hostname(raw: object) -> str:
    """Return the canonical ASCII form of a hostname or raise :class:`InvalidDomain`.

    Accepts a bare hostname only: surrounding spaces are stripped, letters are lower-cased,
    one trailing dot is removed and Unicode labels are converted with IDNA (UTS #46,
    non-transitional). Rejects schemes, paths, ports, user info, whitespace, control
    characters, IP literals, labels outside ``[a-z0-9-]`` (1-63 characters, no leading or
    trailing hyphen), names over 253 characters, single-label names and special-use TLDs.
    ASCII input with ``xn--`` labels is checked for valid Punycode but not against IDNA2008's
    code point table, so every name a browser can produce (e.g. emoji IDNs) is accepted.
    """
    if not isinstance(raw, str) or len(raw) > MAX_INPUT_LENGTH:
        raise InvalidDomain
    if any(unicodedata.category(ch) in _REJECTED_CATEGORIES for ch in raw):
        raise InvalidDomain
    text = raw.strip()
    host = _normalize_ascii(text) if text.isascii() else _normalize_unicode(text)
    _check_hostname(host)
    return host


def validate_domain(raw: object, psl: PublicSuffixList) -> ValidatedDomain:
    """Validate an API ``domain`` value and reduce it to its registrable domain.

    Raises :class:`InvalidDomain` when the input is invalid or is itself a public suffix.
    """
    hostname = normalize_hostname(raw)
    registrable = psl.registrable_domain(hostname)
    if registrable is None:
        raise InvalidDomain
    return ValidatedDomain(hostname=hostname, registrable_domain=registrable)
