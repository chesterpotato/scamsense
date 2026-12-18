"""Turns raw 165 / MODA open-data files into registrable domains with listing dates.

Lenient about layout (UTF-8 with BOM, UTF-16 or Big5; blank lines; title rows above the
header; re-ordered columns; URLs where a host is expected) and strict about content: every
value goes through the same validator as API input. Unusable rows are skipped and counted,
never fatal; only a file that cannot be decoded or parsed at all raises.
"""

from __future__ import annotations

import codecs
import csv
import io
import ipaddress
import json
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date

from .psl import PublicSuffixList
from .validation import InvalidDomain, normalize_hostname

_EDGE_JUNK = " \t\r\n;,'\"()<>{}|"
_PATH_START_RE = re.compile(r"[/?#\\]")
_DATE_RE = re.compile(r"(\d{2,4})[/.\-](\d{1,2})[/.\-](\d{1,2})")
# Digits-only dates: 8 = YYYYMMDD, 7 = ROC YYYMMDD, 6 = YYYYMM, 5/4 = ROC YYYMM / YYMM.
_DIGIT_DATE_RE = {
    8: re.compile(r"(\d{4})(\d{2})(\d{2})"),
    7: re.compile(r"(\d{3})(\d{2})(\d{2})"),
    6: re.compile(r"(\d{4})(\d{2})()"),
    5: re.compile(r"(\d{3})(\d{2})()"),
    4: re.compile(r"(\d{2})(\d{2})()"),
}
ROC_YEAR_OFFSET = 1911


class SourceParseError(ValueError):
    """A whole file cannot be used (unknown encoding, not CSV/JSON, missing columns)."""


@dataclass
class ParseStats:
    """Row counters for one source file."""

    rows: int = 0
    accepted: int = 0
    invalid: int = 0
    ip: int = 0
    undated: int = 0


@dataclass
class ParsedSource:
    """Registrable domain -> most recent listing date (None: the row had no usable date)."""

    entries: dict[str, date | None] = field(default_factory=dict)
    stats: ParseStats = field(default_factory=ParseStats)


def decode_bytes(data: bytes) -> str:
    """Decode a downloaded file: UTF-8 (BOM optional), UTF-16 with BOM, else Big5 (cp950)."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encodings: Sequence[str] = ("utf-16",)
    else:
        encodings = ("utf-8-sig", "cp950", "big5hkscs")
    for encoding in encodings:
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise SourceParseError("unsupported text encoding")


def extract_host(value: str) -> str:
    """Pull the host out of a cell holding a domain, a URL, or a URL without a scheme."""
    text = value.strip(_EDGE_JUNK)
    if "://" in text:
        text = text.split("://", 1)[1]
    text = _PATH_START_RE.split(text, maxsplit=1)[0]
    text = text.rsplit("@", 1)[-1]
    if text.startswith("["):
        return text[1:].split("]", 1)[0]
    text = text.split(":", 1)[0]
    while text.startswith(("*.", ".")):
        text = text[1:] if text.startswith(".") else text[2:]
    return text


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def to_registrable(value: str, psl: PublicSuffixList) -> tuple[str | None, str]:
    """Return ``(registrable domain, "ok")`` or ``(None, "ip" | "invalid")`` for a cell."""
    host = extract_host(value)
    if _is_ip(host):
        return None, "ip"
    try:
        registrable = psl.registrable_domain(normalize_hostname(host))
    except InvalidDomain:
        return None, "invalid"
    return (registrable, "ok") if registrable else (None, "invalid")


def parse_listing_date(value: object) -> date | None:
    """Parse the date formats used by the lists, including ROC (民國) years."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    match = _DATE_RE.match(text)
    if match is None and text.isdigit() and len(text) in _DIGIT_DATE_RE:
        match = _DIGIT_DATE_RE[len(text)].fullmatch(text)
    if match is None:
        return None
    year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3) or 1)
    if year < 1000:
        year += ROC_YEAR_OFFSET
    try:
        return date(year, month, day)
    except ValueError:
        return None


def _csv_records(text: str, domain_fields: Sequence[str]) -> Iterator[Mapping[str, str]]:
    header: list[str] | None = None
    try:
        for row in csv.reader(io.StringIO(text)):
            cells = [cell.strip().lstrip("\ufeff") for cell in row]
            if not any(cells):
                continue
            if header is None:
                # Rows above the header (titles, notes) are skipped.
                if any(name in cells for name in domain_fields):
                    header = cells
                continue
            yield dict(zip(header, cells, strict=False))
    except csv.Error:
        raise SourceParseError("malformed CSV") from None
    if header is None:
        raise SourceParseError("domain column not found")


def _json_records(text: str) -> Iterator[Mapping[str, object]]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise SourceParseError("malformed JSON") from None
    if isinstance(data, dict):
        data = next((value for value in data.values() if isinstance(value, list)), None)
    if not isinstance(data, list):
        raise SourceParseError("no list of records found")
    for item in data:
        yield item if isinstance(item, dict) else {}


def _merge_date(current: date | None, new: date | None) -> date | None:
    # An undated row keeps the domain in every time window, so None wins.
    if current is None or new is None:
        return None
    return max(current, new)


def parse_source(
    data: bytes,
    *,
    fmt: str,
    domain_fields: Sequence[str],
    date_fields: Sequence[str],
    psl: PublicSuffixList,
) -> ParsedSource:
    """Parse one downloaded file. Raises :class:`SourceParseError` if it is unusable."""
    text = decode_bytes(data)
    records = _csv_records(text, domain_fields) if fmt == "csv" else _json_records(text)
    result = ParsedSource()
    stats = result.stats
    for record in records:
        stats.rows += 1
        listed = next(
            (d for name in date_fields if (d := parse_listing_date(record.get(name)))), None
        )
        found: set[str] = set()
        saw_ip = False
        for name in domain_fields:
            value = record.get(name)
            if not isinstance(value, str) or not value.strip():
                continue
            registrable, outcome = to_registrable(value, psl)
            if registrable is not None:
                found.add(registrable)
            saw_ip = saw_ip or outcome == "ip"
        if not found:
            if saw_ip:
                stats.ip += 1
            else:
                stats.invalid += 1
            continue
        stats.accepted += 1
        if listed is None:
            stats.undated += 1
        for registrable in found:
            if registrable in result.entries:
                result.entries[registrable] = _merge_date(result.entries[registrable], listed)
            else:
                result.entries[registrable] = listed
    return result
