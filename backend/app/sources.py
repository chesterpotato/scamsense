"""Blocklist source definitions (spec section 6.1) and the ``BLOCKLIST_SOURCES_FILE`` format.

A sources file lets the service run offline or against mirrors::

    {"sources": [
      {"key": "165_dns_suspended", "path": "dns_suspended.csv"},
      {"key": "my_list", "name": "...", "format": "csv", "url": "https://example.org/x.csv",
       "domain_fields": ["網域"], "date_fields": ["日期"]}
    ]}

Entries whose key matches a built-in source inherit its name, format and columns. Exactly
one of ``url`` (https only) or ``path`` (relative to the sources file) is required.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import urlsplit

FORMATS = ("csv", "json")
MAX_SOURCES_FILE_BYTES = 1_000_000
MAX_SOURCES = 20
_KEY_RE = re.compile(r"[a-z0-9_]{1,40}")


class SourcesFileError(ValueError):
    """The sources file is malformed."""


@dataclass(frozen=True)
class BlocklistSource:
    """One downloadable list and how to read it."""

    key: str
    name: str
    format: str
    domain_fields: tuple[str, ...]
    date_fields: tuple[str, ...]
    url: str | None = None
    path: Path | None = None


DEFAULT_SOURCES: tuple[BlocklistSource, ...] = (
    BlocklistSource(
        key="165_dns_suspended",
        name="165 遭停止解析涉詐網站",
        format="csv",
        domain_fields=("網域",),
        date_fields=("民國年月",),
        url="https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
        "29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/"
        "5588B708-4232-4C24-9A24-E4771EB5486A/download",
    ),
    BlocklistSource(
        key="165_fake_investment",
        name="165 假投資（博弈）網站",
        format="csv",
        domain_fields=("網址",),
        date_fields=("統計結束日期", "統計起始日期"),
        url="https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
        "033197D4-70F4-45EB-9FB8-6D83532B999A/resource/"
        "A00B1802-6A4A-42B4-B842-B66A2D937DAE/download",
    ),
    BlocklistSource(
        key="moda_fraud_urls",
        name="數位發展部停止解析詐騙網址",
        format="json",
        domain_fields=("網域名稱", "偽冒網址"),
        date_fields=("接獲通報日期", "停止解析日期"),
        # Files/16352 serves JSON and Files/12998 XML (verified 2026-12-18).
        url="https://www-api.moda.gov.tw/OpenData/Files/16352",
    ),
)


def _text(value: object, field: str, max_length: int) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > max_length
        or any(unicodedata.category(ch)[0] == "C" for ch in value)
    ):
        raise SourcesFileError(f"'{field}' must be a short non-empty string")
    return value.strip()


def _fields(value: object, field: str, *, allow_empty: bool) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 5 or (not value and not allow_empty):
        raise SourcesFileError(f"'{field}' must be a list of up to 5 column names")
    return tuple(_text(item, field, 50) for item in value)


def _https_url(value: object) -> str:
    url = _text(value, "url", 2048)
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise SourcesFileError("'url' must be an https URL without credentials")
    return url


def _parse_entry(item: object, base_dir: Path) -> BlocklistSource:
    if not isinstance(item, dict):
        raise SourcesFileError("each source must be an object")
    key = item.get("key")
    if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
        raise SourcesFileError("'key' must match [a-z0-9_]{1,40}")
    inherited = next((source for source in DEFAULT_SOURCES if source.key == key), None)
    if inherited is None and not {"name", "format", "domain_fields"} <= item.keys():
        raise SourcesFileError(f"source '{key}' needs name, format and domain_fields")
    source = inherited or BlocklistSource(key, "", "csv", (), ())
    if "name" in item:
        source = replace(source, name=_text(item["name"], "name", 100))
    if "format" in item:
        if item["format"] not in FORMATS:
            raise SourcesFileError("'format' must be csv or json")
        source = replace(source, format=item["format"])
    if "domain_fields" in item:
        source = replace(
            source, domain_fields=_fields(item["domain_fields"], "domain_fields", allow_empty=False)
        )
    if "date_fields" in item:
        source = replace(
            source, date_fields=_fields(item["date_fields"], "date_fields", allow_empty=True)
        )
    if ("url" in item) == ("path" in item):
        raise SourcesFileError(f"source '{key}' needs exactly one of url or path")
    if "url" in item:
        return replace(source, url=_https_url(item["url"]), path=None)
    return replace(source, url=None, path=(base_dir / _text(item["path"], "path", 1024)).resolve())


def load_sources_file(path: Path) -> tuple[BlocklistSource, ...]:
    """Read and validate a ``BLOCKLIST_SOURCES_FILE``. Raises :class:`SourcesFileError`."""
    try:
        too_large = path.stat().st_size > MAX_SOURCES_FILE_BYTES
        text = "" if too_large else path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise SourcesFileError(f"cannot read sources file: {type(exc).__name__}") from None
    if too_large:
        raise SourcesFileError("sources file is too large")
    try:
        data = json.loads(text)
    except ValueError:
        raise SourcesFileError("sources file is not valid JSON") from None
    items = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_SOURCES:
        raise SourcesFileError(f"'sources' must be a list of 1 to {MAX_SOURCES} entries")
    sources = tuple(_parse_entry(item, path.resolve().parent) for item in items)
    keys = [source.key for source in sources]
    if len(set(keys)) != len(keys):
        raise SourcesFileError("source keys must be unique")
    return sources
