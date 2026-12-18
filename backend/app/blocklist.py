"""165 blocklist: background refresh, snapshots, hashed export and lookups (spec section 6.1).

Sources are fetched at start-up and every ``BLOCKLIST_REFRESH_HOURS`` by a background task;
start-up never waits for them (lookups report ``unavailable`` until the first snapshot).
Each source's parsed entries are stored in ``BLOCKLIST_CACHE_DIR``, so a failed download
falls back to the last good copy of that source, also across restarts.

The export contains only the sorted 32-bit SHA-256 prefixes of registrable domains, so the
extension matches locally without revealing which sites the user visits.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import struct
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit

import httpx

from .blocklist_parser import SourceParseError, parse_source
from .httpfetch import FetchError, fetch
from .models import BlocklistInfo
from .protected import ProtectedDomains
from .psl import PublicSuffixList
from .sources import BlocklistSource
from .timeutil import format_utc, parse_utc, utcnow

logger = logging.getLogger(__name__)

PREFIX_FORMAT = "sha256-prefix32-sorted-base64"
STORE_FILE_NAME = "blocklist-sources.json"
STORE_FORMAT_VERSION = 1
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_STORE_BYTES = 256 * 1024 * 1024
DOWNLOAD_TIMEOUT = 120.0
RETRY_AFTER_FAILURE = 30 * 60.0
_STORED_DOMAIN_RE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


@dataclass(frozen=True)
class SourceData:
    """Parsed entries of one source (registrable domain -> listing date) and fetch time."""

    key: str
    name: str
    fetched_at: datetime
    entries: Mapping[str, date | None]


@dataclass(frozen=True)
class SourceCount:
    """Number of domains a source contributes to a snapshot."""

    key: str
    name: str
    count: int


@dataclass(frozen=True)
class BlocklistSnapshot:
    """Immutable merged view of all sources, replaced atomically on every refresh."""

    updated_at: datetime
    domains: Mapping[str, tuple[str, ...]]
    sources: tuple[SourceCount, ...]
    prefixes: bytes
    version: str
    window_months: int
    dropped_protected: int
    body: bytes
    etag: str

    @property
    def prefix_count(self) -> int:
        """Number of 32-bit prefixes in the export."""
        return len(self.prefixes) // 4


def domain_prefix(domain: str) -> int:
    """First four bytes of SHA-256(UTF-8 domain), read as a big-endian unsigned integer."""
    return int.from_bytes(hashlib.sha256(domain.encode("utf-8")).digest()[:4], "big")


def pack_prefixes(domains: Iterable[str]) -> bytes:
    """Sorted, de-duplicated prefixes as a big-endian uint32 array."""
    values = sorted({domain_prefix(domain) for domain in domains})
    return struct.pack(f">{len(values)}I", *values)


def window_start(now: datetime, months: int) -> date:
    """First day of the month ``months`` months before the month of ``now``.

    Month granularity keeps ROC year-month entries (e.g. 11412) and full dates consistent.
    """
    index = now.year * 12 + now.month - 1 - months
    return date(index // 12, index % 12 + 1, 1)


def build_snapshot(
    source_data: Sequence[SourceData],
    *,
    protected: ProtectedDomains,
    window_months: int,
    now: datetime,
    updated_at: datetime,
) -> BlocklistSnapshot:
    """Merge sources, keep entries listed since :func:`window_start` (undated entries are
    kept), drop protected domains, and pre-serialize the ``/api/v1/blocklist`` body."""
    cutoff = window_start(now, window_months)
    listed: dict[str, list[str]] = {}
    dropped: set[str] = set()
    counts: list[SourceCount] = []
    for source in source_data:
        count = 0
        for domain, listed_on in source.entries.items():
            if listed_on is not None and listed_on < cutoff:
                continue
            if domain in protected:
                dropped.add(domain)
                continue
            listed.setdefault(domain, []).append(source.key)
            count += 1
        counts.append(SourceCount(source.key, source.name, count))
    if dropped:
        logger.debug("protected domains dropped from the blocklist: %s", sorted(dropped))
    prefixes = pack_prefixes(listed)
    version = hashlib.sha256(prefixes).hexdigest()[:16]
    sources_json = [{"key": c.key, "name": c.name, "count": c.count} for c in counts]
    body = json.dumps(
        {
            "version": version,
            "updated_at": format_utc(updated_at),
            "format": PREFIX_FORMAT,
            "count": len(prefixes) // 4,
            "window_months": window_months,
            "sources": sources_json,
            "prefixes": base64.b64encode(prefixes).decode("ascii"),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    # Weak validator over the content only: a refresh that changes nothing but updated_at
    # keeps the ETag, so extensions get 304 instead of re-downloading the same prefixes.
    content = json.dumps([version, window_months, sources_json], ensure_ascii=False)
    etag = 'W/"' + hashlib.sha256(content.encode("utf-8")).hexdigest()[:32] + '"'
    return BlocklistSnapshot(
        updated_at=updated_at,
        domains=MappingProxyType({domain: tuple(keys) for domain, keys in listed.items()}),
        sources=tuple(counts),
        prefixes=prefixes,
        version=version,
        window_months=window_months,
        dropped_protected=len(dropped),
        body=body,
        etag=etag,
    )


def save_sources(path: Path, sources: Iterable[SourceData]) -> None:
    """Persist parsed sources atomically (write to a temporary file, then rename)."""
    payload = {
        "format_version": STORE_FORMAT_VERSION,
        "sources": [
            {
                "key": source.key,
                "name": source.name,
                "fetched_at": format_utc(source.fetched_at),
                "entries": {
                    domain: listed_on.isoformat() if listed_on else None
                    for domain, listed_on in sorted(source.entries.items())
                },
            }
            for source in sources
        ],
    }
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8"
    )
    os.replace(temporary, path)


def _stored_entries(raw: object) -> dict[str, date | None]:
    entries: dict[str, date | None] = {}
    if not isinstance(raw, dict):
        return entries
    for domain, listed_on in raw.items():
        if not (isinstance(domain, str) and len(domain) <= 253):
            continue
        if not _STORED_DOMAIN_RE.fullmatch(domain):
            continue
        if listed_on is None:
            entries[domain] = None
        elif isinstance(listed_on, str):
            try:
                entries[domain] = date.fromisoformat(listed_on)
            except ValueError:
                continue
    return entries


def load_sources(path: Path, known_keys: Iterable[str]) -> list[SourceData]:
    """Read sources saved by :func:`save_sources`, ignoring unknown keys and bad entries."""
    if not path.exists() or path.stat().st_size > MAX_STORE_BYTES:
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format_version") != STORE_FORMAT_VERSION:
        return []
    keys = set(known_keys)
    loaded: list[SourceData] = []
    for item in data.get("sources") or []:
        if not isinstance(item, dict) or item.get("key") not in keys:
            continue
        fetched_at = parse_utc(item.get("fetched_at"))
        name = item.get("name")
        if fetched_at is None or not isinstance(name, str):
            continue
        entries = _stored_entries(item.get("entries"))
        loaded.append(SourceData(item["key"], name, fetched_at, entries))
    return loaded


def _read_file(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SourceParseError("file too large")
    return data


class BlocklistService:
    """Owns the current snapshot and keeps it fresh."""

    def __init__(
        self,
        sources: Sequence[BlocklistSource],
        *,
        http: httpx.AsyncClient,
        psl: PublicSuffixList,
        protected: ProtectedDomains,
        cache_dir: Path,
        window_months: int = 12,
        refresh_hours: float = 12.0,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self._sources = tuple(sources)
        self._http = http
        self._psl = psl
        self._protected = protected
        self._store_path = cache_dir / STORE_FILE_NAME
        self._window_months = window_months
        self._refresh_seconds = refresh_hours * 3600.0
        self._now = now
        self._data: dict[str, SourceData] = {}
        self._snapshot: BlocklistSnapshot | None = None
        self._lock = asyncio.Lock()

    @property
    def snapshot(self) -> BlocklistSnapshot | None:
        """The current snapshot, or None until the first successful load."""
        return self._snapshot

    def lookup(self, registrable_domain: str) -> BlocklistInfo:
        """Whether a registrable domain is listed, and by which sources."""
        snapshot = self._snapshot
        if snapshot is None:
            return BlocklistInfo(status="unavailable")
        sources = snapshot.domains.get(registrable_domain, ())
        return BlocklistInfo(
            status="ok",
            listed=bool(sources),
            sources=list(sources),
            updated_at=format_utc(snapshot.updated_at),
        )

    async def run(self) -> None:
        """Background task: serve the last good copy, then refresh periodically."""
        await self.load_cached()
        # A saved copy that is still fresh is not downloaded again after a restart.
        await asyncio.sleep(self._seconds_until_due())
        while True:
            try:
                complete = await self.refresh()
            except Exception as exc:  # the task must survive any unexpected failure
                logger.error("blocklist refresh crashed: %s", type(exc).__name__)
                complete = False
            await asyncio.sleep(self._refresh_seconds if complete else RETRY_AFTER_FAILURE)

    def _seconds_until_due(self) -> float:
        if len(self._data) < len(self._sources):
            return 0.0
        oldest = min(source.fetched_at for source in self._data.values())
        return max(0.0, self._refresh_seconds - (self._now() - oldest).total_seconds())

    async def load_cached(self) -> bool:
        """Load the sources saved by the previous refresh, if any."""
        try:
            stored = await asyncio.to_thread(
                load_sources, self._store_path, [source.key for source in self._sources]
            )
        except (OSError, ValueError) as exc:
            logger.warning("cannot read the saved blocklist (%s)", type(exc).__name__)
            return False
        if not stored:
            return False
        async with self._lock:
            self._data = {source.key: source for source in stored}
            await self._rebuild(updated_at=max(source.fetched_at for source in stored))
        return True

    async def refresh(self) -> bool:
        """Fetch and parse every source. Returns True when all of them succeeded."""
        async with self._lock:
            results = await asyncio.gather(*(self._fetch_source(s) for s in self._sources))
            fresh = [data for data in results if data is not None]
            for data in fresh:
                self._data[data.key] = data
            if not self._data:
                return False
            await self._rebuild(updated_at=self._now())
            if fresh:
                try:
                    await asyncio.to_thread(save_sources, self._store_path, self._data.values())
                except OSError as exc:
                    logger.warning("cannot save the blocklist (%s)", type(exc).__name__)
            return len(fresh) == len(self._sources)

    async def _download(self, source: BlocklistSource) -> bytes:
        if source.path is not None:
            return await asyncio.to_thread(_read_file, source.path, MAX_SOURCE_BYTES)
        if source.url is None:
            raise SourceParseError("source has neither url nor path")
        host = urlsplit(source.url).hostname
        # Redirects may only stay on the configured host.
        result = await fetch(
            self._http,
            source.url,
            max_bytes=MAX_SOURCE_BYTES,
            timeout=DOWNLOAD_TIMEOUT,
            allowed_host=lambda candidate: candidate == host,
        )
        if result.status_code != 200:
            raise FetchError(f"HTTP {result.status_code}")
        return result.body

    async def _fetch_source(self, source: BlocklistSource) -> SourceData | None:
        try:
            raw = await self._download(source)
            parsed = await asyncio.to_thread(
                parse_source,
                raw,
                fmt=source.format,
                domain_fields=source.domain_fields,
                date_fields=source.date_fields,
                psl=self._psl,
            )
        except (FetchError, OSError, SourceParseError) as exc:
            logger.warning(
                "blocklist source %s unavailable (%s); keeping its last good copy", source.key, exc
            )
            return None
        stats = parsed.stats
        logger.info(
            "blocklist source %s: %d rows, %d accepted (%d undated), %d invalid and %d IP rows"
            " skipped, %d registrable domains",
            source.key,
            stats.rows,
            stats.accepted,
            stats.undated,
            stats.invalid,
            stats.ip,
            len(parsed.entries),
        )
        return SourceData(source.key, source.name, self._now(), parsed.entries)

    async def _rebuild(self, *, updated_at: datetime) -> None:
        snapshot = await asyncio.to_thread(
            build_snapshot,
            list(self._data.values()),
            protected=self._protected,
            window_months=self._window_months,
            now=self._now(),
            updated_at=updated_at,
        )
        self._snapshot = snapshot
        logger.info(
            "blocklist ready: %d domains (%d prefixes, version %s); %d protected domains dropped",
            len(snapshot.domains),
            snapshot.prefix_count,
            snapshot.version,
            snapshot.dropped_protected,
        )
