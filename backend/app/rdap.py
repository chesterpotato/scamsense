"""RDAP domain lookups: registration date, registrar and status (spec sections 6.1-6.3).

SSRF design: RDAP base URLs come only from the IANA bootstrap registry
(``https://data.iana.org/rdap/dns.json``; refreshed daily, with the snapshot shipped in
``app/data/rdap_dns.json`` as fallback). Every host that is contacted, redirect targets
included, must be an RDAP host listed there; only ``https`` is followed (at most three
redirects) and the queried domain only ever appears percent-encoded in the URL path.

Registries such as TWNIC forbid high-volume automated querying, so results are cached
(ok 7 d, not found 1 d, error 10 min), concurrent identical lookups share one request,
outgoing requests per RDAP host are throttled, and nothing is ever pre-fetched.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx

from .cache import SingleFlight, TTLCache
from .httpfetch import FetchError, check_url, fetch
from .models import RdapInfo, RdapStatus
from .ratelimit import RateLimiter
from .timeutil import format_utc, parse_utc

logger = logging.getLogger(__name__)

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BUNDLED_BOOTSTRAP_PATH = Path(__file__).resolve().parent / "data" / "rdap_dns.json"
BOOTSTRAP_MAX_AGE = 24 * 3600.0
BOOTSTRAP_RETRY_AFTER = 3600.0
BOOTSTRAP_TIMEOUT = 15.0
MAX_BOOTSTRAP_BYTES = 2_000_000

MAX_RESPONSE_BYTES = 1_000_000
MAX_REDIRECTS = 3
CACHE_MAX_ENTRIES = 10_000
CACHE_TTL: Mapping[str, float] = {
    "ok": 7 * 86400.0,
    # Short: a name looked up before it is registered must not hide its young age later.
    "not_found": 600.0,
    "unsupported": 86400.0,
    "error": 600.0,
}
# Politeness ceiling per RDAP server: bursts of 10, then one request per second.
HOST_REQUESTS_PER_MIN = 60
HOST_BURST = 10

MAX_REGISTRAR_LENGTH = 200
MAX_STATUSES = 20
_EARLIEST_REGISTRATION = datetime(1985, 1, 1, tzinfo=UTC)
_TLD_RE = re.compile(r"[a-z0-9-]{1,63}")
_STATUS_RE = re.compile(r"[a-z][a-z ]{0,63}")


@dataclass(frozen=True)
class RdapRecord:
    """Cached outcome of one lookup; the age is derived at response time."""

    status: RdapStatus
    source: str | None = None
    created: datetime | None = None
    registrar: str | None = None
    statuses: tuple[str, ...] = ()

    def to_info(self, now: datetime) -> RdapInfo:
        """Convert to the API model, computing ``age_days`` relative to ``now``."""
        created = self.created
        if created is not None and created > now + timedelta(days=1):
            created = None  # a registration date in the future is bogus
        return RdapInfo(
            status=self.status,
            created=format_utc(created) if created else None,
            age_days=max(0, (now - created).days) if created else None,
            registrar=self.registrar,
            statuses=list(self.statuses),
            source=self.source,
        )


def _clean_text(value: str, max_length: int) -> str | None:
    """Replace control and format characters (newlines, bidi overrides) with spaces,
    collapse whitespace and truncate."""
    text = "".join(" " if unicodedata.category(ch)[0] == "C" else ch for ch in value)
    text = " ".join(text.split())[:max_length]
    return text or None


def _normalize_status(value: object) -> str | None:
    """``client hold`` stays as is; EPP-style ``clientHold`` becomes ``client hold``."""
    if not isinstance(value, str):
        return None
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", value.strip())
    text = " ".join(spaced.lower().split())
    return text if _STATUS_RE.fullmatch(text) else None


def _registration_date(events: object) -> datetime | None:
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        action = event.get("eventAction")
        if isinstance(action, str) and action.strip().lower() == "registration":
            created = parse_utc(event.get("eventDate"))
            return created if created and created >= _EARLIEST_REGISTRATION else None
    return None


def _registrar_name(entities: object) -> str | None:
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles")
        if not isinstance(roles, list) or "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if not (isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list)):
            return None
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                name = prop[3]
                return _clean_text(name, MAX_REGISTRAR_LENGTH) if isinstance(name, str) else None
        return None
    return None


def parse_domain_response(data: object, source: str) -> RdapRecord:
    """Extract registration date, registrar and statuses from an RDAP domain object.

    Raises ValueError if ``data`` is not a JSON object. Missing or malformed members simply
    yield None / empty values: only well-formed data reaches the client.
    """
    if not isinstance(data, dict):
        raise ValueError("RDAP response is not a JSON object")
    raw_statuses = data.get("status")
    statuses: list[str] = []
    if isinstance(raw_statuses, list):
        for value in raw_statuses:
            status = _normalize_status(value)
            if status and status not in statuses:
                statuses.append(status)
    return RdapRecord(
        status="ok",
        source=source,
        created=_registration_date(data.get("events")),
        registrar=_registrar_name(data.get("entities")),
        statuses=tuple(statuses[:MAX_STATUSES]),
    )


def _first_valid_base_url(urls: list[object]) -> str | None:
    for url in urls:
        if not isinstance(url, str):
            continue
        try:
            check_url(url)
        except FetchError:
            continue
        parts = urlsplit(url)
        if not parts.query and not parts.fragment:
            return url if url.endswith("/") else url + "/"
    return None


def parse_bootstrap(data: object) -> dict[str, str]:
    """Map each TLD (ASCII) to its first acceptable RDAP base URL.

    Services whose URLs are not plain ``https`` (e.g. ``http://rdap.nic.mg/``) are skipped,
    so those TLDs report ``unsupported``. Raises ValueError if nothing usable is found.
    """
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        raise ValueError("not an RDAP bootstrap registry")
    mapping: dict[str, str] = {}
    for service in data["services"]:
        if not (
            isinstance(service, list)
            and len(service) >= 2
            and isinstance(service[0], list)
            and isinstance(service[1], list)
        ):
            continue
        base = _first_valid_base_url(service[1])
        if base is None:
            continue
        for tld in service[0]:
            if isinstance(tld, str) and _TLD_RE.fullmatch(tld.lower()):
                mapping[tld.lower()] = base
    if not mapping:
        raise ValueError("RDAP bootstrap registry has no usable services")
    return mapping


def _hosts(base_urls: Iterable[str]) -> frozenset[str]:
    return frozenset(host for url in base_urls if (host := urlsplit(url).hostname))


class RdapBootstrap:
    """TLD -> RDAP base URL map, refreshed from IANA in the background at most once a day."""

    def __init__(
        self,
        http: httpx.AsyncClient,
        mapping: Mapping[str, str],
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._http = http
        self._clock = clock
        self._mapping = dict(mapping)
        self._hosts = _hosts(self._mapping.values())
        self._next_refresh = 0.0
        self._refresh_task: asyncio.Task[bool] | None = None

    @classmethod
    def from_bundled(
        cls,
        http: httpx.AsyncClient,
        path: Path = BUNDLED_BOOTSTRAP_PATH,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> RdapBootstrap:
        """Start from the bootstrap snapshot shipped with the backend."""
        try:
            mapping = parse_bootstrap(json.loads(path.read_bytes()))
        except (OSError, ValueError):
            logger.warning("bundled RDAP bootstrap file is missing or invalid")
            mapping = {}
        return cls(http, mapping, clock=clock)

    def base_url(self, tld: str) -> str | None:
        """RDAP base URL for ``tld`` (ASCII, lower-case), or None if the TLD has none."""
        return self._mapping.get(tld)

    def is_rdap_host(self, host: str) -> bool:
        """True if ``host`` serves RDAP for some TLD according to the bootstrap registry."""
        return host.lower() in self._hosts

    def schedule_refresh(self) -> None:
        """Start a background refresh when the data is due and no refresh is running."""
        if self._refresh_task is not None and not self._refresh_task.done():
            return
        if self._clock() < self._next_refresh:
            return
        self._refresh_task = asyncio.create_task(self.refresh(), name="rdap-bootstrap-refresh")

    async def aclose(self) -> None:
        """Cancel a background refresh that is still running (called at shutdown)."""
        task = self._refresh_task
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def refresh(self) -> bool:
        """Download the IANA registry; on failure keep the current map and retry later."""
        self._next_refresh = self._clock() + BOOTSTRAP_RETRY_AFTER
        try:
            result = await fetch(
                self._http,
                BOOTSTRAP_URL,
                max_bytes=MAX_BOOTSTRAP_BYTES,
                timeout=BOOTSTRAP_TIMEOUT,
                max_redirects=1,
                allowed_host=lambda host: host == "data.iana.org",
            )
            if result.status_code != 200:
                raise FetchError(f"HTTP {result.status_code}")
            mapping = parse_bootstrap(json.loads(result.body))
        except (FetchError, ValueError) as exc:
            logger.warning("RDAP bootstrap refresh failed (%s); keeping the current copy", exc)
            return False
        self._mapping = mapping
        self._hosts = _hosts(mapping.values())
        self._next_refresh = self._clock() + BOOTSTRAP_MAX_AGE
        logger.info("RDAP bootstrap refreshed: %d TLDs", len(mapping))
        return True


class RdapClient:
    """Cached, de-duplicated RDAP lookups for validated registrable domains."""

    def __init__(
        self,
        http: httpx.AsyncClient,
        bootstrap: RdapBootstrap,
        *,
        timeout: float = 6.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._http = http
        self._bootstrap = bootstrap
        self._timeout = timeout
        self._cache: TTLCache[str, RdapRecord] = TTLCache(CACHE_MAX_ENTRIES, clock)
        self._inflight: SingleFlight[str, RdapRecord] = SingleFlight()
        self._host_limiter = RateLimiter(HOST_REQUESTS_PER_MIN, burst=HOST_BURST, clock=clock)

    async def lookup(self, domain: str) -> tuple[RdapRecord, bool]:
        """Look up ``domain`` (validated ASCII registrable domain).

        Returns the record and whether it was served from the cache. Never raises for
        upstream problems: they produce ``status="error"``.
        """
        cached = self._cache.get(domain)
        if cached is not None:
            return cached, True
        record = await self._inflight.run(domain, lambda: self._lookup_and_cache(domain))
        return record, False

    async def _lookup_and_cache(self, domain: str) -> RdapRecord:
        record, cacheable = await self._query(domain)
        if cacheable:
            self._cache.set(domain, record, CACHE_TTL[record.status])
        return record

    async def _query(self, domain: str) -> tuple[RdapRecord, bool]:
        self._bootstrap.schedule_refresh()
        base = self._bootstrap.base_url(domain.rsplit(".", 1)[-1])
        if base is None:
            return RdapRecord(status="unsupported"), True
        host = urlsplit(base).hostname or ""
        if self._host_limiter.acquire(host) > 0:
            # Local throttling is transient: report an error without caching it.
            logger.warning("RDAP requests to %s are being throttled", host)
            return RdapRecord(status="error", source=base), False
        try:
            result = await fetch(
                self._http,
                base + "domain/" + quote(domain, safe=""),
                max_bytes=MAX_RESPONSE_BYTES,
                timeout=self._timeout,
                max_redirects=MAX_REDIRECTS,
                allowed_host=self._bootstrap.is_rdap_host,
                headers={"Accept": "application/rdap+json, application/json;q=0.9"},
            )
        except FetchError as exc:
            logger.warning("RDAP query to %s failed: %s", host, exc)
            return RdapRecord(status="error", source=base), True
        if result.status_code == 404:
            return RdapRecord(status="not_found", source=base), True
        if result.status_code != 200:
            logger.warning("RDAP query to %s returned HTTP %d", host, result.status_code)
            return RdapRecord(status="error", source=base), True
        try:
            return parse_domain_response(json.loads(result.body), base), True
        except ValueError:
            logger.warning("RDAP response from %s is not valid JSON", host)
            return RdapRecord(status="error", source=base), True
