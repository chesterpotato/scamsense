"""Google Safe Browsing v5 lookups by hash prefix (``hashes.search``).

Google has deprecated the v4 APIs; v5 ``hashes.search`` is used instead. Only the 4-byte
SHA-256 prefixes of the domain's URL expressions are sent and the returned full hashes are
compared locally, so Google does not learn which domain was checked. The API key travels in
the ``X-Goog-Api-Key`` header, never in the URL, so it cannot leak through logged URLs or
exception messages. Without a key the check reports ``disabled``.

The Safe Browsing API is for non-commercial use only; commercial deployments must use the
Web Risk API instead.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re
import time
from collections.abc import Callable, Sequence

import httpx

from .cache import SingleFlight, TTLCache
from .httpfetch import FetchError, fetch
from .models import SafeBrowsingInfo

logger = logging.getLogger(__name__)

ENDPOINT = "https://safebrowsing.googleapis.com/v5/hashes:search"
API_HOST = "safebrowsing.googleapis.com"
THREAT_TYPES = frozenset(
    {"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"}
)
KNOWN_ATTRIBUTES = frozenset({"CANARY", "FRAME_ONLY"})
TIMEOUT_SECONDS = 4.0
MAX_RESPONSE_BYTES = 1_000_000
CACHE_MAX_ENTRIES = 10_000
# Google's cacheDuration is mandatory for positive answers; negative answers may be cached
# longer (at most 24 h), and the spec asks for 30 minutes.
DEFAULT_CACHE_SECONDS = 300.0
NEGATIVE_CACHE_SECONDS = 1800.0
MAX_CACHE_SECONDS = 86400.0
ERROR_CACHE_SECONDS = 120.0
MAX_HOST_EXPRESSIONS = 5
_DURATION_RE = re.compile(r"([0-9]{1,9}(?:\.[0-9]{1,9})?)s")


def url_expressions(hostname: str, registrable_domain: str) -> list[str]:
    """Host-suffix expressions for a bare domain (path ``/``), following the v5 URL rules:
    the exact hostname plus up to four hostnames starting at the eTLD+1 and adding leading
    labels one at a time."""
    labels = hostname.split(".")
    first = registrable_domain.count(".") + 1
    hosts = [hostname]
    for length in range(first, min(len(labels), first + 3) + 1):
        candidate = ".".join(labels[-length:])
        if candidate not in hosts:
            hosts.append(candidate)
    return [host + "/" for host in hosts[:MAX_HOST_EXPRESSIONS]]


def hash_prefix(expression: str) -> bytes:
    """First four bytes of SHA-256 of a URL expression."""
    return hashlib.sha256(expression.encode("utf-8")).digest()[:4]


def parse_cache_duration(value: object) -> float | None:
    """Parse a protobuf Duration string such as ``"300s"`` or ``"3.5s"``."""
    if isinstance(value, str) and (match := _DURATION_RE.fullmatch(value.strip())):
        return float(match.group(1))
    return None


def _decode_hash(value: object) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value.replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):
        return None


def _enforceable_threat(detail: object) -> str | None:
    if not isinstance(detail, dict):
        return None
    threat = detail.get("threatType")
    attributes = detail.get("attributes") or []
    if threat not in THREAT_TYPES or not isinstance(attributes, list):
        return None
    # Unknown attributes mean "discard this detail"; CANARY must not be enforced and
    # FRAME_ONLY applies to frames, while the extension asks about top-level pages.
    if attributes:
        return None
    return str(threat)


def parse_search_response(data: object, expressions: Sequence[str]) -> tuple[list[str], bool]:
    """Return (threat types whose full hash matches one of ``expressions``, whether the
    response contained any full hash at all). Raises ValueError for a malformed body."""
    if not isinstance(data, dict):
        raise ValueError("response is not a JSON object")
    full_hashes = data.get("fullHashes") or []
    if not isinstance(full_hashes, list):
        raise ValueError("fullHashes is not a list")
    wanted = {hashlib.sha256(expression.encode("utf-8")).digest() for expression in expressions}
    threats: set[str] = set()
    for item in full_hashes:
        if not isinstance(item, dict) or _decode_hash(item.get("fullHash")) not in wanted:
            continue
        details = item.get("fullHashDetails")
        for detail in details if isinstance(details, list) else []:
            if threat := _enforceable_threat(detail):
                threats.add(threat)
    return sorted(threats), bool(full_hashes)


class SafeBrowsingClient:
    """Cached, de-duplicated Safe Browsing checks; disabled when no API key is set."""

    def __init__(
        self,
        http: httpx.AsyncClient,
        api_key: str | None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._http = http
        self._api_key = api_key or None
        self._cache: TTLCache[str, SafeBrowsingInfo] = TTLCache(CACHE_MAX_ENTRIES, clock)
        self._inflight: SingleFlight[str, SafeBrowsingInfo] = SingleFlight()

    @property
    def enabled(self) -> bool:
        """True when an API key is configured."""
        return self._api_key is not None

    async def check(self, hostname: str, registrable_domain: str) -> tuple[SafeBrowsingInfo, bool]:
        """Check a validated hostname. Returns the result and whether it came from the cache.

        Never raises for upstream problems: they produce ``status="error"``.
        """
        api_key = self._api_key
        if api_key is None:
            return SafeBrowsingInfo(status="disabled"), False
        cached = self._cache.get(hostname)
        if cached is not None:
            return cached, True
        info = await self._inflight.run(
            hostname, lambda: self._check_and_cache(hostname, registrable_domain, api_key)
        )
        return info, False

    async def _check_and_cache(
        self, hostname: str, registrable_domain: str, api_key: str
    ) -> SafeBrowsingInfo:
        info, ttl = await self._query(url_expressions(hostname, registrable_domain), api_key)
        self._cache.set(hostname, info, ttl)
        return info

    async def _query(self, expressions: list[str], api_key: str) -> tuple[SafeBrowsingInfo, float]:
        prefixes = sorted({base64.b64encode(hash_prefix(e)).decode("ascii") for e in expressions})
        url = str(httpx.URL(ENDPOINT, params=[("hashPrefixes", p) for p in prefixes]))
        error = SafeBrowsingInfo(status="error")
        try:
            result = await fetch(
                self._http,
                url,
                max_bytes=MAX_RESPONSE_BYTES,
                timeout=TIMEOUT_SECONDS,
                max_redirects=0,
                allowed_host=lambda host: host == API_HOST,
                headers={"X-Goog-Api-Key": api_key, "Accept": "application/json"},
            )
        except FetchError as exc:
            logger.warning("Safe Browsing lookup failed: %s", str(exc).replace(api_key, "***"))
            return error, ERROR_CACHE_SECONDS
        if result.status_code != 200:
            logger.warning("Safe Browsing lookup failed: HTTP %d", result.status_code)
            return error, ERROR_CACHE_SECONDS
        try:
            data = json.loads(result.body)
            threats, has_full_hashes = parse_search_response(data, expressions)
        except ValueError:
            logger.warning("Safe Browsing returned a malformed response")
            return error, ERROR_CACHE_SECONDS
        duration = parse_cache_duration(data.get("cacheDuration"))
        if duration is None:
            duration = DEFAULT_CACHE_SECONDS
        if not has_full_hashes:
            duration = max(duration, NEGATIVE_CACHE_SECONDS)
        return SafeBrowsingInfo(status="ok", threats=threats), min(duration, MAX_CACHE_SECONDS)
