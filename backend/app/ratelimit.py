"""Per-client token-bucket rate limiting (spec section 6.2).

The limiter runs as ASGI middleware in front of routing, so malformed requests consume
tokens too and nothing (body parsing, upstream lookups) happens for a throttled client.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from .errors import error_response

logger = logging.getLogger(__name__)


class RateLimiter:
    """Token buckets keyed by client.

    Each key gets ``burst`` tokens (default: ``per_minute``) refilled continuously at
    ``per_minute`` tokens per minute. At most ``max_keys`` buckets are kept; the least
    recently seen one is dropped first, which bounds memory under address spraying.
    """

    def __init__(
        self,
        per_minute: int,
        *,
        burst: int | None = None,
        max_keys: int = 50_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if per_minute < 1:
            raise ValueError("per_minute must be positive")
        self.capacity = float(burst if burst is not None else per_minute)
        self.rate = per_minute / 60.0
        self._max_keys = max_keys
        self._clock = clock
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def acquire(self, key: str) -> float:
        """Take one token for ``key``.

        Returns 0 when the call is allowed, otherwise the number of seconds until a token
        becomes available (nothing is taken in that case).
        """
        now = self._clock()
        tokens, updated = self._buckets.get(key, (self.capacity, now))
        tokens = min(self.capacity, tokens + (now - updated) * self.rate)
        wait = 0.0
        if tokens >= 1.0:
            tokens -= 1.0
        else:
            wait = (1.0 - tokens) / self.rate
        self._buckets[key] = (tokens, now)
        self._buckets.move_to_end(key)
        if len(self._buckets) > self._max_keys:
            self._buckets.popitem(last=False)
        return wait


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def client_ip(scope: Scope, trusted_proxy_hops: int) -> str:
    """Return the client address a request is attributed to.

    With ``trusted_proxy_hops == 0`` this is the TCP peer. Behind N trusted reverse proxies
    that each append the address they received the request from to ``X-Forwarded-For``,
    the client is the N-th entry from the right. Entries further left are supplied by the
    client and could be forged, so they are never used; if the header has fewer entries
    than expected the peer address is used (fail closed: one shared bucket).
    """
    client = scope.get("client")
    peer = client[0] if client else ""
    if trusted_proxy_hops <= 0:
        return peer
    hops = [
        part.strip()
        for value in Headers(scope=scope).getlist("x-forwarded-for")
        for part in value.split(",")
        if part.strip()
    ]
    if len(hops) < trusted_proxy_hops:
        return peer
    candidate = hops[-trusted_proxy_hops]
    return candidate if _is_ip(candidate) else peer


def bucket_key(ip: str) -> str:
    """Rate-limit IPv4 clients per address and IPv6 clients per /64 (one subscriber)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


class RateLimitMiddleware:
    """Applies a :class:`RateLimiter` per exact path; answers 429 with ``Retry-After``."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        limiters: Mapping[str, RateLimiter],
        trusted_proxy_hops: int = 0,
        methods: Mapping[str, frozenset[str]] | None = None,
    ) -> None:
        self.app = app
        self._limiters = dict(limiters)
        # Only the route's own methods count (POST /reputation, GET/HEAD /blocklist).
        self._methods = dict(methods or {})
        self._trusted_proxy_hops = trusted_proxy_hops

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] != "OPTIONS":
            path = scope["path"].rstrip("/")
            limiter = self._limiters.get(path)
            allowed = self._methods.get(path)
            if limiter is not None and (allowed is None or scope["method"] in allowed):
                key = bucket_key(client_ip(scope, self._trusted_proxy_hops))
                wait = limiter.acquire(key)
                if wait > 0:
                    logger.debug("rate limit exceeded on %s", scope["path"])
                    response = error_response(
                        429, "rate_limited", headers={"Retry-After": str(math.ceil(wait))}
                    )
                    await response(scope, receive, send)
                    return
        await self.app(scope, receive, send)
