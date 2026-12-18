"""Hardened outbound HTTP GET, shared by RDAP, Safe Browsing and blocklist downloads.

SSRF and resource-exhaustion defences (spec section 6.2):

* only ``https`` URLs on the default port; IP-literal hosts and URLs with user info are
  refused, and callers can restrict hosts further with an allow-list predicate;
* redirects are followed manually (at most ``max_redirects``) and every hop is re-checked;
* one total deadline per request, however slowly the server sends data;
* the decoded body is capped, which also stops decompression bombs;
* proxy and ``.netrc`` settings from the environment are ignored;
* errors carry a short generic reason and never the URL, which may contain a queried domain.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from . import __version__

USER_AGENT = f"ScamSense-backend/{__version__}"
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class FetchError(Exception):
    """An outbound request failed. ``str(exc)`` is a short reason that is safe to log."""


@dataclass(frozen=True)
class FetchResult:
    """A completed response (any status code) with its body read in full."""

    status_code: int
    body: bytes
    url: str
    content_type: str


def create_http_client(
    *, force_ipv4: bool = True, transport: httpx.AsyncBaseTransport | None = None
) -> httpx.AsyncClient:
    """Create the shared outbound client.

    ``force_ipv4`` binds outgoing sockets to an IPv4 address: some registries' IPv6 routes
    were observed to hang for 25 s. Tests pass an ``httpx.MockTransport`` as ``transport``.
    """
    if transport is None:
        transport = httpx.AsyncHTTPTransport(
            local_address="0.0.0.0" if force_ipv4 else None,
            retries=0,
            limits=httpx.Limits(max_connections=50, max_keepalive_connections=10),
        )
    return httpx.AsyncClient(
        transport=transport,
        follow_redirects=False,
        trust_env=False,
        timeout=httpx.Timeout(10.0, connect=3.0),
        headers={"User-Agent": USER_AGENT},
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def check_url(url: str, allowed_host: Callable[[str], bool] | None = None) -> str:
    """Return the host of ``url`` if it may be fetched, otherwise raise :class:`FetchError`."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise FetchError("malformed URL") from None
    host = parts.hostname
    if parts.scheme != "https" or not host:
        raise FetchError("only https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise FetchError("URLs with user info are not allowed")
    if port not in (None, 443):
        raise FetchError("non-default ports are not allowed")
    if _is_ip_literal(host):
        raise FetchError("IP address hosts are not allowed")
    if allowed_host is not None and not allowed_host(host):
        raise FetchError("host is not allowed")
    return host


async def _read_body(response: httpx.Response, max_bytes: int) -> bytes:
    declared = response.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise FetchError("response too large")
    body = bytearray()
    async for chunk in response.aiter_bytes():
        body += chunk
        if len(body) > max_bytes:
            raise FetchError("response too large")
    return bytes(body)


async def _fetch(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int,
    max_redirects: int,
    allowed_host: Callable[[str], bool] | None,
    headers: Mapping[str, str] | None,
) -> FetchResult:
    current = url
    for _ in range(max_redirects + 1):
        check_url(current, allowed_host)
        async with client.stream("GET", current, headers=headers) as response:
            if response.status_code in _REDIRECT_STATUSES:
                location = response.headers.get("location")
                if not location:
                    raise FetchError("redirect without a Location header")
                current = urljoin(current, location)
                continue
            body = await _read_body(response, max_bytes)
            return FetchResult(
                status_code=response.status_code,
                body=body,
                url=current,
                content_type=response.headers.get("content-type", ""),
            )
    raise FetchError("too many redirects")


async def fetch(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int,
    timeout: float,
    max_redirects: int = 3,
    allowed_host: Callable[[str], bool] | None = None,
    headers: Mapping[str, str] | None = None,
) -> FetchResult:
    """GET ``url`` under the rules in the module docstring.

    Non-2xx responses are returned, not raised; network failures, timeouts, refused URLs or
    redirects and oversized bodies raise :class:`FetchError`.
    """
    try:
        async with asyncio.timeout(timeout):
            return await _fetch(
                client,
                url,
                max_bytes=max_bytes,
                max_redirects=max_redirects,
                allowed_host=allowed_host,
                headers=headers,
            )
    except TimeoutError:
        raise FetchError("timed out") from None
    except httpx.HTTPError as exc:
        # The class name ("ConnectError", "ReadTimeout", ...) is informative and URL-free.
        raise FetchError(type(exc).__name__) from None
