"""SSRF and resource limits of the shared outbound fetcher."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.httpfetch import FetchError, check_url, fetch

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize(
    "url",
    [
        "http://rdap.example.net/domain/x.com",
        "ftp://rdap.example.net/",
        "file:///etc/passwd",
        "https://rdap.example.net:8443/",
        "https://user:pw@rdap.example.net/",
        "https://user@rdap.example.net/",
        "https://127.0.0.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/",
        "https:///nohost",
        "https://rdap.example.net:99999/",
    ],
)
def test_check_url_refuses(url: str) -> None:
    with pytest.raises(FetchError):
        check_url(url)


def test_check_url_allow_list() -> None:
    assert check_url("https://rdap.example.net/x", lambda h: h == "rdap.example.net")
    assert check_url("https://rdap.example.net:443/x") == "rdap.example.net"
    with pytest.raises(FetchError):
        check_url("https://evil.example.org/x", lambda h: h == "rdap.example.net")


async def test_follows_allowed_redirects(upstream) -> None:
    upstream.add(
        "https://a.example.net/start",
        httpx.Response(302, headers={"Location": "https://b.example.net/next"}),
    )
    upstream.add("https://b.example.net/next", httpx.Response(200, content=b"done"))
    async with upstream.client() as client:
        result = await fetch(client, "https://a.example.net/start", max_bytes=100, timeout=5)
    assert (result.status_code, result.body, result.url) == (
        200,
        b"done",
        "https://b.example.net/next",
    )


async def test_relative_redirect(upstream) -> None:
    upstream.add("https://a.example.net/x", httpx.Response(301, headers={"Location": "/y"}))
    upstream.add("https://a.example.net/y", httpx.Response(200, content=b"ok"))
    async with upstream.client() as client:
        result = await fetch(client, "https://a.example.net/x", max_bytes=100, timeout=5)
    assert result.body == b"ok"


@pytest.mark.parametrize(
    "location",
    [
        "http://a.example.net/plain",
        "https://127.0.0.1/admin",
        "https://a.example.net:8080/",
        "https://evil.example.org/",
        "https://user:pw@a.example.net/",
    ],
)
async def test_refuses_unsafe_redirects(upstream, location: str) -> None:
    upstream.add("https://a.example.net/start", httpx.Response(302, headers={"Location": location}))
    async with upstream.client() as client:
        with pytest.raises(FetchError):
            await fetch(
                client,
                "https://a.example.net/start",
                max_bytes=100,
                timeout=5,
                allowed_host=lambda host: host == "a.example.net",
            )
    assert len(upstream.requests) == 1  # the unsafe target was never contacted


async def test_redirect_limit(upstream) -> None:
    for i in range(5):
        upstream.add(
            f"https://a.example.net/{i}",
            httpx.Response(302, headers={"Location": f"https://a.example.net/{i + 1}"}),
        )
    async with upstream.client() as client:
        with pytest.raises(FetchError, match="too many redirects"):
            await fetch(
                client, "https://a.example.net/0", max_bytes=100, timeout=5, max_redirects=3
            )
    assert len(upstream.requests) == 4


async def test_redirect_without_location(upstream) -> None:
    upstream.add("https://a.example.net/x", httpx.Response(302))
    async with upstream.client() as client:
        with pytest.raises(FetchError):
            await fetch(client, "https://a.example.net/x", max_bytes=100, timeout=5)


async def test_declared_body_too_large(upstream) -> None:
    upstream.add("https://a.example.net/x", httpx.Response(200, content=b"x" * 101))
    async with upstream.client() as client:
        with pytest.raises(FetchError, match="too large"):
            await fetch(client, "https://a.example.net/x", max_bytes=100, timeout=5)


async def test_streamed_body_too_large(upstream) -> None:
    async def chunks():
        for _ in range(100):
            yield b"x" * 10

    upstream.add("https://a.example.net/x", lambda _r: httpx.Response(200, content=chunks()))
    async with upstream.client() as client:
        with pytest.raises(FetchError, match="too large"):
            await fetch(client, "https://a.example.net/x", max_bytes=100, timeout=5)


async def test_total_timeout(upstream) -> None:
    async def slow(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200)

    upstream.add("https://a.example.net/slow", slow)
    async with upstream.client() as client:
        with pytest.raises(FetchError, match="timed out"):
            await fetch(client, "https://a.example.net/slow", max_bytes=100, timeout=0.05)


async def test_transport_errors_are_generic(upstream) -> None:
    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection to secret-domain.example failed", request=request)

    upstream.add("https://a.example.net/secret-domain.example", broken)
    async with upstream.client() as client:
        with pytest.raises(FetchError) as info:
            await fetch(
                client, "https://a.example.net/secret-domain.example", max_bytes=10, timeout=5
            )
    assert str(info.value) == "ConnectError"
    assert info.value.__cause__ is None and info.value.__suppress_context__


async def test_non_2xx_is_returned(upstream) -> None:
    upstream.add("https://a.example.net/x", httpx.Response(404))
    async with upstream.client() as client:
        result = await fetch(client, "https://a.example.net/x", max_bytes=10, timeout=5)
    assert result.status_code == 404 and result.body == b""


async def test_outbound_client_settings(upstream) -> None:
    upstream.add("https://a.example.net/x", httpx.Response(200))
    async with upstream.client() as client:
        assert client.follow_redirects is False
        assert client.trust_env is False
        await fetch(client, "https://a.example.net/x", max_bytes=10, timeout=5)
    assert upstream.requests[0].headers["user-agent"].startswith("ScamSense-backend/")
