"""Safe Browsing v5 hashes.search client (mocked; the API key never appears in URLs or logs)."""

from __future__ import annotations

import base64
import hashlib
import logging

import httpx
import pytest

from app.safebrowsing import (
    ENDPOINT,
    SafeBrowsingClient,
    hash_prefix,
    parse_cache_duration,
    parse_search_response,
    url_expressions,
)

API_KEY = "AIzaTestKey_0123456789-abcdef"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def full_hash(expression: str, urlsafe: bool = False) -> str:
    digest = hashlib.sha256(expression.encode()).digest()
    return (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(digest).decode()


@pytest.mark.parametrize(
    ("hostname", "registrable", "expected"),
    [
        ("example.com", "example.com", ["example.com/"]),
        ("www.example.com", "example.com", ["www.example.com/", "example.com/"]),
        (
            "a.b.c.d.e.f.com",
            "f.com",
            ["a.b.c.d.e.f.com/", "f.com/", "e.f.com/", "d.e.f.com/", "c.d.e.f.com/"],
        ),
        ("x.cathaybk.com.tw", "cathaybk.com.tw", ["x.cathaybk.com.tw/", "cathaybk.com.tw/"]),
    ],
)
def test_url_expressions(hostname: str, registrable: str, expected: list[str]) -> None:
    assert url_expressions(hostname, registrable) == expected


def test_hash_prefix_matches_sha256() -> None:
    assert hash_prefix("example.com/") == hashlib.sha256(b"example.com/").digest()[:4]


@pytest.mark.parametrize(
    ("value", "seconds"),
    [("300s", 300.0), ("3.5s", 3.5), (" 60s ", 60.0), ("300", None), ("-1s", None), (None, None)],
)
def test_parse_cache_duration(value: object, seconds: float | None) -> None:
    assert parse_cache_duration(value) == seconds


def test_parse_search_response_compares_full_hashes_locally() -> None:
    expressions = ["login.evil.example/", "evil.example/"]
    data = {
        "fullHashes": [
            {
                "fullHash": full_hash("evil.example/", urlsafe=True),
                "fullHashDetails": [
                    {"threatType": "SOCIAL_ENGINEERING"},
                    {"threatType": "MALWARE", "attributes": ["CANARY"]},  # never enforced
                    {"threatType": "UNWANTED_SOFTWARE", "attributes": ["FRAME_ONLY"]},
                    {"threatType": "SOMETHING_NEW"},
                ],
            },
            {  # same 4-byte prefix space, different site: must not count
                "fullHash": full_hash("other.example/"),
                "fullHashDetails": [{"threatType": "MALWARE"}],
            },
            {"fullHash": "!!!not base64!!!", "fullHashDetails": [{"threatType": "MALWARE"}]},
            "garbage",
        ],
        "cacheDuration": "300s",
    }
    assert parse_search_response(data, expressions) == (["SOCIAL_ENGINEERING"], True)


def test_parse_search_response_empty() -> None:
    assert parse_search_response({"cacheDuration": "300s"}, ["a.example/"]) == ([], False)


@pytest.mark.parametrize("data", [None, [], "x", {"fullHashes": "x"}])
def test_parse_search_response_rejects_garbage(data: object) -> None:
    with pytest.raises(ValueError):
        parse_search_response(data, ["a.example/"])


pytestmark = pytest.mark.anyio


async def test_disabled_without_key(upstream) -> None:
    async with upstream.client() as http:
        client = SafeBrowsingClient(http, None)
        info, cached = await client.check("example.com", "example.com")
    assert (info.status, info.threats, cached, client.enabled) == ("disabled", [], False, False)
    assert upstream.requests == []


async def test_lookup_sends_only_prefixes_and_key_in_header(upstream, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    upstream.add_json(
        ENDPOINT,
        {
            "fullHashes": [
                {
                    "fullHash": full_hash("evil.example/"),
                    "fullHashDetails": [{"threatType": "SOCIAL_ENGINEERING"}],
                }
            ],
            "cacheDuration": "300s",
        },
    )
    async with upstream.client() as http:
        client = SafeBrowsingClient(http, API_KEY)
        info, cached = await client.check("login.evil.example", "evil.example")
        assert (info.status, info.threats, cached) == ("ok", ["SOCIAL_ENGINEERING"], False)
        assert (await client.check("login.evil.example", "evil.example"))[1] is True

    assert len(upstream.requests) == 1
    request = upstream.requests[0]
    expected = sorted(
        base64.b64encode(hashlib.sha256(e.encode()).digest()[:4]).decode()
        for e in ["login.evil.example/", "evil.example/"]
    )
    assert sorted(request.url.params.get_list("hashPrefixes")) == expected
    assert set(request.url.params.keys()) == {"hashPrefixes"}
    assert request.headers["x-goog-api-key"] == API_KEY
    assert API_KEY not in str(request.url)
    assert "evil.example" not in str(request.url)  # Google only sees hash prefixes
    assert API_KEY not in caplog.text


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(403, json={"error": {"message": f"API key {API_KEY} not valid"}}),
        httpx.Response(500),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json={"fullHashes": "oops"}),
        httpx.Response(302, headers={"Location": f"https://evil.example/?key={API_KEY}"}),
    ],
)
async def test_errors_never_leak_key(upstream, caplog, response: httpx.Response) -> None:
    caplog.set_level(logging.DEBUG)
    upstream.add(ENDPOINT, response)
    async with upstream.client() as http:
        info, _ = await SafeBrowsingClient(http, API_KEY).check("example.com", "example.com")
    assert info.status == "error"
    assert len(upstream.requests) == 1
    assert API_KEY not in caplog.text


async def test_transport_error(upstream, caplog) -> None:
    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"failed with key={API_KEY}", request=request)

    caplog.set_level(logging.DEBUG)
    upstream.add(ENDPOINT, broken)
    async with upstream.client() as http:
        info, _ = await SafeBrowsingClient(http, API_KEY).check("example.com", "example.com")
    assert info.status == "error"
    assert API_KEY not in caplog.text


async def test_cache_durations(upstream) -> None:
    clock = FakeClock()
    upstream.add_json(ENDPOINT, {"cacheDuration": "300s"})
    async with upstream.client() as http:
        client = SafeBrowsingClient(http, API_KEY, clock=clock)
        await client.check("clean.example", "clean.example")
        clock.now += 1799  # negative answers are kept for 30 minutes
        assert (await client.check("clean.example", "clean.example"))[1] is True
        clock.now += 2
        assert (await client.check("clean.example", "clean.example"))[1] is False

        upstream.add_json(
            ENDPOINT,
            {
                "fullHashes": [
                    {
                        "fullHash": full_hash("evil.example/"),
                        "fullHashDetails": [{"threatType": "MALWARE"}],
                    }
                ],
                "cacheDuration": "300s",
            },
        )
        await client.check("evil.example", "evil.example")
        clock.now += 301  # positive answers follow Google's cacheDuration
        assert (await client.check("evil.example", "evil.example"))[1] is False
    assert len(upstream.requests) == 4
