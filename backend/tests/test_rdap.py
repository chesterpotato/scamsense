"""RDAP bootstrap mapping, response parsing and the SSRF-safe, cached client."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime

import httpx
import pytest

from app.rdap import (
    BOOTSTRAP_URL,
    BUNDLED_BOOTSTRAP_PATH,
    HOST_BURST,
    RdapBootstrap,
    RdapClient,
    RdapRecord,
    parse_bootstrap,
    parse_domain_response,
)

from .conftest import load_fixture_json

VERISIGN = "https://rdap.verisign.com/com/v1/"
TWNIC = "https://ccrdap.twnic.tw/tw/"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture(scope="module")
def bundled_mapping() -> dict[str, str]:
    return parse_bootstrap(json.loads(BUNDLED_BOOTSTRAP_PATH.read_text(encoding="utf-8")))


@pytest.mark.parametrize(
    ("tld", "base"),
    [
        ("com", VERISIGN),
        ("top", "https://rdap.zdnsgtld.com/top/"),
        ("xyz", "https://rdap.centralnic.com/xyz/"),
        ("shop", "https://rdap.gmoregistry.net/rdap/"),
        ("tw", TWNIC),
        ("xn--kpry57d", "https://ccrdap.twnic.tw/taiwan/"),  # .台灣
    ],
)
def test_bundled_bootstrap_mapping(bundled_mapping, tld: str, base: str) -> None:
    assert bundled_mapping[tld] == base


@pytest.mark.parametrize("tld", ["cn", "io", "me", "co", "hk", "jp", "us", "ru"])
def test_tlds_without_rdap(bundled_mapping, tld: str) -> None:
    assert tld not in bundled_mapping


def test_parse_bootstrap_filters_unsafe_urls() -> None:
    data = {
        "services": [
            [["plain"], ["http://rdap.example.net/"]],
            [["mixed"], ["http://rdap.example.org/", "https://rdap.example.org/mixed"]],
            [["port"], ["https://rdap.example.net:8443/"]],
            [["ip"], ["https://192.0.2.1/"]],
            [["query"], ["https://rdap.example.net/?x=1"]],
            [["UPPER", "bad tld!", 7], ["https://rdap.example.com/upper/"]],
            "garbage",
            [["short"]],
        ]
    }
    assert parse_bootstrap(data) == {
        "mixed": "https://rdap.example.org/mixed/",
        "upper": "https://rdap.example.com/upper/",
    }


@pytest.mark.parametrize("data", [None, [], {}, {"services": "x"}, {"services": []}])
def test_parse_bootstrap_rejects_garbage(data: object) -> None:
    with pytest.raises(ValueError):
        parse_bootstrap(data)


def test_parse_google_fixture() -> None:
    record = parse_domain_response(load_fixture_json("rdap/google.com.json"), VERISIGN)
    assert record.status == "ok"
    assert record.created == datetime(1997, 9, 15, 4, 0, tzinfo=UTC)
    assert record.registrar == "MarkMonitor Inc."
    assert "client transfer prohibited" in record.statuses
    assert "server update prohibited" in record.statuses


def test_parse_twnic_fixture() -> None:
    record = parse_domain_response(load_fixture_json("rdap/cathaybk.com.tw.json"), TWNIC)
    assert record.created == datetime(2003, 4, 28, 8, 20, 26, tzinfo=UTC)
    assert record.registrar == "NET-CHINESE"
    assert record.statuses == ("client transfer prohibited",)
    info = record.to_info(datetime(2026, 12, 18, tzinfo=UTC))
    assert info.created == "2003-04-28T08:20:26Z"
    assert info.age_days == (datetime(2026, 12, 18, tzinfo=UTC) - record.created).days
    assert info.source == TWNIC


def _domain(**overrides: object) -> dict:
    data: dict = {
        "objectClassName": "domain",
        "events": [{"eventAction": "registration", "eventDate": "2026-12-01T10:00:00.0Z"}],
        "status": ["clientHold", "server hold", "active"],
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Someone"]]]},
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Reg Inc."]]]},
        ],
    }
    data.update(overrides)
    return data


def test_parse_variants() -> None:
    record = parse_domain_response(_domain(), "src")
    assert record.created == datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    assert record.statuses == ("client hold", "server hold", "active")
    assert record.registrar == "Reg Inc."
    info = record.to_info(datetime(2026, 12, 18, 12, 0, tzinfo=UTC))
    assert info.age_days == 17


def test_parse_drops_untrusted_values() -> None:
    record = parse_domain_response(
        _domain(
            status=["<script>alert(1)</script>", "client hold", "client hold", 5, "x" * 100],
            entities=[
                {
                    "roles": ["registrar"],
                    "vcardArray": [
                        "vcard",
                        [["fn", {}, "text", "Evil\u202e\x00 Reg\n" + "A" * 500]],
                    ],
                }
            ],
        ),
        "src",
    )
    assert record.statuses == ("client hold",)
    assert record.registrar is not None
    assert len(record.registrar) == 200
    assert record.registrar.startswith("Evil Reg AAA")


@pytest.mark.parametrize(
    "events",
    [
        None,
        "x",
        [],
        [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}],
        [{"eventAction": "registration", "eventDate": "not a date"}],
        [{"eventAction": "registration", "eventDate": "1970-01-01T00:00:00Z"}],
        [{"eventAction": "registration"}],
    ],
)
def test_missing_or_bogus_registration(events: object) -> None:
    assert parse_domain_response(_domain(events=events), "src").created is None


def test_future_registration_is_ignored() -> None:
    record = RdapRecord(status="ok", created=datetime(2030, 1, 1, tzinfo=UTC))
    info = record.to_info(datetime(2026, 12, 18, tzinfo=UTC))
    assert info.created is None and info.age_days is None


@pytest.mark.parametrize("data", [None, [], "text", 3])
def test_parse_rejects_non_objects(data: object) -> None:
    with pytest.raises(ValueError):
        parse_domain_response(data, "src")


# --- client -----------------------------------------------------------------------------


def make_client(upstream, http, clock=None, timeout=6.0) -> RdapClient:
    clock = clock or FakeClock()
    bootstrap = RdapBootstrap.from_bundled(http, clock=clock)
    bootstrap._next_refresh = float("inf")  # no background refresh in these tests
    return RdapClient(http, bootstrap, timeout=timeout, clock=clock)


pytestmark = pytest.mark.anyio


async def test_lookup_ok_and_cached(upstream) -> None:
    upstream.add_json(VERISIGN + "domain/google.com", load_fixture_json("rdap/google.com.json"))
    async with upstream.client() as http:
        client = make_client(upstream, http)
        record, cached = await client.lookup("google.com")
        assert (record.status, record.source, cached) == ("ok", VERISIGN, False)
        record2, cached2 = await client.lookup("google.com")
        assert record2 == record and cached2 is True
    assert len(upstream.requests) == 1
    request = upstream.requests[0]
    assert request.url.path == "/com/v1/domain/google.com"
    assert "application/rdap+json" in request.headers["accept"]


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(404, headers={"content-type": "application/rdap+json"}),  # Verisign
        httpx.Response(404, headers={"content-length": "0"}),  # TWNIC
    ],
)
async def test_not_found(upstream, response: httpx.Response) -> None:
    upstream.add(TWNIC + "domain/no-such-domain.tw", response)
    async with upstream.client() as http:
        client = make_client(upstream, http)
        record, _ = await client.lookup("no-such-domain.tw")
        assert record.status == "not_found"
        assert (await client.lookup("no-such-domain.tw"))[1] is True


async def test_unsupported_tld_makes_no_request(upstream) -> None:
    async with upstream.client() as http:
        record, _ = await make_client(upstream, http).lookup("example.cn")
    assert record.status == "unsupported"
    assert upstream.requests == []


async def test_idn_domain_goes_to_twnic(upstream) -> None:
    url = "https://ccrdap.twnic.tw/taiwan/domain/xn--rhq21tp4s36u.xn--kpry57d"
    upstream.add(url, httpx.Response(404))
    async with upstream.client() as http:
        record, _ = await make_client(upstream, http).lookup("xn--rhq21tp4s36u.xn--kpry57d")
    assert record.status == "not_found"
    assert [str(r.url) for r in upstream.requests] == [url]


async def test_timeout_is_an_error_cached_briefly(upstream) -> None:
    async def slow(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200)

    upstream.add(VERISIGN + "domain/slow.com", slow)
    clock = FakeClock()
    async with upstream.client() as http:
        client = make_client(upstream, http, clock=clock, timeout=0.05)
        assert (await client.lookup("slow.com"))[0].status == "error"
        assert (await client.lookup("slow.com"))[1] is True
        clock.now += 601
        upstream.add(VERISIGN + "domain/slow.com", httpx.Response(404))
        assert (await client.lookup("slow.com"))[0].status == "not_found"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500),
        httpx.Response(200, content=b"<html>not json</html>"),
        httpx.Response(200, content=b"[1, 2]"),
        httpx.Response(200, content=b"x" * 1_000_001),
    ],
)
async def test_bad_upstream_responses(upstream, response: httpx.Response) -> None:
    upstream.add(VERISIGN + "domain/bad.com", response)
    async with upstream.client() as http:
        assert (await make_client(upstream, http).lookup("bad.com"))[0].status == "error"


@pytest.mark.parametrize(
    "location",
    [
        "http://rdap.verisign.com/com/v1/domain/redir.com",  # downgrade to http
        "https://evil.example.org/domain/redir.com",  # not an RDAP server
        "https://169.254.169.254/latest/meta-data/",
        "https://rdap.verisign.com:8443/com/v1/domain/redir.com",
    ],
)
async def test_unsafe_redirects_are_refused(upstream, location: str) -> None:
    upstream.add(VERISIGN + "domain/redir.com", httpx.Response(302, headers={"Location": location}))
    async with upstream.client() as http:
        record, _ = await make_client(upstream, http).lookup("redir.com")
    assert record.status == "error"
    assert len(upstream.requests) == 1


async def test_redirect_to_other_rdap_server_is_followed(upstream) -> None:
    target = "https://rdap.centralnic.com/xyz/domain/moved.com"
    upstream.add(VERISIGN + "domain/moved.com", httpx.Response(301, headers={"Location": target}))
    upstream.add_json(target, load_fixture_json("rdap/google.com.json"))
    async with upstream.client() as http:
        record, _ = await make_client(upstream, http).lookup("moved.com")
    assert record.status == "ok"


async def test_concurrent_lookups_share_one_request(upstream) -> None:
    async def slowish(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.05)
        return httpx.Response(200, json=load_fixture_json("rdap/google.com.json"))

    upstream.add(VERISIGN + "domain/google.com", slowish)
    async with upstream.client() as http:
        client = make_client(upstream, http)
        results = await asyncio.gather(*(client.lookup("google.com") for _ in range(10)))
    assert {r[0].status for r in results} == {"ok"}
    assert len(upstream.requests) == 1


async def test_per_host_throttle(upstream) -> None:
    clock = FakeClock()
    for i in range(HOST_BURST + 1):
        upstream.add(f"{VERISIGN}domain/d{i}.com", httpx.Response(404))
    async with upstream.client() as http:
        client = make_client(upstream, http, clock=clock)
        for i in range(HOST_BURST):
            assert (await client.lookup(f"d{i}.com"))[0].status == "not_found"
        throttled, _ = await client.lookup(f"d{HOST_BURST}.com")
        assert throttled.status == "error"
        assert len(upstream.requests) == HOST_BURST
        clock.now += 1.0  # throttled results are not cached
        assert (await client.lookup(f"d{HOST_BURST}.com"))[0].status == "not_found"


async def test_bootstrap_refresh(upstream) -> None:
    fresh = {"services": [[["com"], ["https://rdap.new-registry.example/com/"]]]}
    upstream.add_json(BOOTSTRAP_URL, fresh)
    clock = FakeClock()
    async with upstream.client() as http:
        bootstrap = RdapBootstrap.from_bundled(http, clock=clock)
        assert await bootstrap.refresh() is True
        assert bootstrap.base_url("com") == "https://rdap.new-registry.example/com/"
        assert bootstrap.base_url("tw") is None
        assert bootstrap.is_rdap_host("rdap.new-registry.example")
        assert not bootstrap.is_rdap_host("rdap.verisign.com")


async def test_bootstrap_refresh_failure_keeps_snapshot(upstream) -> None:
    upstream.add(BOOTSTRAP_URL, httpx.Response(500))
    clock = FakeClock()
    async with upstream.client() as http:
        bootstrap = RdapBootstrap.from_bundled(http, clock=clock)
        assert await bootstrap.refresh() is False
        assert bootstrap.base_url("com") == VERISIGN
        bootstrap.schedule_refresh()  # retry is not due yet
        await bootstrap.aclose()
    assert len(upstream.requests) == 1


async def test_bootstrap_refresh_refuses_foreign_redirect(upstream) -> None:
    upstream.add(
        BOOTSTRAP_URL,
        httpx.Response(302, headers={"Location": "https://evil.example.org/dns.json"}),
    )
    async with upstream.client() as http:
        bootstrap = RdapBootstrap.from_bundled(http, clock=FakeClock())
        assert await bootstrap.refresh() is False
    assert len(upstream.requests) == 1
