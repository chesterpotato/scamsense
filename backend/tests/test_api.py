"""End-to-end API behaviour through FastAPI's TestClient (lifespan included, network mocked)."""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import struct
from pathlib import Path

import httpx
import pytest

from app import __version__
from app.main import create_app
from app.safebrowsing import ENDPOINT
from app.sources import SourcesFileError

from .conftest import EXTENSION_ORIGIN, load_fixture_json

VERISIGN = "https://rdap.verisign.com/com/v1/"
TWNIC = "https://ccrdap.twnic.tw/tw/"
GMO = "https://rdap.gmoregistry.net/rdap/"
API_KEY = "AIzaTestKey_0123456789-abcdef"
LISTED_DOMAINS = {
    "bbhhshf.cc",
    "savvashop-place.store",
    "stock7838.netlify.app",
    "stock7832.netlify.app",
    "word1018.shop",
    "old-scam.top",
    "scam-path.xyz",
    "scam-port.xyz",
    "xn--g6w531d6bt95f.xn--kpry57d",
    "undated-scam.cc",
    "0857.games",
    "0xdappplus.com",
    "invest-app.vip",
    "navers-shop.com",
    "tobuyersepc24.com",
    "aobeibi.shop",
    "laobeibi.shop",
    "newebpay55.democrat",
}
UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def assert_security_headers(response: httpx.Response) -> None:
    headers = response.headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["x-frame-options"] == "DENY"
    assert headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert "server" not in headers


def assert_error(response: httpx.Response, status: int, code: str) -> dict:
    assert response.status_code == status
    assert response.headers["content-type"] == "application/json"
    body = response.json()
    assert set(body) == {"error", "detail"}
    assert body["error"] == code
    assert_security_headers(response)
    return body


# --- health --------------------------------------------------------------------------------


def test_healthz(api) -> None:
    with api() as client:
        response = client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"] == __version__
    assert body["safe_browsing"] == "disabled"
    assert body["blocklist"]["count"] == len(LISTED_DOMAINS)
    assert UTC_RE.fullmatch(body["blocklist"]["updated_at"])
    assert response.headers["cache-control"] == "no-store"
    assert_security_headers(response)


def test_healthz_before_blocklist_and_with_safe_browsing(api) -> None:
    with api(blocklist_enabled=False, safe_browsing_api_key=API_KEY) as client:
        body = client.get("/healthz").json()
    assert body["blocklist"] == {"count": 0, "updated_at": None}
    assert body["safe_browsing"] == "enabled"


# --- reputation ------------------------------------------------------------------------------


def test_reputation_google(api, upstream) -> None:
    upstream.add_json(VERISIGN + "domain/google.com", load_fixture_json("rdap/google.com.json"))
    with api() as client:
        response = client.post("/api/v1/reputation", json={"domain": "WWW.Google.com."})
        again = client.post("/api/v1/reputation", json={"domain": "google.com"})
    assert response.status_code == 200
    body = response.json()
    assert body["domain"] == "google.com"
    assert body["rdap"]["status"] == "ok"
    assert body["rdap"]["created"] == "1997-09-15T04:00:00Z"
    assert body["rdap"]["age_days"] > 10_000
    assert body["rdap"]["registrar"] == "MarkMonitor Inc."
    assert "client transfer prohibited" in body["rdap"]["statuses"]
    assert body["rdap"]["source"] == VERISIGN
    assert body["safe_browsing"] == {"status": "disabled", "threats": []}
    assert body["blocklist"]["status"] == "ok"
    assert body["blocklist"]["listed"] is False
    assert body["cached"] is False
    assert UTC_RE.fullmatch(body["checked_at"])
    assert response.headers["cache-control"] == "no-store"
    assert_security_headers(response)
    assert again.json()["cached"] is True
    assert len(upstream.requests_to(VERISIGN)) == 1


def test_reputation_twnic(api, upstream) -> None:
    upstream.add_json(
        TWNIC + "domain/cathaybk.com.tw", load_fixture_json("rdap/cathaybk.com.tw.json")
    )
    with api() as client:
        body = client.post("/api/v1/reputation", json={"domain": "www.cathaybk.com.tw"}).json()
    assert body["domain"] == "cathaybk.com.tw"
    assert body["rdap"]["created"] == "2003-04-28T08:20:26Z"
    assert body["rdap"]["registrar"] == "NET-CHINESE"
    assert body["rdap"]["source"] == TWNIC


def test_reputation_listed_domain(api, upstream) -> None:
    upstream.add(GMO + "domain/word1018.shop", httpx.Response(404))
    with api() as client:
        body = client.post("/api/v1/reputation", json={"domain": "a1.word1018.shop"}).json()
    assert body["domain"] == "word1018.shop"
    assert body["rdap"] == {
        "status": "not_found",
        "created": None,
        "age_days": None,
        "registrar": None,
        "statuses": [],
        "source": GMO,
    }
    assert body["blocklist"]["listed"] is True
    assert body["blocklist"]["sources"] == ["165_dns_suspended"]
    assert UTC_RE.fullmatch(body["blocklist"]["updated_at"])


def test_reputation_idn_and_unsupported_tld(api, upstream) -> None:
    upstream.add(
        "https://ccrdap.twnic.tw/taiwan/domain/xn--rhq21tp4s36u.xn--kpry57d", httpx.Response(404)
    )
    with api() as client:
        idn = client.post("/api/v1/reputation", json={"domain": "國泰世華.台灣"}).json()
        cn = client.post("/api/v1/reputation", json={"domain": "shop.example.cn"}).json()
    assert idn["domain"] == "xn--rhq21tp4s36u.xn--kpry57d"
    assert idn["rdap"]["status"] == "not_found"
    assert cn["domain"] == "example.cn"
    assert cn["rdap"]["status"] == "unsupported"


def test_reputation_with_safe_browsing(api, upstream) -> None:
    digest = hashlib.sha256(b"evil-shop.com/").digest()
    upstream.add(VERISIGN + "domain/evil-shop.com", httpx.Response(404))
    upstream.add_json(
        ENDPOINT,
        {
            "fullHashes": [
                {
                    "fullHash": base64.b64encode(digest).decode(),
                    "fullHashDetails": [{"threatType": "SOCIAL_ENGINEERING"}],
                }
            ],
            "cacheDuration": "300s",
        },
    )
    with api(safe_browsing_api_key=API_KEY) as client:
        first = client.post("/api/v1/reputation", json={"domain": "evil-shop.com"}).json()
        second = client.post("/api/v1/reputation", json={"domain": "evil-shop.com"}).json()
    assert first["safe_browsing"] == {"status": "ok", "threats": ["SOCIAL_ENGINEERING"]}
    assert (first["cached"], second["cached"]) == (False, True)
    (request,) = upstream.requests_to(ENDPOINT)
    assert request.headers["x-goog-api-key"] == API_KEY
    assert API_KEY not in str(request.url)


def test_upstream_failures_degrade_sections(api, upstream) -> None:
    upstream.add(VERISIGN + "domain/flaky.com", httpx.Response(503))
    upstream.add(ENDPOINT, httpx.Response(500))
    with api(safe_browsing_api_key=API_KEY) as client:
        response = client.post("/api/v1/reputation", json={"domain": "flaky.com"})
    assert response.status_code == 200
    body = response.json()
    assert body["rdap"]["status"] == "error"
    assert body["safe_browsing"] == {"status": "error", "threats": []}


def test_unexpected_check_exception_degrades_section(api, upstream) -> None:
    upstream.add(VERISIGN + "domain/boom.com", httpx.Response(404))
    with api() as client:
        services = client.app.state.services

        async def explode(*_args):
            raise RuntimeError("unexpected")

        services.rdap.lookup = explode
        response = client.post("/api/v1/reputation", json={"domain": "boom.com"})
    assert response.status_code == 200
    assert response.json()["rdap"]["status"] == "error"


INVALID_DOMAINS = [
    "https://evil.example.com/login",
    "evil.com:8443",
    "user@evil.com",
    "127.0.0.1",
    "localhost",
    "printer.local",
    "evil.com\r\nSet-Cookie: x=1",
    "<script>alert(1)</script>",
    "com.tw",
    "a" * 300,
]


@pytest.mark.parametrize("domain", INVALID_DOMAINS)
def test_reputation_invalid_domain(api, upstream, domain: str) -> None:
    with api(blocklist_enabled=False) as client:
        response = client.post("/api/v1/reputation", json={"domain": domain})
    body = assert_error(response, 422, "invalid_domain")
    assert body["detail"] == "網域格式不正確"
    assert domain not in response.text
    assert "script" not in response.text
    assert upstream.requests_to("https://rdap") == []


@pytest.mark.parametrize(
    ("content", "content_type"),
    [
        (b'{"domain": ', "application/json"),
        (b"[]", "application/json"),
        (b'{"domain": 123}', "application/json"),
        (b'{"domain": ["google.com"]}', "application/json"),
        (b'{"domain": null}', "application/json"),
        (b'{"domain": ""}', "application/json"),
        (b'{"name": "google.com"}', "application/json"),
        (b'{"domain": "google.com", "extra": "<b>x</b>"}', "application/json"),
        (b'{"domain": "google.com"}', "text/plain"),
        (b"domain=google.com", "application/x-www-form-urlencoded"),
        (b"", "application/json"),
    ],
)
def test_reputation_malformed_bodies(api, content: bytes, content_type: str) -> None:
    with api(blocklist_enabled=False) as client:
        response = client.post(
            "/api/v1/reputation", content=content, headers={"content-type": content_type}
        )
    body = assert_error(response, 422, "invalid_request")
    assert body["detail"] == "請求格式不正確"
    assert "<b>" not in response.text and "google.com" not in response.text


def test_reputation_body_size_limit(api) -> None:
    oversized = b'{"domain": "' + b"a" * 3000 + b'.com"}'
    with api(blocklist_enabled=False) as client:
        response = client.post(
            "/api/v1/reputation", content=oversized, headers={"content-type": "application/json"}
        )

        def chunks():
            yield b'{"domain": "'
            for _ in range(10):
                yield b"a" * 300
            yield b'.com"}'

        chunked = client.post(
            "/api/v1/reputation", content=chunks(), headers={"content-type": "application/json"}
        )
    assert_error(response, 413, "payload_too_large")
    assert chunked.status_code == 413


def test_method_and_path_errors(api) -> None:
    with api(blocklist_enabled=False) as client:
        get = client.get("/api/v1/reputation")
        missing = client.get("/admin")
        docs = client.get("/docs")
        openapi = client.get("/openapi.json")
    assert_error(get, 405, "method_not_allowed")
    assert "POST" in get.headers["allow"]
    assert_error(missing, 404, "not_found")
    assert docs.status_code == 404 and openapi.status_code == 404


def test_openapi_schema_can_be_enabled(api) -> None:
    with api(blocklist_enabled=False, enable_docs=True) as client:
        schema = client.get("/openapi.json")
        docs = client.get("/docs")
    assert schema.status_code == 200
    assert "/api/v1/reputation" in schema.json()["paths"]
    assert docs.status_code == 404


def test_unhandled_exception_returns_generic_500(api) -> None:
    with api(blocklist_enabled=False) as client:
        services = client.app.state.services

        async def explode(_target):
            raise RuntimeError("database password is hunter2")

        services.reputation.check = explode
        response = client.post("/api/v1/reputation", json={"domain": "google.com"})
    body = assert_error(response, 500, "internal_error")
    assert body["detail"] == "伺服器發生錯誤，請稍後再試"
    assert "hunter2" not in response.text and "Traceback" not in response.text


# --- rate limiting ---------------------------------------------------------------------------


def test_reputation_rate_limit(api, upstream) -> None:
    upstream.add(VERISIGN + "domain/google.com", httpx.Response(404))
    with api(blocklist_enabled=False, rate_limit_reputation_per_min=2) as client:
        statuses = [
            client.post("/api/v1/reputation", json={"domain": "google.com"}).status_code,
            client.post("/api/v1/reputation", content=b"{bad").status_code,  # counts too
        ]
        limited = client.post("/api/v1/reputation", json={"domain": "google.com"})
        health = client.get("/healthz")
    assert statuses == [200, 422]
    body = assert_error(limited, 429, "rate_limited")
    assert body["detail"] == "請求太頻繁，請稍後再試"
    assert int(limited.headers["retry-after"]) >= 1
    assert health.status_code == 200  # other endpoints are unaffected


def test_blocklist_rate_limit(api) -> None:
    with api(rate_limit_blocklist_per_min=1) as client:
        assert client.get("/api/v1/blocklist").status_code == 200
        assert_error(client.get("/api/v1/blocklist"), 429, "rate_limited")


def test_rate_limit_per_forwarded_client(api, upstream) -> None:
    upstream.add(VERISIGN + "domain/google.com", httpx.Response(404))
    with api(
        blocklist_enabled=False, rate_limit_reputation_per_min=1, trusted_proxy_hops=1
    ) as client:

        def post(xff: str) -> int:
            return client.post(
                "/api/v1/reputation",
                json={"domain": "google.com"},
                headers={"x-forwarded-for": xff},
            ).status_code

        assert post("203.0.113.1") == 200
        assert post("203.0.113.2") == 200
        assert post("203.0.113.1") == 429
        assert post("198.51.100.7, 203.0.113.1") == 429  # forged left entry is ignored


def test_preflight_is_not_rate_limited(api) -> None:
    with api(blocklist_enabled=False, rate_limit_reputation_per_min=1) as client:
        for _ in range(3):
            response = client.options(
                "/api/v1/reputation",
                headers={"origin": EXTENSION_ORIGIN, "access-control-request-method": "POST"},
            )
            assert response.status_code == 200


# --- CORS ------------------------------------------------------------------------------------


def preflight(client, origin: str) -> httpx.Response:
    return client.options(
        "/api/v1/reputation",
        headers={
            "origin": origin,
            "access-control-request-method": "POST",
            "access-control-request-headers": "content-type",
        },
    )


def test_cors_allows_extension_origins(api, upstream) -> None:
    upstream.add(VERISIGN + "domain/google.com", httpx.Response(404))
    with api() as client:
        pre = preflight(client, EXTENSION_ORIGIN)
        post = client.post(
            "/api/v1/reputation",
            json={"domain": "google.com"},
            headers={"origin": EXTENSION_ORIGIN},
        )
        blocklist = client.get("/api/v1/blocklist", headers={"origin": EXTENSION_ORIGIN})
    assert pre.status_code == 200
    assert pre.headers["access-control-allow-origin"] == EXTENSION_ORIGIN
    assert "POST" in pre.headers["access-control-allow-methods"]
    assert "access-control-allow-credentials" not in pre.headers
    assert post.headers["access-control-allow-origin"] == EXTENSION_ORIGIN
    assert "etag" in blocklist.headers["access-control-expose-headers"].lower()


@pytest.mark.parametrize(
    "origin",
    [
        "https://evil.example",
        "null",
        "chrome-extension://" + "z" * 32,
        "chrome-extension://" + "a" * 31,
        "chrome-extension://" + "a" * 32 + ".evil.example",
        "CHROME-EXTENSION://" + "A" * 32,
        "moz-extension://" + "a" * 32,
    ],
)
def test_cors_rejects_other_origins(api, upstream, origin: str) -> None:
    upstream.add(VERISIGN + "domain/google.com", httpx.Response(404))
    with api(blocklist_enabled=False) as client:
        pre = preflight(client, origin)
        post = client.post(
            "/api/v1/reputation", json={"domain": "google.com"}, headers={"origin": origin}
        )
    # Foreign origins are refused before CORS and the rate limiter (a page must not be
    # able to drain its visitor's bucket).
    assert pre.status_code == 403
    assert post.status_code == 403
    assert "access-control-allow-origin" not in pre.headers
    assert "access-control-allow-origin" not in post.headers


def test_foreign_origin_does_not_consume_rate_limit(api) -> None:
    with api(blocklist_enabled=False, rate_limit_reputation_per_min=1) as client:
        for _ in range(5):
            client.post("/api/v1/reputation", json={"domain": "google.com"}, headers={"origin": "https://evil.example"})
        # A GET on the POST route does not count either.
        client.get("/api/v1/reputation")
        ok = client.post("/api/v1/reputation", json={"domain": "invalid domain"}, headers={"origin": EXTENSION_ORIGIN})
    assert ok.status_code == 422


def test_cors_explicit_allow_list(api) -> None:
    allowed = "chrome-extension://" + "b" * 32
    with api(blocklist_enabled=False, allowed_origins=(allowed,)) as client:
        assert preflight(client, allowed).headers["access-control-allow-origin"] == allowed
        assert preflight(client, EXTENSION_ORIGIN).status_code == 403


# --- blocklist endpoint ------------------------------------------------------------------------


def test_blocklist_unavailable_until_loaded(api) -> None:
    with api(blocklist_enabled=False) as client:
        response = client.get("/api/v1/blocklist")
    body = assert_error(response, 503, "blocklist_unavailable")
    assert body["detail"] == "165 詐騙網站清單尚未載入，請稍後再試"
    assert response.headers["retry-after"] == "60"


def test_blocklist_export_and_conditional_requests(api) -> None:
    with api() as client:
        response = client.get("/api/v1/blocklist")
        etag = response.headers["etag"]
        not_modified = client.get("/api/v1/blocklist", headers={"if-none-match": etag})
        strong_form = client.get("/api/v1/blocklist", headers={"if-none-match": etag[2:]})
        in_list = client.get("/api/v1/blocklist", headers={"if-none-match": f'"other", {etag}'})
        star = client.get("/api/v1/blocklist", headers={"if-none-match": "*"})
        stale = client.get("/api/v1/blocklist", headers={"if-none-match": 'W/"stale"'})

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.headers["cache-control"] == "no-cache"
    assert re.fullmatch(r'W/"[0-9a-f]{32}"', etag)
    assert_security_headers(response)
    data = response.json()
    raw = base64.b64decode(data["prefixes"], validate=True)
    prefixes = [value for (value,) in struct.iter_unpack(">I", raw)]
    expected = sorted(
        {int.from_bytes(hashlib.sha256(d.encode()).digest()[:4], "big") for d in LISTED_DOMAINS}
    )
    assert prefixes == expected
    assert data["count"] == len(expected)
    assert data["format"] == "sha256-prefix32-sorted-base64"
    assert data["window_months"] == 240
    assert [s["key"] for s in data["sources"]] == [
        "165_dns_suspended",
        "165_fake_investment",
        "moda_fraud_urls",
    ]

    for conditional in (not_modified, strong_form, in_list, star):
        assert conditional.status_code == 304
        assert conditional.content == b""
        assert conditional.headers["etag"] == etag
    assert stale.status_code == 200


# --- fetch metadata / privacy / configuration -----------------------------------------------


@pytest.mark.parametrize(
    ("site", "mode", "status"),
    [
        ("cross-site", "no-cors", 403),
        ("cross-site", "navigate", 403),
        ("same-site", "no-cors", 403),
        ("cross-site", "cors", 200),
        ("none", "navigate", 200),
        ("same-origin", "no-cors", 200),
    ],
)
def test_fetch_metadata_policy(api, site: str, mode: str, status: int) -> None:
    with api() as client:
        response = client.get(
            "/api/v1/blocklist", headers={"sec-fetch-site": site, "sec-fetch-mode": mode}
        )
    assert response.status_code == status
    if status == 403:
        assert_error(response, 403, "forbidden")


def test_logs_never_pair_client_ip_with_domain(api, upstream, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    upstream.add(VERISIGN + "domain/private-check.com", httpx.Response(500))
    with api(blocklist_enabled=False, trusted_proxy_hops=1) as client:
        client.post(
            "/api/v1/reputation",
            json={"domain": "private-check.com"},
            headers={"x-forwarded-for": "203.0.113.77"},
        )
    for record in caplog.records:
        message = record.getMessage()
        assert not ("203.0.113.77" in message and "private-check.com" in message)
        assert "testclient" not in message or "private-check.com" not in message
        if "private-check.com" in message:
            assert record.levelno == logging.DEBUG


def test_invalid_sources_file_stops_startup(make_settings, tmp_path: Path) -> None:
    bad = tmp_path / "sources.json"
    bad.write_text('{"sources": [{"key": "165_dns_suspended", "url": "http://insecure.example/"}]}')
    with pytest.raises(SourcesFileError):
        create_app(make_settings(blocklist_sources_file=bad))
