"""Blocklist snapshots, the hashed export, persistence and the refresh service."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import struct
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from app.blocklist import (
    PREFIX_FORMAT,
    STORE_FILE_NAME,
    BlocklistService,
    SourceData,
    build_snapshot,
    load_sources,
    save_sources,
    window_start,
)
from app.protected import ProtectedDomains, load_protected_domains
from app.sources import DEFAULT_SOURCES, BlocklistSource, load_sources_file

from .conftest import BLOCKLIST_FIXTURES, FIXTURES, NOW


def independent_prefix(domain: str) -> int:
    """Reference implementation of the spec: first 4 bytes of SHA-256, big-endian."""
    return struct.unpack(">I", hashlib.sha256(domain.encode("ascii")).digest()[:4])[0]


def decode_export(body: bytes) -> tuple[dict, list[int]]:
    data = json.loads(body)
    raw = base64.b64decode(data["prefixes"], validate=True)
    return data, [value for (value,) in struct.iter_unpack(">I", raw)]


@pytest.mark.parametrize(
    ("now", "months", "start"),
    [
        (datetime(2026, 12, 18, tzinfo=UTC), 12, date(2025, 12, 1)),
        (datetime(2026, 1, 1, tzinfo=UTC), 1, date(2025, 12, 1)),
        (datetime(2026, 3, 31, tzinfo=UTC), 14, date(2025, 1, 1)),
        (datetime(2026, 12, 18, tzinfo=UTC), 240, date(2006, 12, 1)),
    ],
)
def test_window_start(now: datetime, months: int, start: date) -> None:
    assert window_start(now, months) == start


SOURCE_A = SourceData(
    "165_dns_suspended",
    "165 遭停止解析涉詐網站",
    NOW,
    {
        "recent.top": date(2026, 11, 1),
        "edge.top": date(2025, 12, 1),  # first day of the window: included
        "old.top": date(2025, 11, 30),  # just outside the window
        "undated.top": None,
        "google.com": date(2026, 11, 1),  # protected
        "both.shop": date(2026, 6, 1),
    },
)
SOURCE_B = SourceData(
    "moda_fraud_urls",
    "數位發展部停止解析詐騙網址",
    NOW,
    {"both.shop": date(2026, 7, 1), "b.shop": None},
)


def test_build_snapshot_window_protection_and_export() -> None:
    protected = ProtectedDomains(["google.com"])
    snapshot = build_snapshot(
        [SOURCE_A, SOURCE_B], protected=protected, window_months=12, now=NOW, updated_at=NOW
    )
    expected = {"recent.top", "edge.top", "undated.top", "both.shop", "b.shop"}
    assert set(snapshot.domains) == expected
    assert snapshot.domains["both.shop"] == ("165_dns_suspended", "moda_fraud_urls")
    assert snapshot.dropped_protected == 1
    assert [(s.key, s.count) for s in snapshot.sources] == [
        ("165_dns_suspended", 4),
        ("moda_fraud_urls", 2),
    ]

    data, prefixes = decode_export(snapshot.body)
    assert prefixes == sorted({independent_prefix(d) for d in expected})
    assert data["format"] == PREFIX_FORMAT == "sha256-prefix32-sorted-base64"
    assert data["count"] == len(prefixes) == snapshot.prefix_count
    assert data["window_months"] == 12
    assert data["updated_at"] == "2026-12-18T12:00:00Z"
    assert data["sources"][0] == {
        "key": "165_dns_suspended",
        "name": "165 遭停止解析涉詐網站",
        "count": 4,
    }
    packed = b"".join(struct.pack(">I", p) for p in prefixes)
    assert data["version"] == hashlib.sha256(packed).hexdigest()[:16]
    assert set(data) == {
        "version",
        "updated_at",
        "format",
        "count",
        "window_months",
        "sources",
        "prefixes",
    }


def test_etag_depends_on_content_not_time() -> None:
    first = build_snapshot(
        [SOURCE_A], protected=ProtectedDomains(), window_months=12, now=NOW, updated_at=NOW
    )
    later = NOW + timedelta(hours=12)
    same = build_snapshot(
        [SOURCE_A], protected=ProtectedDomains(), window_months=12, now=later, updated_at=later
    )
    other = build_snapshot(
        [SOURCE_B], protected=ProtectedDomains(), window_months=12, now=NOW, updated_at=NOW
    )
    assert first.etag == same.etag
    assert first.etag != other.etag
    assert first.etag.startswith('W/"') and first.etag.endswith('"')


def test_empty_snapshot() -> None:
    snapshot = build_snapshot(
        [], protected=ProtectedDomains(), window_months=12, now=NOW, updated_at=NOW
    )
    data, prefixes = decode_export(snapshot.body)
    assert prefixes == [] and data["count"] == 0 and data["prefixes"] == ""


def test_save_and_load_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "nested" / STORE_FILE_NAME
    save_sources(path, [SOURCE_A, SOURCE_B])
    loaded = load_sources(path, ["165_dns_suspended", "moda_fraud_urls"])
    assert loaded == [SOURCE_A, SOURCE_B]
    assert (path.parent.stat().st_mode & 0o777) == 0o700
    assert not path.with_name(path.name + ".tmp").exists()


def test_load_ignores_unknown_keys_and_tampered_entries(tmp_path: Path) -> None:
    path = tmp_path / STORE_FILE_NAME
    path.write_text(
        json.dumps(
            {
                "format_version": 1,
                "sources": [
                    {
                        "key": "165_dns_suspended",
                        "name": "n",
                        "fetched_at": "2026-12-18T00:00:00Z",
                        "entries": {
                            "ok.top": "2026-01-01",
                            "<script>.top": None,
                            "UPPER.top": None,
                            "bad-date.top": "yesterday",
                            "x" * 300: None,
                            "nodot": None,
                        },
                    },
                    {
                        "key": "unknown",
                        "name": "n",
                        "fetched_at": "2026-12-18T00:00:00Z",
                        "entries": {},
                    },
                    {"key": "moda_fraud_urls", "name": "n", "fetched_at": "garbage", "entries": {}},
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_sources(path, ["165_dns_suspended", "moda_fraud_urls"])
    assert len(loaded) == 1
    assert dict(loaded[0].entries) == {"ok.top": date(2026, 1, 1)}


def test_load_missing_or_other_version(tmp_path: Path) -> None:
    assert load_sources(tmp_path / "missing.json", ["a"]) == []
    path = tmp_path / STORE_FILE_NAME
    path.write_text('{"format_version": 99, "sources": []}', encoding="utf-8")
    assert load_sources(path, ["a"]) == []


# --- service ----------------------------------------------------------------------------


def make_service(http, psl, tmp_path: Path, sources=None, now=NOW) -> BlocklistService:
    return BlocklistService(
        sources if sources is not None else load_sources_file(BLOCKLIST_FIXTURES / "sources.json"),
        http=http,
        psl=psl,
        protected=load_protected_domains(FIXTURES / "brands.json", psl),
        cache_dir=tmp_path / "cache",
        window_months=12,
        now=lambda: now,
    )


pytestmark = pytest.mark.anyio


async def test_refresh_from_local_files(upstream, psl, tmp_path: Path) -> None:
    async with upstream.client() as http:
        service = make_service(http, psl, tmp_path)
        assert service.snapshot is None
        assert service.lookup("bbhhshf.cc").status == "unavailable"
        assert await service.refresh() is True

    snapshot = service.snapshot
    assert snapshot is not None
    assert set(snapshot.domains) == {
        "bbhhshf.cc",
        "savvashop-place.store",
        "stock7838.netlify.app",
        "stock7832.netlify.app",
        "word1018.shop",
        "scam-path.xyz",
        "scam-port.xyz",
        "xn--g6w531d6bt95f.xn--kpry57d",
        "undated-scam.cc",
        "0xdappplus.com",
        "invest-app.vip",
        "aobeibi.shop",
        "laobeibi.shop",
        "newebpay55.democrat",
    }
    assert snapshot.dropped_protected == 2  # weebly.com and google.com
    info = service.lookup("bbhhshf.cc")
    assert (info.status, info.listed, info.sources) == (
        "ok",
        True,
        ["165_dns_suspended", "165_fake_investment"],
    )
    assert info.updated_at == "2026-12-18T12:00:00Z"
    clean = service.lookup("google.com")
    assert (clean.status, clean.listed, clean.sources) == ("ok", False, [])
    assert (tmp_path / "cache" / STORE_FILE_NAME).exists()
    assert upstream.requests == []


async def test_download_and_per_source_fallback(upstream, psl, tmp_path: Path) -> None:
    sources = [
        BlocklistSource(
            "165_dns_suspended",
            "dns",
            "csv",
            ("網域",),
            ("民國年月",),
            url="https://data.example.gov.tw/dns.csv",
        ),
        BlocklistSource(
            "moda_fraud_urls",
            "moda",
            "json",
            ("網域名稱", "偽冒網址"),
            ("接獲通報日期",),
            url="https://data.example.gov.tw/moda.json",
        ),
    ]
    upstream.add(
        "https://data.example.gov.tw/dns.csv",
        httpx.Response(200, content="網域,民國年月\nfirst.top,11511\n".encode()),
    )
    upstream.add_json(
        "https://data.example.gov.tw/moda.json",
        [{"網域名稱": "moda-one.shop", "接獲通報日期": "20261101"}],
    )
    async with upstream.client() as http:
        service = make_service(http, psl, tmp_path, sources=sources)
        assert await service.refresh() is True
        assert set(service.snapshot.domains) == {"first.top", "moda-one.shop"}

        # One source breaks: its last good copy is kept, the other one is updated.
        upstream.add("https://data.example.gov.tw/dns.csv", httpx.Response(500))
        upstream.add_json(
            "https://data.example.gov.tw/moda.json",
            [{"網域名稱": "moda-two.shop", "接獲通報日期": "20261201"}],
        )
        assert await service.refresh() is False
        assert set(service.snapshot.domains) == {"first.top", "moda-two.shop"}

        # A restarted service serves the saved copy before any download.
        restarted = make_service(http, psl, tmp_path, sources=sources)
        assert await restarted.load_cached() is True
        assert set(restarted.snapshot.domains) == {"first.top", "moda-two.shop"}


async def test_download_redirect_must_stay_on_host(upstream, psl, tmp_path: Path) -> None:
    source = BlocklistSource(
        "165_dns_suspended",
        "dns",
        "csv",
        ("網域",),
        ("民國年月",),
        url="https://data.example.gov.tw/dns.csv",
    )
    upstream.add(
        "https://data.example.gov.tw/dns.csv",
        httpx.Response(302, headers={"Location": "https://evil.example.org/dns.csv"}),
    )
    async with upstream.client() as http:
        service = make_service(http, psl, tmp_path, sources=[source])
        assert await service.refresh() is False
    assert service.snapshot is None
    assert len(upstream.requests) == 1


async def test_unparseable_source_keeps_service_unavailable(upstream, psl, tmp_path: Path) -> None:
    bad = tmp_path / "bad.csv"
    bad.write_text("no,domain,column\n1,2,3\n", encoding="utf-8")
    source = BlocklistSource("165_dns_suspended", "dns", "csv", ("網域",), ("民國年月",), path=bad)
    async with upstream.client() as http:
        service = make_service(http, psl, tmp_path, sources=[source])
        assert await service.refresh() is False
    assert service.snapshot is None
    assert service.lookup("x.top").status == "unavailable"


async def cancel(task: asyncio.Task) -> None:
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def test_run_serves_fresh_saved_copy_without_downloading(upstream, psl, tmp_path) -> None:
    async with upstream.client() as http:
        await make_service(http, psl, tmp_path).refresh()  # saves a copy fetched at NOW

        restarted = make_service(http, psl, tmp_path, now=NOW + timedelta(hours=1))
        calls = []

        async def fake_refresh() -> bool:
            calls.append(1)
            return True

        restarted.refresh = fake_refresh
        task = asyncio.create_task(restarted.run())
        await asyncio.sleep(0.05)
        assert restarted.snapshot is not None
        assert calls == []  # not due for 11 more hours
        await cancel(task)

        stale = make_service(http, psl, tmp_path, now=NOW + timedelta(hours=13))
        stale.refresh = fake_refresh
        task = asyncio.create_task(stale.run())
        await asyncio.sleep(0.05)
        assert calls == [1]
        await cancel(task)


def test_default_sources_are_remote() -> None:
    assert all(source.path is None for source in DEFAULT_SOURCES)
