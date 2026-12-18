"""Parsing of the three open-data formats (165 CSVs and the MODA JSON list)."""

from __future__ import annotations

import json
from datetime import date

import pytest

from app.blocklist_parser import (
    SourceParseError,
    decode_bytes,
    extract_host,
    parse_listing_date,
    parse_source,
    to_registrable,
)
from app.sources import DEFAULT_SOURCES

from .conftest import BLOCKLIST_FIXTURES

SOURCES = {source.key: source for source in DEFAULT_SOURCES}
IDN_TEST = "xn--" + "詐騙測試".encode("punycode").decode() + ".xn--kpry57d"  # 詐騙測試.台灣


def parse_with(key: str, data: bytes, psl):
    source = SOURCES[key]
    return parse_source(
        data,
        fmt=source.format,
        domain_fields=source.domain_fields,
        date_fields=source.date_fields,
        psl=psl,
    )


@pytest.mark.parametrize(
    ("data", "text"),
    [
        ("網域".encode(), "網域"),
        (b"\xef\xbb\xbf" + "網域".encode(), "網域"),
        ("網域".encode("cp950"), "網域"),  # Big5
        ("網域".encode("utf-16"), "網域"),
    ],
)
def test_decode_bytes(data: bytes, text: str) -> None:
    assert decode_bytes(data) == text


def test_decode_bytes_rejects_binary() -> None:
    with pytest.raises(SourceParseError):
        decode_bytes(b"abc\x80\x80def")


@pytest.mark.parametrize(
    ("value", "host"),
    [
        ("bbhhshf.cc", "bbhhshf.cc"),
        ("https://tobuyersepc24.com/57vgaqk#/login", "tobuyersepc24.com"),
        ("HTTP://User:pw@EXAMPLE.shop:8443/a", "EXAMPLE.shop"),
        ("z1.bolee5788.com/path?x=1", "z1.bolee5788.com"),
        ("*.wild.example.com", "wild.example.com"),
        (";https://newebpay55.democrat", "newebpay55.democrat"),
        ('"quoted.com"', "quoted.com"),
        ("scam.xyz\\path", "scam.xyz"),
        ("http://[2001:db8::1]:80/", "2001:db8::1"),
        ("1.2.3.4:8080", "1.2.3.4"),
    ],
)
def test_extract_host(value: str, host: str) -> None:
    assert extract_host(value) == host


@pytest.mark.parametrize(
    ("value", "result"),
    [
        ("WWW.Savvashop-Place.STORE.", ("savvashop-place.store", "ok")),
        ("stock7838.netlify.app", ("stock7838.netlify.app", "ok")),
        ("詐騙測試.台灣", (IDN_TEST, "ok")),
        ("154.209.3.50", (None, "ip")),
        ("[::1]", (None, "ip")),
        ("?shopgroovy.top", (None, "invalid")),
        ("bitgin", (None, "invalid")),
        ("netlify.app", (None, "invalid")),  # a public suffix is never a listing
        ("localhost", (None, "invalid")),
    ],
)
def test_to_registrable(psl, value: str, result: tuple) -> None:
    assert to_registrable(value, psl) == result


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("11412", date(2025, 12, 1)),  # ROC year-month (民國 114 年 12 月)
        ("9912", date(2010, 12, 1)),
        ("1140105", date(2025, 1, 5)),
        ("20230629", date(2023, 6, 29)),
        (20230629, date(2023, 6, 29)),
        ("202512", date(2025, 12, 1)),
        ("2023/12/18", date(2023, 12, 18)),
        ("114/12/18", date(2025, 12, 18)),
        ("2023-06-28T11:07:03", date(2023, 6, 28)),
        (" 2025.1.2 ", date(2025, 1, 2)),
        ("11413", None),
        ("2025", None),
        ("2023/02/30", None),
        ("未知", None),
        ("", None),
        (None, None),
        (True, None),
    ],
)
def test_parse_listing_date(value: object, expected: date | None) -> None:
    assert parse_listing_date(value) == expected


def test_dns_suspended_fixture(psl) -> None:
    parsed = parse_with(
        "165_dns_suspended", (BLOCKLIST_FIXTURES / "dns_suspended.csv").read_bytes(), psl
    )
    assert parsed.entries == {
        "bbhhshf.cc": date(2025, 12, 1),
        "savvashop-place.store": date(2025, 12, 1),
        "stock7838.netlify.app": date(2026, 11, 1),
        "stock7832.netlify.app": date(2026, 11, 1),
        "word1018.shop": date(2026, 5, 1),
        "old-scam.top": date(2025, 11, 1),
        "scam-path.xyz": date(2026, 10, 1),
        "scam-port.xyz": date(2026, 10, 1),
        "weebly.com": date(2026, 8, 1),
        "google.com": date(2026, 8, 1),
        IDN_TEST: date(2026, 7, 1),
        "undated-scam.cc": None,
    }
    stats = parsed.stats
    assert (stats.rows, stats.accepted, stats.ip, stats.invalid, stats.undated) == (17, 13, 1, 3, 1)


def test_fake_investment_fixture(psl) -> None:
    data = (BLOCKLIST_FIXTURES / "fake_investment.csv").read_bytes()
    parsed = parse_with("165_fake_investment", data, psl)
    assert parsed.entries == {
        "0857.games": date(2023, 12, 18),  # end date preferred over start date
        "0xdappplus.com": date(2025, 12, 7),
        "invest-app.vip": date(2026, 3, 7),
        "navers-shop.com": date(2025, 8, 27),
        "bbhhshf.cc": date(2026, 1, 7),
    }


def test_moda_fixture_uses_both_domain_fields(psl) -> None:
    parsed = parse_with("moda_fraud_urls", (BLOCKLIST_FIXTURES / "moda.json").read_bytes(), psl)
    assert parsed.entries == {
        "tobuyersepc24.com": date(2023, 6, 29),
        "aobeibi.shop": date(2026, 1, 5),
        "laobeibi.shop": date(2026, 1, 5),
        "newebpay55.democrat": date(2026, 10, 8),
    }
    assert (parsed.stats.rows, parsed.stats.accepted, parsed.stats.invalid) == (5, 3, 2)


def test_big5_csv_with_title_rows_and_reordered_columns(psl) -> None:
    text = "\r\n".join(
        [
            "165反詐騙諮詢專線 遭停止解析涉詐網站",
            "",
            "網站性質,網域,民國年月",
            "電子商務,big5-scam.top,11501",
            "電子商務,BIG5-SCAM.top,11503",
            "其他,,11501",
            "",
        ]
    )
    parsed = parse_with("165_dns_suspended", text.encode("cp950"), psl)
    assert parsed.entries == {"big5-scam.top": date(2026, 3, 1)}  # latest date wins


def test_undated_row_keeps_domain_in_every_window(psl) -> None:
    text = "民國年月,網域\n11001,mixed.top\n,mixed.top\n"
    parsed = parse_with("165_dns_suspended", text.encode(), psl)
    assert parsed.entries == {"mixed.top": None}


def test_csv_without_domain_column_is_rejected(psl) -> None:
    with pytest.raises(SourceParseError):
        parse_with("165_dns_suspended", b"a,b\n1,2\n", psl)


@pytest.mark.parametrize("data", [b"{not json", b'{"a": 1}', b'"text"', b"42"])
def test_json_without_records_is_rejected(psl, data: bytes) -> None:
    with pytest.raises(SourceParseError):
        parse_with("moda_fraud_urls", data, psl)


def test_json_object_wrapping_a_list(psl) -> None:
    data = json.dumps({"meta": "x", "data": [{"網域名稱": "wrapped.shop"}]}).encode()
    assert parse_with("moda_fraud_urls", data, psl).entries == {"wrapped.shop": None}


def test_csv_null_bytes_are_rejected_or_skipped(psl) -> None:
    data = "民國年月,網域\n11412,ok-domain.top\n11412,bad\x00domain.top\n".encode()
    try:
        parsed = parse_with("165_dns_suspended", data, psl)
    except SourceParseError:
        return
    assert "ok-domain.top" in parsed.entries
    assert all("\x00" not in domain for domain in parsed.entries)
