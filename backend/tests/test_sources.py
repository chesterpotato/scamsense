"""BLOCKLIST_SOURCES_FILE validation and protected-domain loading."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.protected import ProtectedDomains, load_protected_domains, parse_protected_list
from app.sources import DEFAULT_SOURCES, SourcesFileError, load_sources_file

from .conftest import BLOCKLIST_FIXTURES, FIXTURES


def write(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "sources.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


def test_default_sources_match_the_spec() -> None:
    by_key = {source.key: source for source in DEFAULT_SOURCES}
    assert set(by_key) == {"165_dns_suspended", "165_fake_investment", "moda_fraud_urls"}
    assert all(source.url and source.url.startswith("https://") for source in DEFAULT_SOURCES)
    assert by_key["165_dns_suspended"].name == "165 遭停止解析涉詐網站"
    assert by_key["moda_fraud_urls"].url == "https://www-api.moda.gov.tw/OpenData/Files/16352"


def test_fixture_sources_file_inherits_defaults() -> None:
    sources = load_sources_file(BLOCKLIST_FIXTURES / "sources.json")
    assert [s.key for s in sources] == [
        "165_dns_suspended",
        "165_fake_investment",
        "moda_fraud_urls",
    ]
    dns = sources[0]
    assert dns.url is None
    assert dns.path == (BLOCKLIST_FIXTURES / "dns_suspended.csv").resolve()
    assert dns.domain_fields == ("網域",) and dns.format == "csv"


def test_custom_source(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        {
            "sources": [
                {
                    "key": "mirror_1",
                    "name": "Mirror",
                    "format": "json",
                    "domain_fields": ["domain"],
                    "url": "https://mirror.example.org/list.json",
                }
            ]
        },
    )
    (source,) = load_sources_file(path)
    assert (source.key, source.format, source.domain_fields, source.date_fields) == (
        "mirror_1",
        "json",
        ("domain",),
        (),
    )
    assert source.url == "https://mirror.example.org/list.json" and source.path is None


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"sources": []},
        {"sources": "x"},
        {"sources": ["x"]},
        {"sources": [{"key": "Bad Key", "path": "a.csv"}]},
        {"sources": [{"key": "165_dns_suspended"}]},  # neither url nor path
        {"sources": [{"key": "165_dns_suspended", "path": "a", "url": "https://a.example/"}]},
        {"sources": [{"key": "165_dns_suspended", "url": "http://insecure.example/a.csv"}]},
        {"sources": [{"key": "165_dns_suspended", "url": "https://u:p@a.example/a.csv"}]},
        {"sources": [{"key": "165_dns_suspended", "url": "file:///etc/passwd"}]},
        {"sources": [{"key": "165_dns_suspended", "format": "xml", "path": "a"}]},
        {"sources": [{"key": "new_source", "path": "a.csv"}]},  # unknown key needs columns
        {
            "sources": [
                {"key": "165_dns_suspended", "path": "a"},
                {"key": "165_dns_suspended", "path": "b"},
            ]
        },
        {"sources": [{"key": "165_dns_suspended", "path": "a", "domain_fields": []}]},
        {"sources": [{"key": "165_dns_suspended", "path": "a", "name": "x\u202e"}]},
        {"sources": [{"key": "165_dns_suspended", "path": "a", "name": "x" * 101}]},
        {"sources": [{"key": f"k{i}", "path": "a"} for i in range(21)]},
    ],
)
def test_invalid_sources_files(tmp_path: Path, data: object) -> None:
    with pytest.raises(SourcesFileError):
        load_sources_file(write(tmp_path, data))


def test_unreadable_sources_files(tmp_path: Path) -> None:
    with pytest.raises(SourcesFileError):
        load_sources_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(SourcesFileError):
        load_sources_file(bad)
    big = tmp_path / "big.json"
    big.write_bytes(b" " * 1_000_001)
    with pytest.raises(SourcesFileError, match="too large"):
        load_sources_file(big)


# --- protected domains ------------------------------------------------------------------


def test_parse_protected_list(psl) -> None:
    protected = parse_protected_list(
        "# comment\n.gov.tw\nGoogle.com   # inline comment\nwww.weebly.com\nnot valid!\ncom.tw\n\n",
        psl,
    )
    assert "google.com" in protected
    assert "weebly.com" in protected  # reduced to the registrable domain
    assert "moi.gov.tw" in protected
    assert "a.b.gov.tw" in protected
    assert "gov.tw" not in protected
    assert "evilgov.tw" not in protected
    assert "com.tw" not in protected
    assert 123 not in protected


def test_builtin_list_protects_major_platforms(psl) -> None:
    protected = load_protected_domains(None, psl)
    for domain in ["google.com", "facebook.com", "line.me", "weebly.com", "moe.edu.tw", "nasa.gov"]:
        assert domain in protected
    for domain in ["bbhhshf.cc", "stock7838.netlify.app", "someone.wixsite.com"]:
        assert domain not in protected


def test_brands_json_adds_official_domains(psl) -> None:
    protected = load_protected_domains(FIXTURES / "brands.json", psl)
    for domain in ["cathaybk.com.tw", "cathayholdings.com", "pchome.com.tw", "sharepoint.com"]:
        assert domain in protected
    assert "cathaybk-cdn.net" in protected  # infraDomains count as official
    assert "blogspot.com" not in protected  # a public suffix, never a registrable domain


@pytest.mark.parametrize("content", [None, "{broken", "[]", '{"brands": "x"}'])
def test_missing_or_broken_brands_json(psl, tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "brands.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    protected = load_protected_domains(path, psl)
    assert "google.com" in protected  # the built-in list still applies
    assert isinstance(protected, ProtectedDomains)
