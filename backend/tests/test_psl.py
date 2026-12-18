"""Public Suffix List reduction (normal, wildcard, exception and private rules)."""

from __future__ import annotations

import pytest

from app.psl import PublicSuffixList

SAMPLE = """
// comment lines and blank lines are ignored
com
tw
com.tw
*.ck
!www.ck
jp
*.kawasaki.jp
!city.kawasaki.jp
台灣
// ===BEGIN PRIVATE DOMAINS===
github.io
blogspot.com
"""


@pytest.fixture
def sample() -> PublicSuffixList:
    return PublicSuffixList(SAMPLE)


@pytest.mark.parametrize(
    ("host", "suffix", "registrable"),
    [
        ("example.com", "com", "example.com"),
        ("a.b.example.com", "com", "example.com"),
        ("cathaybk.com.tw", "com.tw", "cathaybk.com.tw"),
        ("www.cathaybk.com.tw", "com.tw", "cathaybk.com.tw"),
        ("dcard.tw", "tw", "dcard.tw"),
        ("foo.bar.ck", "bar.ck", "foo.bar.ck"),  # wildcard
        ("bar.ck", "bar.ck", None),
        ("www.ck", "ck", "www.ck"),  # exception
        ("a.www.ck", "ck", "www.ck"),
        ("x.city.kawasaki.jp", "kawasaki.jp", "city.kawasaki.jp"),
        ("x.other.kawasaki.jp", "other.kawasaki.jp", "x.other.kawasaki.jp"),
        ("user.github.io", "github.io", "user.github.io"),
        ("a.user.github.io", "github.io", "user.github.io"),
        ("blog.blogspot.com", "blogspot.com", "blog.blogspot.com"),
        ("xn--rhq21tp4s36u.xn--kpry57d", "xn--kpry57d", "xn--rhq21tp4s36u.xn--kpry57d"),
        ("example.unknowntld", "unknowntld", "example.unknowntld"),  # implicit "*" rule
        ("com", "com", None),
        ("com.tw", "com.tw", None),
        ("github.io", "github.io", None),
    ],
)
def test_rules(sample: PublicSuffixList, host: str, suffix: str, registrable: str | None) -> None:
    assert sample.public_suffix(host) == suffix
    assert sample.registrable_domain(host) == registrable


@pytest.mark.parametrize(
    ("host", "registrable"),
    [
        ("www.google.com", "google.com"),
        ("www.cathaybk.com.tw", "cathaybk.com.tw"),
        ("shop.momoshop.com.tw", "momoshop.com.tw"),
        ("abc.gov.tw", "abc.gov.tw"),
        ("stock7838.netlify.app", "stock7838.netlify.app"),
        ("someone.wixsite.com", "someone.wixsite.com"),
        ("x.someone.github.io", "someone.github.io"),
        ("example.co.uk", "example.co.uk"),
        ("www.xn--rhq21tp4s36u.xn--kpry57d", "xn--rhq21tp4s36u.xn--kpry57d"),
        ("scam.xn--kprw13d", "scam.xn--kprw13d"),
    ],
)
def test_bundled_list(psl: PublicSuffixList, host: str, registrable: str) -> None:
    assert psl.registrable_domain(host) == registrable


def test_bundled_list_size(psl: PublicSuffixList) -> None:
    assert len(psl) > 9000
