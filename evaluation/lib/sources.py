"""Raw data sources: provenance, licence, and readers for each published file format.

Readers only parse text. They yield the published value (host or URL string) unchanged; turning
it into a hostname is :mod:`lib.hostnames`' job.
"""

import csv
import gzip
import html
import io
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

OGDL_TW = "政府資料開放授權條款-第1版（OGDL-Taiwan 1.0，與 CC BY 4.0 相容）"


@dataclass(frozen=True)
class Source:
    """One downloadable raw dataset."""

    key: str
    title: str
    publisher: str
    landing_page: str
    url: str
    raw_file: str
    licence: str
    citation: str


SOURCES: dict[str, Source] = {s.key: s for s in (
    Source(
        "165_dns_suspended", "165反詐騙諮詢專線_遭停止解析涉詐網站", "內政部警政署",
        "https://data.gov.tw/dataset/176455",
        "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
        "29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/5588B708-4232-4C24-9A24-E4771EB5486A/download",
        "165_dns_suspended.csv", OGDL_TW,
        "內政部警政署（2026）。165反詐騙諮詢專線_遭停止解析涉詐網站。政府資料開放平臺，資料集 176455。",
    ),
    Source(
        "165_fake_investment", "165反詐騙諮詢專線_假投資(博弈)網站", "內政部警政署",
        "https://data.gov.tw/dataset/160055",
        "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
        "033197D4-70F4-45EB-9FB8-6D83532B999A/resource/A00B1802-6A4A-42B4-B842-B66A2D937DAE/download",
        "165_fake_investment.csv", OGDL_TW,
        "內政部警政署（2026）。165反詐騙諮詢專線_假投資(博弈)網站。政府資料開放平臺，資料集 160055。",
    ),
    Source(
        "moda_fraud_urls", "數位發展部數位產業署聲請詐騙網域名稱停止解析網址清單", "數位發展部數位產業署",
        "https://data.gov.tw/dataset/165027",
        # 16352 is the JSON distribution (12998 is the XML one), per the data.gov.tw metadata.
        "https://www-api.moda.gov.tw/OpenData/Files/16352",
        "moda_fraud_urls.json", OGDL_TW,
        "數位發展部數位產業署（2026）。數位發展部數位產業署聲請詐騙網域名稱停止解析網址清單。政府資料開放平臺，資料集 165027。",
    ),
    Source(
        "openphish", "OpenPhish Community Phishing Feed", "OpenPhish",
        "https://openphish.com/phishing_feeds.html",
        "https://openphish.com/feed.txt",
        "openphish_feed.txt",
        "OpenPhish Terms of Use（https://openphish.com/terms.html）：僅限個人或學術研究、非商業使用，未經書面同意不得散布或製作衍生著作",
        "OpenPhish Community Phishing Feed, https://openphish.com/feed.txt（擷取日期見 retrieved）。",
    ),
    Source(
        "phishtank", "PhishTank verified online phishing URLs", "PhishTank（Cisco Talos Intelligence Group）",
        "https://phishtank.org/developer_info.php",
        "https://data.phishtank.com/data/online-valid.csv.gz",
        "phishtank_online-valid.csv.gz",
        "PhishTank FAQ：資料免費，商業與非商業用途皆可",
        "PhishTank, online-valid.csv.gz, https://phishtank.org/（擷取日期見 retrieved）。",
    ),
    Source(
        "tranco", "Tranco top-1M list N4J7W", "Tranco（KU Leuven / imec-DistriNet）",
        "https://tranco-list.eu/list/N4J7W",
        "https://tranco-list.eu/download/N4J7W/1000000",
        "tranco_N4J7W_top1m.csv",
        "Tranco 未另訂授權，要求引用論文；上游資料含 CC BY-NC 4.0（Cloudflare Radar），視為非商業使用",
        "V. Le Pochat, T. Van Goethem, S. Tajalizadehkhoob, M. Korczyński, W. Joosen. "
        "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation. NDSS 2019. "
        "doi:10.14722/ndss.2019.23386. List N4J7W, https://tranco-list.eu/list/N4J7W。",
    ),
    Source(
        "fsc_financial_institutions", "金融機構基本資料查詢", "金融監督管理委員會",
        "https://data.gov.tw/dataset/6041",
        "https://stat.fsc.gov.tw/api/v1/public/datasets/6041/export",
        "fsc_financial_institutions.csv", OGDL_TW,
        "金融監督管理委員會（2026）。金融機構基本資料查詢。政府資料開放平臺，資料集 6041。",
    ),
    Source(
        "gov_tw_agencies", "政府一、二級機關(含地方政府)全球資訊網網址", "數位發展部",
        "https://data.gov.tw/dataset/12603",
        "https://www.gov.tw/govorgan.csv",
        "gov_tw_agencies.csv", OGDL_TW,
        "數位發展部（2026）。政府一、二級機關(含地方政府)全球資訊網網址。政府資料開放平臺，資料集 12603。",
    ),
)}

TAIWAN_FRAUD_SOURCES = ("165_dns_suspended", "165_fake_investment", "moda_fraud_urls")
PHISHING_SOURCES = ("openphish", "phishtank")

FAKE_INVESTMENT_CATEGORY = "假投資(博弈)網站"
FINANCIAL_INSTITUTION_CATEGORY = "金融機構"
GOVERNMENT_CATEGORY = "政府機關"
TAIWAN_POPULAR_CATEGORY = "台灣熱門網站"  # the 300 best-ranked Tranco .tw domains (tw_sites.csv)
TAIWAN_LONG_TAIL_CATEGORY = "台灣長尾網站"  # Tranco .tw domains ranked below the negative range
# Obvious typos in 176455 網站性質 (research notes): merged before per-category statistics.
CATEGORY_ALIASES = {"金融保健": "金融保險", "金融保線": "金融保險"}


@dataclass(frozen=True)
class RawEntry:
    """One published row: the raw host/URL value plus the metadata we keep."""

    value: str
    listed_date: str = ""  # ISO YYYY-MM-DD, "" when unknown
    created_date: str = ""
    category: str = ""


def roc_month_to_iso(value: str) -> str:
    """'11412' (ROC year 114, month 12) -> '2025-12-01' (month granularity -> first day)."""
    match = re.fullmatch(r"(\d{2,3})(\d{2})", value.strip())
    if not match:
        raise ValueError(f"not a ROC year-month: {value!r}")
    return date(int(match[1]) + 1911, int(match[2]), 1).isoformat()


def slash_date_to_iso(value: str) -> str:
    """'2023/12/12' -> '2023-12-12'."""
    match = re.fullmatch(r"(\d{4})/(\d{1,2})/(\d{1,2})", value.strip())
    if not match:
        raise ValueError(f"not a YYYY/MM/DD date: {value!r}")
    return date(int(match[1]), int(match[2]), int(match[3])).isoformat()


def compact_date_to_iso(value: str) -> str:
    """'20230629' -> '2023-06-29'."""
    match = re.fullmatch(r"(\d{4})(\d{2})(\d{2})", value.strip())
    if not match:
        raise ValueError(f"not a YYYYMMDD date: {value!r}")
    return date(int(match[1]), int(match[2]), int(match[3])).isoformat()


def datetime_to_date(value: str) -> str:
    """ISO 8601 date-time -> calendar date ('2026-12-18T08:31:40+00:00' -> '2026-12-18').

    Offset-aware values are converted to UTC first; naive values are taken as published.
    """
    moment = datetime.fromisoformat(value.strip())
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.date().isoformat()


def _or_empty(parse, value: str) -> str:
    try:
        return parse(value)
    except ValueError:
        return ""


def _fix_mojibake(text: str) -> str:
    """Repair UTF-8 text that was decoded as Latin-1 ('SociÃ©tÃ©' -> 'Société')."""
    try:
        return text.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return text


def _csv_rows(path: Path, encoding: str, required: tuple[str, ...]) -> Iterator[dict]:
    reader = csv.DictReader(io.StringIO(path.read_bytes().decode(encoding)), restval="")
    missing = [column for column in required if column not in (reader.fieldnames or ())]
    if missing:
        raise ValueError(f"{path.name}: missing columns {missing}; the publisher changed the format")
    yield from reader


def read_165_dns_suspended(path: Path) -> Iterator[RawEntry]:
    """data.gov.tw 176455 CSV (UTF-8 BOM): 民國年月,網域,網站性質,法律依據,聲請單位."""
    for row in _csv_rows(path, "utf-8-sig", ("民國年月", "網域", "網站性質")):
        category = row["網站性質"].strip()
        yield RawEntry(
            row["網域"], _or_empty(roc_month_to_iso, row["民國年月"]),
            category=CATEGORY_ALIASES.get(category, category),
        )


def read_165_fake_investment(path: Path) -> Iterator[RawEntry]:
    """data.gov.tw 160055 CSV (UTF-8 BOM): 網站名稱,網址,件數,統計起始日期,統計結束日期."""
    for row in _csv_rows(path, "utf-8-sig", ("網址", "統計起始日期")):
        yield RawEntry(
            row["網址"], _or_empty(slash_date_to_iso, row["統計起始日期"]),
            category=FAKE_INVESTMENT_CATEGORY,
        )


def read_moda_fraud_urls(path: Path) -> Iterator[RawEntry]:
    """data.gov.tw 165027 JSON list; the host is taken from 偽冒網址 (not 網域名稱)."""
    records = json.loads(path.read_bytes().decode("utf-8-sig"))
    if not isinstance(records, list):
        raise ValueError(f"{path.name}: expected a JSON list")
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("偽冒網址"), str):
            raise ValueError(f"{path.name}: record without a 偽冒網址 string")
        yield RawEntry(
            record["偽冒網址"],
            _or_empty(compact_date_to_iso, str(record.get("接獲通報日期", ""))),
            _or_empty(datetime_to_date, str(record.get("詐騙網站創建日期", ""))),
            str(record.get("一頁式數位經濟詐騙網站", "")).strip(),
        )


import re
from urllib.parse import urlsplit, urlunsplit

_EMAIL_IN_PATH = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _redact_phishing_url(raw_url: str) -> str:
    """Strip query/fragment and redact e-mail literals in the path (BE-07)."""
    text = raw_url.strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return _EMAIL_IN_PATH.sub("[redacted]", text.split("?", 1)[0].split("#", 1)[0])
    if not parts.scheme or not parts.netloc:
        return _EMAIL_IN_PATH.sub("[redacted]", text.split("?", 1)[0].split("#", 1)[0])
    clean_path = _EMAIL_IN_PATH.sub("[redacted]", parts.path)
    return urlunsplit((parts.scheme, parts.netloc, clean_path, "", ""))


def read_openphish(path: Path, snapshot_date: str) -> Iterator[RawEntry]:
    """OpenPhish community feed: one URL per line, no timestamps (``snapshot_date`` is used)."""
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            yield RawEntry(_redact_phishing_url(line), snapshot_date)


def read_phishtank(path: Path) -> Iterator[RawEntry]:
    """PhishTank online-valid.csv.gz; rows not marked verified are skipped."""
    with gzip.open(path, "rt", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, restval="")
        for column in ("url", "submission_time", "verified", "target"):
            if column not in (reader.fieldnames or ()):
                raise ValueError(f"{path.name}: missing column {column!r}")
        for row in reader:
            if row["verified"].strip().lower() != "yes":
                continue
            yield RawEntry(
                _redact_phishing_url(row["url"]), _or_empty(datetime_to_date, row["submission_time"]),
                category=_fix_mojibake(html.unescape(row["target"])),
            )


def read_tranco(path: Path) -> Iterator[tuple[int, str]]:
    """Tranco CSV without header: ``rank,domain``."""
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        rank, _, domain = line.partition(",")
        if not rank.strip().isdigit() or not domain.strip():
            raise ValueError(f"{path.name}:{line_number}: expected 'rank,domain'")
        yield int(rank), domain.strip()


def read_fsc_financial_institutions(path: Path) -> Iterator[RawEntry]:
    """FSC 6041 CSV: only rows with a 金融機構網址 (head offices) are yielded."""
    for row in _csv_rows(path, "utf-8-sig", ("金融機構網址",)):
        if row["金融機構網址"].strip():
            yield RawEntry(row["金融機構網址"], category=FINANCIAL_INSTITUTION_CATEGORY)


def read_gov_tw_agencies(path: Path) -> Iterator[RawEntry]:
    """gov.tw govorgan.csv: 機關代碼,全名,OID,網址."""
    for row in _csv_rows(path, "utf-8-sig", ("網址",)):
        if row["網址"].strip():
            yield RawEntry(row["網址"], category=GOVERNMENT_CATEGORY)
