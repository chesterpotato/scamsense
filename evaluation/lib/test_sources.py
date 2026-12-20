"""Tests for lib.sources: date parsers, file readers (on small synthetic files) and provenance."""

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from . import sources
from .sources import RawEntry


class DateParserTest(unittest.TestCase):
    def test_roc_month(self):
        self.assertEqual(sources.roc_month_to_iso("11412"), "2025-12-01")
        self.assertEqual(sources.roc_month_to_iso(" 9901 "), "2010-01-01")
        for bad in ("114-12", "11413", "2025"):
            with self.assertRaises(ValueError):
                sources.roc_month_to_iso(bad)

    def test_other_formats(self):
        self.assertEqual(sources.slash_date_to_iso("2023/1/5"), "2023-01-05")
        self.assertEqual(sources.compact_date_to_iso("20230629"), "2023-06-29")
        self.assertEqual(sources.datetime_to_date("2026-12-18T23:30:00-02:00"), "2026-12-19")
        self.assertEqual(sources.datetime_to_date("2026-12-18T23:30:00"), "2026-12-18")
        with self.assertRaises(ValueError):
            sources.compact_date_to_iso("2023-06-29")


class ReaderTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name: str, text: str, encoding: str = "utf-8-sig") -> Path:
        path = self.dir / name
        path.write_bytes(text.encode(encoding))
        return path

    def test_165_dns_suspended(self):
        path = self.write("a.csv", "民國年月,網域,網站性質,法律依據,聲請單位\n"
                                   "11412,scam-one.example,金融保健,x,y\n"
                                   "bad,scam-two.example,電子商務,x,y\n")
        self.assertEqual(list(sources.read_165_dns_suspended(path)), [
            RawEntry("scam-one.example", "2025-12-01", category="金融保險"),
            RawEntry("scam-two.example", "", category="電子商務"),
        ])

    def test_missing_columns_are_reported(self):
        path = self.write("a.csv", "年月,網址\n11412,x.example\n")
        with self.assertRaisesRegex(ValueError, "missing columns"):
            list(sources.read_165_dns_suspended(path))

    def test_165_fake_investment(self):
        path = self.write("b.csv", "網站名稱,網址,件數,統計起始日期,統計結束日期\n"
                                   "假平台,https://invest.example/app,3,2023/12/12,2023/12/18\n")
        self.assertEqual(list(sources.read_165_fake_investment(path)), [
            RawEntry("https://invest.example/app", "2023-12-12", category=sources.FAKE_INVESTMENT_CATEGORY)])

    def test_moda_json(self):
        records = [{"網域名稱": "ignored.example", "偽冒網址": "https://shop.example/p",
                    "接獲通報日期": "20260115", "詐騙網站創建日期": "2026-01-10T03:00:00+08:00",
                    "一頁式數位經濟詐騙網站": " 偽冒電商一頁式詐騙 "}]
        path = self.write("c.json", json.dumps(records, ensure_ascii=False))
        self.assertEqual(list(sources.read_moda_fraud_urls(path)), [
            RawEntry("https://shop.example/p", "2026-01-15", "2026-01-09", "偽冒電商一頁式詐騙")])
        for bad in ({"偽冒網址": "x"}, [{"網域名稱": "x"}]):
            with self.assertRaises(ValueError):
                list(sources.read_moda_fraud_urls(self.write("d.json", json.dumps(bad))))

    def test_openphish(self):
        path = self.write("feed.txt", "https://a.example/x\n\n  \nhttps://b.example/\n", "utf-8")
        self.assertEqual([e.value for e in sources.read_openphish(path, "2026-12-18")],
                         ["https://a.example/x", "https://b.example/"])
        self.assertEqual({e.listed_date for e in sources.read_openphish(path, "2026-12-18")}, {"2026-12-18"})

    def test_phishtank(self):
        path = self.dir / "pt.csv.gz"
        rows = ("phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
                "1,https://a.example/,d,2026-12-01T10:00:00+00:00,yes,v,yes,Soci&eacute;t&eacute; G\n"
                "2,https://b.example/,d,2026-12-02T10:00:00+00:00,no,v,yes,Other\n"
                "3,\"https://c.example/login/victim@corp.com?email=alice@example.org#bob@example.net\",d,2026-12-03T10:00:00+00:00,yes,v,yes,SociÃ©tÃ©\n")
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            handle.write(rows)
        entries = list(sources.read_phishtank(path))
        self.assertEqual([(e.value, e.listed_date, e.category) for e in entries], [
            ("https://a.example/", "2026-12-01", "Société G"),
            ("https://c.example/login/[redacted]", "2026-12-03", "Société"),
        ])

    def test_tranco(self):
        path = self.write("t.csv", "1,google.com\n2,example.org\n\n", "utf-8")
        self.assertEqual(list(sources.read_tranco(path)), [(1, "google.com"), (2, "example.org")])
        with self.assertRaises(ValueError):
            list(sources.read_tranco(self.write("bad.csv", "google.com,1\n", "utf-8")))

    def test_benign_lists_skip_rows_without_url(self):
        fsc = self.write("fsc.csv", "金融機構名稱,金融機構網址\n甲銀行,https://www.bank-a.com.tw\n乙分行,\n")
        gov = self.write("gov.csv", "機關代碼,全名,OID,網址\n1,甲機關,x,https://www.a.gov.tw\n2,乙機關,y,\n")
        self.assertEqual([e.value for e in sources.read_fsc_financial_institutions(fsc)], ["https://www.bank-a.com.tw"])
        self.assertEqual([e.category for e in sources.read_gov_tw_agencies(gov)], [sources.GOVERNMENT_CATEGORY])


class ProvenanceTest(unittest.TestCase):
    def test_every_source_is_documented(self):
        for key, source in sources.SOURCES.items():
            self.assertEqual(source.key, key)
            self.assertTrue(source.url.startswith("https://"), key)
            for field in ("title", "publisher", "landing_page", "raw_file", "licence", "citation"):
                self.assertTrue(getattr(source, field).strip(), f"{key}.{field}")


if __name__ == "__main__":
    unittest.main()
