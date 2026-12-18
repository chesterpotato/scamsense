"""End-to-end test of prepare_datasets.build_datasets on small synthetic raw files (all hosts are
made up; nothing is fetched)."""

import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import prepare_datasets

from . import sources
from .psl import PublicSuffixes

RAW = {
    "165_dns_suspended": "民國年月,網域,網站性質,法律依據,聲請單位\n"
                         "11501,www.scam-a.top,金融保健,x,y\n"
                         "11508,scam-b.shop,電子商務,x,y\n"
                         "11510,http://login.scam-c.xyz/x,資訊服務,x,y\n"
                         "11502,play.google.com,資訊服務,x,y\n"
                         "11505,fraud-tw.com.tw,金融保險,x,y\n"
                         "11503,?bad,資訊服務,x,y\n"
                         "11504,github.io,資訊服務,x,y\n",
    "165_fake_investment": "網站名稱,網址,件數,統計起始日期,統計結束日期\n"
                           "假平台,https://invest-d.vip/app,3,2025/12/01,2025/12/07\n"
                           "假平台二,scam-a.top,1,2025/11/01,2025/11/07\n",
    "openphish": "https://phish-m.com/login\nhttps://scam-c.xyz/x\nhttp://192.0.2.9/x\n",
    "tranco": "1,google.com\n2,github.io\n5,bigsite.com\n1500,news-f.com\n2500,popular-tw.com.tw\n"
              "3000,bank-k.com.tw\n150000,blog-g.net\n250000,mall-h.com.tw\n260000,fraud-tw.com.tw\n"
              "300000,other-z.com\n400000,scam-b.shop\n",
    "fsc_financial_institutions": "金融機構名稱,金融機構網址\n甲銀行,https://www.bank-k.com.tw\n乙銀行,https://bank-q.com.tw\n",
    "gov_tw_agencies": "機關代碼,全名,OID,網址\n1,甲機關,x,https://www.agency-l.gov.tw\n",
}
MODA = [
    {"偽冒網址": "https://shop-e.com/p", "接獲通報日期": "20261001", "詐騙網站創建日期": "2026-09-20T00:00:00+08:00",
     "一頁式數位經濟詐騙網站": "疑似假冒某購物網站"},
    {"偽冒網址": ";http://shop-f.com", "接獲通報日期": "20260301", "詐騙網站創建日期": "", "一頁式數位經濟詐騙網站": "x"},
]
PHISHTANK = ("phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
             "1,https://phish-o.net/,d,2026-12-01T10:00:00+00:00,yes,v,yes,Other\n"
             "2,https://unverified.example/,d,2026-12-01T10:00:00+00:00,no,v,yes,Other\n")


class BuildDatasetsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp)
            for key, text in RAW.items():
                (raw / sources.SOURCES[key].raw_file).write_text(text, encoding="utf-8")
            (raw / sources.SOURCES["moda_fraud_urls"].raw_file).write_text(json.dumps(MODA, ensure_ascii=False), encoding="utf-8")
            with gzip.open(raw / sources.SOURCES["phishtank"].raw_file, "wt", encoding="utf-8") as handle:
                handle.write(PHISHTANK)
            manifest = {"sources": {"openphish": {"retrieved": "2026-12-18"}}}
            with mock.patch.object(prepare_datasets, "TAIWAN_TOP_SITES", 2):
                cls.outputs, cls.report = prepare_datasets.build_datasets(PublicSuffixes(), raw, manifest)

    def rows(self, name):
        return {r["domain"] or r["host"]: r for r in self.outputs[name]}

    def test_fraud_lists_are_deduplicated_and_split_by_first_listing(self):
        dns = self.rows("165_dns_suspended.csv")
        self.assertEqual(set(dns), {"scam-a.top", "scam-b.shop", "scam-c.xyz", "google.com", "fraud-tw.com.tw"})
        self.assertEqual(dns["scam-a.top"]["ml_split"], "train")  # 160055 lists it in 2025-11
        self.assertEqual(dns["scam-a.top"]["category"], "金融保險")
        self.assertEqual((dns["scam-b.shop"]["ml_split"], dns["scam-c.xyz"]["ml_split"]), ("val", "test"))
        self.assertEqual(dns["scam-c.xyz"]["url"], "http://login.scam-c.xyz/x")
        self.assertEqual(dns["google.com"]["ml_split"], "")  # popular platform: neither positive nor negative
        self.assertEqual(self.report["sources"]["165_dns_suspended"]["skipped_by_reason"],
                         {"host_is_public_suffix": 1, "question_mark_prefix": 1})
        moda = self.rows("moda_fraud_urls.csv")
        self.assertEqual((moda["shop-e.com"]["created_date"], moda["shop-f.com"]["ml_split"]), ("2026-09-19", "train"))

    def test_benign_sets_and_flagged_domains(self):
        self.assertEqual(set(self.rows("tranco_top1000.csv")), {"bigsite.com"})
        flagged = self.report["flaggedBenignDomains"]
        self.assertEqual([(f["domain"], f["set"]) for f in flagged], [("google.com", "tranco_top1000")])
        self.assertEqual(flagged[0]["listedIn"][0]["host"], "play.google.com")
        tw = self.rows("tw_sites.csv")
        self.assertEqual(set(tw), {"popular-tw.com.tw", "bank-k.com.tw", "bank-q.com.tw", "agency-l.gov.tw"})
        self.assertEqual(tw["bank-k.com.tw"]["source"], "tranco;fsc_financial_institutions")

    def test_negatives(self):
        negatives = self.rows("tranco_train_negatives.csv")
        self.assertEqual(set(negatives), {"news-f.com", "blog-g.net", "mall-h.com.tw"})
        self.assertEqual(negatives["mall-h.com.tw"]["category"], sources.TAIWAN_LONG_TAIL_CATEGORY)
        self.assertEqual(negatives["news-f.com"]["category"], "")
        self.assertTrue(all(r["ml_split"] in ("train", "val", "test") for r in negatives.values()))
        self.assertEqual(self.report["negatives"]["excluded"],
                         {"benign_evaluation_domain": 2, "listed_by_taiwan_fraud_lists": 1})
        self.assertEqual(self.report["negatives"]["taiwanLongTail"]["rows"], 1)

    def test_other_outputs(self):
        self.assertEqual(set(self.rows("openphish.csv")), {"phish-m.com", "scam-c.xyz"})
        self.assertEqual(set(self.rows("phishtank.csv")), {"phish-o.net"})
        self.assertEqual([r["host"] for r in self.outputs["ip_literals.csv"]], ["192.0.2.9"])
        popular = self.report["taiwanFraudUnion"]["excludedFromModelAsPopular"]
        self.assertEqual(popular, [{"domain": "google.com", "rank": 1, "sources": ["165_dns_suspended"]}])
        self.assertEqual({r["eval_split"] for rows in self.outputs.values() for r in rows} - {"dev", "test"}, set())


if __name__ == "__main__":
    unittest.main()
