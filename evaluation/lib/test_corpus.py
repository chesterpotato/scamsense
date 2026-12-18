"""Tests for lib.corpus, lib.model_eval, lib.model_report and the training script's helpers."""

import tempfile
import unittest
from pathlib import Path

import train_domain_model

from .corpus import MODA_ONLY_GROUP, featurize, load_corpus
from .csvio import COLUMNS, write_rows
from .domain_model import DomainModel
from .model_eval import evaluate, summary
from .model_report import render_markdown
from .psl import PublicSuffixes
from .sources import FAKE_INVESTMENT_CATEGORY, TAIWAN_LONG_TAIL_CATEGORY

THRESHOLDS = {"high": 0.9, "medium": 0.8, "low": 0.6}


def row(domain, source="", category="", listed="", rank="", split=""):
    return dict.fromkeys(COLUMNS, "") | {"domain": domain, "host": domain, "source": source, "category": category,
                                         "listed_date": listed, "rank": rank, "ml_split": split}


def write_datasets(directory: Path, moda_split_of_c: str = "test") -> None:
    files = {
        "165_dns_suspended.csv": [
            row("scam-a.top", "165_dns_suspended", "金融保險", "2026-01-05", split="train"),
            row("scam-b.shop", "165_dns_suspended", "電子商務", "2026-07-10", split="val"),
            row("scam-c.xyz", "165_dns_suspended", "資訊服務", "2026-09-15", split="test"),
            row("google.com", "165_dns_suspended", "資訊服務", "2026-02-01", rank="1"),
            row("dup-j.com", "165_dns_suspended", "電子商務", "2026-07-02", split="val"),
        ],
        "165_fake_investment.csv": [
            row("invest-d.vip", "165_fake_investment", FAKE_INVESTMENT_CATEGORY, "2025-12-01", split="train"),
            row("scam-a.top", "165_fake_investment", FAKE_INVESTMENT_CATEGORY, "2025-11-01", split="train"),
        ],
        "moda_fraud_urls.csv": [
            row("shop-e.com", "moda_fraud_urls", "疑似假冒某購物網站", "2026-10-01", split="test"),
            row("scam-c.xyz", "moda_fraud_urls", "疑似假冒某購物網站", "2026-09-20", split=moda_split_of_c),
        ],
        "tranco_train_negatives.csv": [
            row("news-f.com", "tranco", rank="1500", split="train"),
            row("dup-j.com", "tranco", rank="1600", split="train"),
            row("blog-g.net", "tranco", rank="2000", split="val"),
            row("mall-h.com.tw", "tranco", TAIWAN_LONG_TAIL_CATEGORY, rank="250000", split="test"),
            row("wiki-i.org", "tranco", rank="3000", split="test"),
        ],
        "tranco_top1000.csv": [row("bigsite.com", "tranco", rank="10")],
        "tw_sites.csv": [row("bank-k.com.tw", "tranco;fsc_financial_institutions"),
                         row("agency-l.gov.tw", "gov_tw_agencies")],
        "openphish.csv": [row("phish-m.com", "openphish"), row("scam-c.xyz", "openphish"),
                          row("abused-n.com", "openphish", rank="500")],
        "phishtank.csv": [row("phish-o.net", "phishtank")],
    }
    for name, rows in files.items():
        write_rows(directory / name, rows)


class CorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._tmp.name)
        write_datasets(cls.dir)
        cls.corpus = load_corpus(cls.dir)
        cls.feats = featurize(cls.corpus.all_domains(), PublicSuffixes())

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_roles(self):
        corpus = self.corpus
        self.assertEqual(corpus.split("positives", "train"), ["scam-a.top", "invest-d.vip"])
        self.assertEqual(corpus.split("positives", "test"), ["scam-c.xyz", "shop-e.com"])
        self.assertNotIn("google.com", corpus.positives)
        self.assertEqual(corpus.split("negatives", "test"), ["mall-h.com.tw", "wiki-i.org"])
        self.assertEqual(corpus.split("negatives", "test", long_tail=False), ["wiki-i.org"])
        self.assertEqual(corpus.long_tail, {"mall-h.com.tw"})

    def test_first_listing_and_category(self):
        corpus = self.corpus
        self.assertEqual(corpus.first_listed["scam-a.top"], "2025-11-01")
        self.assertEqual(corpus.category["scam-a.top"], "金融保險")
        self.assertEqual(corpus.category["invest-d.vip"], FAKE_INVESTMENT_CATEGORY)
        self.assertEqual(corpus.category["shop-e.com"], MODA_ONLY_GROUP)
        self.assertEqual(corpus.sources["scam-c.xyz"], ["165_dns_suspended", "moda_fraud_urls"])

    def test_validation_domains_seen_in_training_are_dropped(self):
        self.assertNotIn("dup-j.com", self.corpus.positives)
        self.assertEqual(self.corpus.removed_overlap, {"positives": 1, "negatives": 0})

    def test_phishing_excludes_taiwan_listed_and_popular_domains(self):
        self.assertEqual(self.corpus.phishing, {"openphish": ["phish-m.com"], "phishtank": ["phish-o.net"]})
        self.assertEqual(self.corpus.phishing_excluded, {"openphish": 2, "phishtank": 0})

    def test_phishing_files_are_optional(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_datasets(Path(tmp))
            (Path(tmp) / "openphish.csv").unlink()
            self.assertEqual(load_corpus(Path(tmp)).phishing, {"phishtank": ["phish-o.net"]})

    def test_inconsistent_splits_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_datasets(Path(tmp), moda_split_of_c="val")
            with self.assertRaises(ValueError):
                load_corpus(Path(tmp))

    def test_featurize_rejects_public_suffixes(self):
        self.assertEqual(self.feats["bank-k.com.tw"][:2], ("bank-k", "com.tw"))
        with self.assertRaises(ValueError):
            featurize({"github.io"}, PublicSuffixes())

    def model(self):
        weights = {"tld:top": 4.0, "tld:shop": 4.0, "tld:xyz": 4.0, "tld:vip": 4.0, "g:scam": 1.0, "tld:com": -1.0}
        return DomainModel(-1.0, weights, dict(THRESHOLDS))

    def test_evaluate_and_report(self):
        metrics = evaluate(self.model(), self.corpus, self.feats)
        test = metrics["test"]
        self.assertEqual((test["positives"]["n"], test["negatives"]["n"]), (2, 2))
        self.assertEqual(test["positives"]["count"]["high"], 1)  # scam-c.xyz
        self.assertEqual(set(test["byCategory"]), {"資訊服務", MODA_ONLY_GROUP})
        self.assertEqual(set(test["bySource"]), {"165_dns_suspended", "moda_fraud_urls"})
        self.assertEqual(set(metrics["benign"]["tw_sites_by_source"]), {"tranco", "fsc_financial_institutions", "gov_tw_agencies"})
        self.assertEqual(metrics["benign"]["tw_long_tail_test"]["n"], 1)
        self.assertEqual(metrics["globalPhishing"]["openphish"]["excluded"], 2)
        self.assertEqual(metrics["benignAboveLowThreshold"], [])

        variant = summary(self.model(), self.corpus, self.feats)
        report = {
            "modelVersion": "2026-12-18", "modelFile": "extension/data/domain-model.json", "modelBytes": 1234,
            "selected": {"minDf": 1, "alpha": 1.0, "vocabulary": 10, "shippedFeatures": 6},
            "thresholds": THRESHOLDS, "fprTargets": train_domain_model.FPR_TARGETS,
            "splits": {s: {"positives": 1, "negatives": 1, "taiwanLongTailNegatives": 0} for s in ("train", "val", "test")},
            "periods": {s: train_domain_model._period(self.corpus, s) for s in ("train", "val", "test")},
            "removedOverlapWithTrain": self.corpus.removed_overlap,
            "search": [{"minDf": 1, "alpha": 1.0, "vocabulary": 10, "shippedFeatures": 6,
                        "validationRecall": {"high": 0.5, "medium": 0.6, "low": 0.7}, "validationMeanRecall": 0.6,
                        "validationRecallUnpruned": {"high": 0.5, "medium": 0.6, "low": 0.7}}],
            "ablation": {"withTaiwanLongTail": variant, "withoutTaiwanLongTail": variant},
        } | metrics
        self.assertEqual(report["periods"]["test"], "2026-09..2026-10")
        markdown = render_markdown(report)
        self.assertTrue(markdown.startswith("# 網域模式模型評估報告"))
        for heading in ("## 1.", "## 3.", "## 5.", "## 8."):
            self.assertIn(heading, markdown)
        self.assertNotIn("None", markdown)

    def test_calibrate_meets_the_false_positive_targets(self):
        model = self.model()
        calibrated = train_domain_model.calibrate(model.weights, model.intercept,
                                                  self.corpus.split("negatives", "val"), self.feats)
        p = calibrated.probability(self.feats["blog-g.net"][2])
        self.assertIsNone(calibrated.level(p))
        self.assertGreater(calibrated.thresholds["low"], p)


if __name__ == "__main__":
    unittest.main()
