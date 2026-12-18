"""Tests for lib.listings (dedup per registrable domain), lib.tranco and lib.tld_ratios."""

import unittest

from .listings import date_key, normalise_entries
from .psl import PublicSuffixes
from .sources import RawEntry
from .tld_ratios import diff_tlds, suspicious_tlds, tld_of
from .tranco import build_tranco_index


class NormaliseEntriesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psl = PublicSuffixes()

    def test_earliest_listing_per_registrable_domain(self):
        result = normalise_entries([
            RawEntry("https://a.scam.example/x", "2026-03-01", category="電子商務"),
            RawEntry("b.scam.example", "2026-01-15", category="金融保險"),
            RawEntry("c.scam.example", "2026-01-15"),
            RawEntry("d.scam.example", ""),
        ], self.psl)
        listing = result.domains["scam.example"]
        self.assertEqual((listing.host, listing.listed_date, listing.category), ("b.scam.example", "2026-01-15", "金融保險"))
        report = result.report()
        self.assertEqual((report["input_rows"], report["accepted_rows"], report["unique_domains"]), (4, 4, 1))
        self.assertEqual((report["unique_hosts"], report["rows_collapsed_by_dedup"], report["rows_without_date"]), (4, 3, 1))

    def test_undated_rows_lose_to_dated_ones(self):
        result = normalise_entries([RawEntry("x.example", ""), RawEntry("www.x.example", "2026-05-01")], self.psl)
        self.assertEqual(result.domains["x.example"].listed_date, "2026-05-01")
        self.assertLess(date_key("2099-01-01"), date_key(""))

    def test_ips_rejections_and_public_suffixes(self):
        result = normalise_entries([
            RawEntry("http://192.0.2.7/login", "2026-02-02"),
            RawEntry("github.io", "2026-02-02"),
            RawEntry("=HYPERLINK(\"x\")", "2026-02-02"),
            RawEntry("?ref=1", "2026-02-02"),
        ], self.psl)
        self.assertEqual(list(result.ips), ["192.0.2.7"])
        self.assertEqual(result.ips["192.0.2.7"].domain, "")
        report = result.report()
        self.assertEqual(report["skipped_by_reason"], {"bad_label": 1, "host_is_public_suffix": 1, "question_mark_prefix": 1})
        self.assertEqual(report["skipped_examples"]["bad_label"], ["'=HYPERLINK(\"x\")"])

    def test_urls_are_stripped_of_bidi_controls(self):
        result = normalise_entries([RawEntry("https://x.example/\u202egpj.exe", "2026-01-01")], self.psl)
        self.assertEqual(result.domains["x.example"].url, "https://x.example/gpj.exe")


class TrancoIndexTest(unittest.TestCase):
    def test_index_keeps_the_best_rank_per_registrable_domain(self):
        index = build_tranco_index([
            (1, "github.io"), (2, "a.github.io"), (3, "www.example.com"), (4, "example.com"),
            (5, "192.0.2.1"), (6, "bad..example"),
        ], PublicSuffixes())
        self.assertEqual(index.ranked(), [(2, "a.github.io"), (3, "example.com")])
        self.assertEqual(index.entry_by_domain["example.com"], "www.example.com")
        self.assertEqual(index.report()["skipped_by_reason"], {"empty_label": 1, "host_is_public_suffix": 1, "ip_literal": 1})


class TldRatiosTest(unittest.TestCase):
    def test_ratio_threshold_and_smoothing(self):
        scam = ["s%d.top" % i for i in range(50)] + ["s%d.xyz" % i for i in range(10)] + ["s%d.com" % i for i in range(40)]
        tranco = ["t%d.com" % i for i in range(1000)] + ["t.top"]
        self.assertEqual(suspicious_tlds(scam, tranco), {"top": {"ratio": 250.25, "scamDomains": 50, "trancoDomains": 1}})

    def test_filter_uses_the_unrounded_ratio(self):
        scam = ["s%d.aa" % i for i in range(40)] + ["s%d.com" % i for i in range(60)]
        just_below = ["t%d.aa" % i for i in range(399)] + ["t%d.com" % i for i in range(2598)]  # ratio 2.997
        self.assertEqual(suspicious_tlds(scam, just_below), {})
        exactly = ["t%d.aa" % i for i in range(399)] + ["t%d.com" % i for i in range(2601)]  # ratio 3.0
        self.assertEqual(list(suspicious_tlds(scam, exactly)), ["aa"])

    def test_empty_inputs(self):
        with self.assertRaises(ValueError):
            suspicious_tlds([], ["a.com"])

    def test_diff(self):
        committed = {"top": {"ratio": 10.0, "scamDomains": 50, "trancoDomains": 1}, "old": {"ratio": 4.0}}
        recomputed = {"top": {"ratio": 10.5, "scamDomains": 50, "trancoDomains": 1}, "new": {"ratio": 5.0}}
        self.assertEqual(diff_tlds(recomputed, committed),
                         {"added": ["new"], "removed": ["old"], "changed": {"top": {"ratio": [10.0, 10.5]}}})
        self.assertEqual(tld_of("a.b.co.uk"), "uk")


if __name__ == "__main__":
    unittest.main()
