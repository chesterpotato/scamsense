"""Tests for lib.splits (deterministic splits) and lib.csvio (dataset CSVs, CSV-injection guard)."""

import tempfile
import unittest
from collections import Counter
from pathlib import Path

from .csvio import COLUMNS, clean_text, read_rows, strip_unsafe, write_rows
from .splits import eval_split, hash_split, temporal_split


class SplitsTest(unittest.TestCase):
    KEYS = [f"domain{i}.example" for i in range(20_000)]

    def test_eval_split_is_deterministic_and_balanced(self):
        self.assertEqual(eval_split("cathaybk.com.tw"), eval_split("cathaybk.com.tw"))
        share = Counter(eval_split(k) for k in self.KEYS[:4000])["dev"] / 4000
        self.assertTrue(0.46 < share < 0.54, share)

    def test_temporal_boundaries(self):
        self.assertEqual(temporal_split("2026-06-30"), "train")
        self.assertEqual(temporal_split("2026-07-01"), "val")
        self.assertEqual(temporal_split("2026-08-31"), "val")
        self.assertEqual(temporal_split("2026-09-01"), "test")
        for bad in ("", "2026/06/30", "2026-6-30"):
            with self.assertRaises(ValueError):
                temporal_split(bad)

    def test_hash_split_proportions_and_stability(self):
        counts = Counter(hash_split(k) for k in self.KEYS)
        self.assertAlmostEqual(counts["train"] / len(self.KEYS), 0.8, delta=0.015)
        self.assertAlmostEqual(counts["val"] / len(self.KEYS), 0.1, delta=0.01)
        self.assertEqual([hash_split(k) for k in reversed(self.KEYS[:50])], [hash_split(k) for k in self.KEYS[:50]][::-1])
        moved = sum(hash_split(k) != hash_split(k, seed="other") for k in self.KEYS[:1000])
        self.assertGreater(moved, 100)


class CsvioTest(unittest.TestCase):
    def test_strip_unsafe(self):
        self.assertEqual(strip_unsafe("abc\u202egpj.exe\x07\u2066x詐騙"), "abcgpj.exex詐騙")

    def test_clean_text_blocks_formulas(self):
        for value in ("=HYPERLINK(\"x\")", "+1", "-1", "@SUM(A1)"):
            self.assertEqual(clean_text(value), "'" + value)
        self.assertEqual(clean_text("  網站\n名稱\t "), "網站 名稱")
        self.assertEqual(clean_text("a \x07 b\u202e"), "a b")
        self.assertEqual(clean_text("x" * 200, 10), "x" * 10)

    def test_round_trip(self):
        row = dict.fromkeys(COLUMNS, "") | {"domain": "example.com", "host": "www.example.com", "category": "電子商務"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "out.csv"
            self.assertEqual(write_rows(path, [row]), 1)
            self.assertEqual(read_rows(path), [row])
            self.assertNotIn(b"\r\n", path.read_bytes())
            self.assertEqual([p.name for p in path.parent.iterdir()], ["out.csv"])

    def test_header_is_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text("domain,host\nexample.com,example.com\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                read_rows(path)


if __name__ == "__main__":
    unittest.main()
