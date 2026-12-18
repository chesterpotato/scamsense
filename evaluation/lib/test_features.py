"""Tests for lib.features (spec §2.9 feature extraction) and lib.domain_model (reference scorer)."""

import math
import unittest

from .domain_model import DomainModel, sigmoid
from .features import DIGIT_EDGES, LENGTH_EDGES, bucket, extract_features

THRESHOLDS = {"high": 0.95, "medium": 0.85, "low": 0.7}


class BucketTest(unittest.TestCase):
    def test_length_labels(self):
        values = [0, 4, 5, 8, 9, 12, 13, 16, 17, 24, 25, 60]
        self.assertEqual([bucket(v, LENGTH_EDGES) for v in values],
                         ["0-4", "0-4", "5-8", "5-8", "9-12", "9-12", "13-16", "13-16", "17-24", "17-24", "25+", "25+"])

    def test_digit_labels(self):
        self.assertEqual([bucket(v, DIGIT_EDGES) for v in [0, 1, 2, 3, 4, 5, 9]],
                         ["0", "1-2", "1-2", "3-4", "3-4", "5+", "5+"])


class ExtractFeaturesTest(unittest.TestCase):
    # Same golden values as tests/unit/core-domain-model.test.mjs (the JS implementation).
    GOLDEN = [
        ("ab", "com", ["dig:0", "g:^ab", "g:^ab$", "g:ab$", "hyp:0", "len:0-4", "tld:com"]),
        ("tgr91344", "com", [
            "dig:5+", "g:134", "g:1344", "g:1344$", "g:344", "g:344$", "g:44$", "g:913", "g:9134", "g:91344",
            "g:^tg", "g:^tgr", "g:^tgr9", "g:gr9", "g:gr91", "g:gr913", "g:r91", "g:r913", "g:r9134", "g:tgr",
            "g:tgr9", "g:tgr91", "hyp:0", "len:5-8", "tld:com"]),
        ("navers-shop", "com.tw", [
            "dig:0", "g:-sh", "g:-sho", "g:-shop", "g:^na", "g:^nav", "g:^nave", "g:ave", "g:aver", "g:avers",
            "g:ers", "g:ers-", "g:ers-s", "g:hop", "g:hop$", "g:nav", "g:nave", "g:naver", "g:op$", "g:rs-",
            "g:rs-s", "g:rs-sh", "g:s-s", "g:s-sh", "g:s-sho", "g:sho", "g:shop", "g:shop$", "g:ver", "g:vers",
            "g:vers-", "hyp:1", "len:9-12", "tld:com.tw"]),
    ]

    def test_golden_outputs(self):
        for sld, suffix, expected in self.GOLDEN:
            self.assertEqual(extract_features(sld, suffix), expected, sld)

    def test_sorted_and_unique(self):
        features = extract_features("aaaaaa", "com")
        self.assertEqual(features, sorted(set(features)))
        self.assertEqual(features.count("g:aaa"), 1)

    def test_single_character_label(self):
        self.assertEqual(extract_features("a", "cc"), ["dig:0", "g:^a$", "hyp:0", "len:0-4", "tld:cc"])

    def test_counts_and_caps(self):
        self.assertIn("hyp:3", extract_features("a-b-c-d-e", "com"))
        self.assertIn("len:25+", extract_features("a" * 25, "com"))
        self.assertIn("dig:0", extract_features("abc\u0661\u0662", "com"))  # only ASCII digits count
        self.assertIn("tld:s3.ap-east-1.amazonaws.com", extract_features("x", "s3.ap-east-1.amazonaws.com"))


class DomainModelTest(unittest.TestCase):
    def model(self, **changes):
        data = {"kind": "logreg-binary-features", "intercept": -1.0,
                "weights": {"g:^ab": 0.5, "g:ab$": 0.5, "g:^ab$": 0.25, "tld:com": 1.0, "len:0-4": -0.3},
                "thresholds": dict(THRESHOLDS)} | changes
        return DomainModel.from_json(data)

    def test_probability_is_the_sigmoid_of_the_weight_sum(self):
        model = self.model()
        features = extract_features("ab", "com")
        self.assertAlmostEqual(model.probability(features), sigmoid(-1.0 + 0.5 + 0.25 + 0.5 - 0.3 + 1.0), delta=1e-15)
        self.assertEqual(model.probability(["g:unknown"]), sigmoid(-1.0))

    def test_top_features_are_positive_ngrams_by_weight_then_name(self):
        top = self.model().top_features(extract_features("ab", "com"))
        self.assertEqual(top, [{"feature": "g:^ab", "weight": 0.5}, {"feature": "g:ab$", "weight": 0.5},
                               {"feature": "g:^ab$", "weight": 0.25}])

    def test_level_boundaries(self):
        model = self.model()
        self.assertEqual([model.level(p) for p in (0.95, 0.9, 0.85, 0.7, 0.69)], ["high", "medium", "medium", "low", None])

    def test_score(self):
        p, top = self.model().score("ab", "com")
        self.assertAlmostEqual(p, sigmoid(0.95))
        self.assertEqual(len(top), 3)

    def test_validation(self):
        bad = [
            {"kind": "other"},
            {"weights": {"g:abc": math.inf}},
            {"weights": {"g:abc": "1"}},
            {"thresholds": {"high": 0.7, "medium": 0.85, "low": 0.95}},
            {"thresholds": {"high": 1.0, "medium": 0.85, "low": 0.7}},
            {"thresholds": {"high": 0.95, "medium": 0.85, "low": 0.0}},
        ]
        for change in bad:
            with self.assertRaises(ValueError, msg=str(change)):
                self.model(**change)

    def test_sigmoid_is_stable(self):
        self.assertEqual(sigmoid(-1000.0), 0.0)
        self.assertEqual(sigmoid(1000.0), 1.0)
        self.assertEqual(sigmoid(0.0), 0.5)


if __name__ == "__main__":
    unittest.main()
