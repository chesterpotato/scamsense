"""Consistency of the shipped artefacts: model file, parity fixture and the Python reference."""

import hashlib
import json
import unittest

from . import paths
from .domain_model import DomainModel
from .features import extract_features
from .parity import EDGE_CASES, parity_cases, sample_pairs
from .psl import PublicSuffixes
from .training import model_json

MAX_MODEL_BYTES = 700_000


class ShippedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model_bytes = paths.MODEL_PATH.read_bytes()
        cls.model = DomainModel.from_json(json.loads(cls.model_bytes))
        cls.fixture = json.loads(paths.PARITY_FIXTURE_PATH.read_text(encoding="utf-8"))

    def test_model_file_is_canonical_and_within_budget(self):
        self.assertLessEqual(len(self.model_bytes), MAX_MODEL_BYTES)
        self.assertEqual(model_json(json.loads(self.model_bytes)).encode("utf-8"), self.model_bytes)
        self.assertTrue(all(w != 0 for w in self.model.weights.values()))

    def test_fixture_matches_the_shipped_model(self):
        self.assertEqual(self.fixture["modelSha256"], hashlib.sha256(self.model_bytes).hexdigest())
        self.assertGreaterEqual(len(self.fixture["cases"]), 250)
        for case in self.fixture["cases"]:
            features = extract_features(case["sld"], case["publicSuffix"])
            self.assertEqual(features, case["features"], case["sld"])
            self.assertEqual(self.model.probability(features), case["p"], case["sld"])
            self.assertEqual(self.model.top_features(features), case["topFeatures"], case["sld"])


class ParityCasesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psl = PublicSuffixes()
        cls.model = DomainModel(-1.0, {"g:^ab": 1.0, "tld:com": 0.5}, {"high": 0.9, "medium": 0.8, "low": 0.6})

    def test_edge_cases_are_real_psl_splits(self):
        self.assertEqual(len(set(EDGE_CASES)), len(EDGE_CASES))
        for sld, suffix in EDGE_CASES:
            self.assertEqual(self.psl.split(f"{sld}.{suffix}"), (sld, suffix))

    def test_cases_are_deduplicated_and_validated(self):
        cases = parity_cases(self.model, [("abc", "com"), ("abc", "com"), ("abc", "com.tw")], self.psl)
        self.assertEqual([(c["sld"], c["publicSuffix"]) for c in cases], [("abc", "com"), ("abc", "com.tw")])
        self.assertEqual(cases[0]["topFeatures"], [{"feature": "g:^ab", "weight": 1.0}])
        with self.assertRaises(ValueError):
            parity_cases(self.model, [("shop", "godaddysites.com")], self.psl)

    def test_sampling_is_deterministic(self):
        groups = {"a": [(f"x{i}", "com") for i in range(50)], "b": [("y", "net")]}
        first = sample_pairs(groups, {"a": 5, "b": 3}, seed=1)
        self.assertEqual(first, sample_pairs(groups, {"a": 5, "b": 3}, seed=1))
        self.assertEqual(len(first), 6)
        self.assertNotEqual(first, sample_pairs(groups, {"a": 5, "b": 3}, seed=2))


if __name__ == "__main__":
    unittest.main()
