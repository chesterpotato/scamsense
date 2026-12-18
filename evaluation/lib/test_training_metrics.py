"""Tests for lib.training (vocabulary, fitting, pruning to a byte budget) and lib.metrics."""

import json
import random
import unittest

import numpy as np

from .metrics import hit_rates, threshold_at_fpr, wilson_interval
from .training import (
    build_vocabulary, design_matrix, entry_bytes, fit_logistic, model_json, prune_weights, weight_vector,
)


class TrainingTest(unittest.TestCase):
    FEATURES = [["a", "b"], ["a", "c"], ["a"], ["d"]]

    def test_vocabulary_and_matrix(self):
        self.assertEqual(build_vocabulary(self.FEATURES, 1), ["a", "b", "c", "d"])
        self.assertEqual(build_vocabulary(self.FEATURES, 2), ["a"])
        matrix = design_matrix([["a", "zzz", "c"], []], ["a", "b", "c"])
        self.assertEqual(matrix.shape, (2, 3))
        self.assertEqual(matrix.toarray().tolist(), [[1.0, 0.0, 1.0], [0.0, 0.0, 0.0]])

    def test_fit_learns_the_sign_and_is_deterministic(self):
        rows = [["scam", "x"]] * 30 + [["safe", "x"]] * 30
        labels = np.array([1] * 30 + [0] * 30)
        vocabulary = build_vocabulary(rows, 1)
        matrix = design_matrix(rows, vocabulary)
        coefficients, intercept = fit_logistic(matrix, labels, alpha=1.0)
        weights = dict(zip(vocabulary, coefficients))
        self.assertGreater(weights["scam"], 0.5)
        self.assertLess(weights["safe"], -0.5)
        again, again_intercept = fit_logistic(matrix, labels, alpha=1.0)
        self.assertTrue(np.array_equal(coefficients, again) and intercept == again_intercept)

    def test_entry_bytes_matches_the_serialised_file(self):
        base = {"weights": {"g:aaa": 1.5}}
        bigger = {"weights": {"g:aaa": 1.5, "g:中文b": -0.1234}}
        self.assertEqual(len(model_json(bigger).encode("utf-8")) - len(model_json(base).encode("utf-8")),
                         entry_bytes("g:中文b", -0.1234))

    def test_prune_keeps_the_largest_weights_within_budget(self):
        vocabulary = [f"g:f{i:03d}" for i in range(100)]
        rng = random.Random(1)
        coefficients = np.array([rng.uniform(-3, 3) for _ in vocabulary])
        coefficients[5] = 0.00004  # rounds to 0 at 4 decimals
        budget = 600
        kept = prune_weights(vocabulary, coefficients, budget)
        self.assertLessEqual(sum(entry_bytes(f, w) for f, w in kept.items()), budget)
        self.assertEqual(list(kept), sorted(kept))
        smallest_kept = min(abs(w) for w in kept.values())
        dropped = [round(abs(c), 4) for f, c in zip(vocabulary, coefficients) if f not in kept]
        self.assertTrue(all(d <= smallest_kept for d in dropped))
        self.assertTrue(all(round(w, 4) == w for w in kept.values()))
        self.assertEqual(prune_weights(vocabulary, coefficients, 0), {})
        self.assertNotIn("g:f005", prune_weights(vocabulary, coefficients, 10**6))

    def test_weight_vector_and_model_json(self):
        self.assertEqual(weight_vector(["a", "b", "c"], {"c": 2.0, "a": -1.0}).tolist(), [-1.0, 0.0, 2.0])
        model = {"version": "2026-12-18", "notes": "詐騙", "weights": {"g:abc": 0.5}}
        text = model_json(model)
        self.assertTrue(text.endswith("}\n") and "詐騙" in text)
        self.assertEqual(json.loads(text), model)


class MetricsTest(unittest.TestCase):
    def test_threshold_is_just_above_the_allowed_negatives(self):
        negatives = [i / 10 for i in range(1, 11)]
        threshold = threshold_at_fpr(negatives, 0.1)
        self.assertEqual(threshold, 0.900001)
        self.assertEqual(sum(s >= threshold for s in negatives), 1)
        self.assertEqual(threshold_at_fpr(negatives, 0.0), 1.000001)
        self.assertEqual(threshold_at_fpr(negatives, 1.0), 0.0)
        self.assertEqual(threshold_at_fpr([0.1234561], 0.0), 0.123457)
        self.assertEqual(threshold_at_fpr([0.5] * 10, 0.5), 0.500001)
        with self.assertRaises(ValueError):
            threshold_at_fpr([], 0.1)

    def test_threshold_is_minimal(self):
        rng = random.Random(7)
        negatives = [rng.random() for _ in range(5000)]
        for fpr in (0.001, 0.005, 0.02, 0.1):
            threshold = threshold_at_fpr(negatives, fpr)
            self.assertLessEqual(sum(s >= threshold for s in negatives) / len(negatives), fpr)
            self.assertGreater(sum(s >= threshold - 1e-6 for s in negatives) / len(negatives), fpr)

    def test_wilson_interval(self):
        self.assertIsNone(wilson_interval(0, 0))
        self.assertEqual(wilson_interval(50, 100), [0.4038, 0.5962])
        self.assertEqual(wilson_interval(0, 10)[0], 0.0)
        self.assertEqual(wilson_interval(10, 10)[1], 1.0)

    def test_hit_rates(self):
        rates = hit_rates([0.99, 0.9, 0.5, 0.1], {"high": 0.95, "medium": 0.85, "low": 0.4})
        self.assertEqual(rates["count"], {"high": 1, "medium": 2, "low": 3})
        self.assertEqual(rates["rate"], {"high": 0.25, "medium": 0.5, "low": 0.75})
        self.assertEqual(hit_rates([], {"low": 0.5})["rate"], {"low": None})


if __name__ == "__main__":
    unittest.main()
