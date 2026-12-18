"""Reference Python inference for extension/data/domain-model.json (spec §2.9).

Mirrors ``createDomainModel(modelJson).score(hostInfo)`` of extension/src/core/domain-model.js.
Evaluation metrics and the JS parity fixture are computed with this code from the model file
exactly as shipped (pruned and rounded weights).
"""

import json
import math
from dataclasses import dataclass
from pathlib import Path

from .features import extract_features

MODEL_KIND = "logreg-binary-features"
LEVELS = ("high", "medium", "low")
TOP_FEATURE_COUNT = 3


def sigmoid(z: float) -> float:
    """Numerically stable logistic function."""
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    exp_z = math.exp(z)
    return exp_z / (1.0 + exp_z)


@dataclass(frozen=True)
class DomainModel:
    """A loaded domain-pattern model: ``p = sigmoid(intercept + Σ weights[f])``."""

    intercept: float
    weights: dict[str, float]
    thresholds: dict[str, float]

    @classmethod
    def from_json(cls, data: dict) -> "DomainModel":
        """Validate and wrap a parsed model file."""
        if data.get("kind") != MODEL_KIND:
            raise ValueError(f"unsupported model kind: {data.get('kind')!r}")
        weights = data["weights"]
        if not all(isinstance(w, (int, float)) and math.isfinite(w) for w in weights.values()):
            raise ValueError("model weights must be finite numbers")
        thresholds = {level: float(data["thresholds"][level]) for level in LEVELS}
        if not 0 < thresholds["low"] <= thresholds["medium"] <= thresholds["high"] < 1:
            raise ValueError(f"thresholds must satisfy 0 < low <= medium <= high < 1: {thresholds}")
        return cls(float(data["intercept"]), dict(weights), thresholds)

    @classmethod
    def load(cls, path: Path) -> "DomainModel":
        """Read a model JSON file."""
        return cls.from_json(json.loads(Path(path).read_text(encoding="utf-8")))

    def probability(self, features: list[str]) -> float:
        """Return p for a sorted feature list (unknown features weigh 0).

        Adds the weights to the intercept one by one in list order, exactly like the JS scorer, so
        both produce the same floating-point sum.
        """
        z = self.intercept
        for feature in features:
            z += self.weights.get(feature, 0.0)
        return sigmoid(z)

    def top_features(self, features: list[str]) -> list[dict]:
        """The (up to) three present ``g:`` features with the largest positive weight.

        Ties are broken by feature name so the order is deterministic.
        """
        present = [
            (self.weights[f], f) for f in features
            if f.startswith("g:") and self.weights.get(f, 0.0) > 0
        ]
        present.sort(key=lambda item: (-item[0], item[1]))
        return [{"feature": f, "weight": w} for w, f in present[:TOP_FEATURE_COUNT]]

    def score(self, sld: str, public_suffix: str) -> tuple[float, list[dict]]:
        """Return ``(p, topFeatures)`` for a registrable domain split into sld and suffix."""
        features = extract_features(sld, public_suffix)
        return self.probability(features), self.top_features(features)

    def level(self, p: float) -> str | None:
        """Return the highest threshold level reached by ``p`` ("high", "medium", "low") or None."""
        for level in LEVELS:
            if p >= self.thresholds[level]:
                return level
        return None
