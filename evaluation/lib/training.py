"""Fitting helpers for the domain-pattern model: vocabulary, design matrix, regression, pruning."""

import json
from collections import Counter
from collections.abc import Sequence

import numpy as np
from scipy import sparse
from sklearn.linear_model import LogisticRegression

WEIGHT_DECIMALS = 4
INTERCEPT_DECIMALS = 6
MAX_ITERATIONS = 2000


def build_vocabulary(feature_lists: Sequence[Sequence[str]], min_df: int) -> list[str]:
    """Sorted features that occur in at least ``min_df`` of the (de-duplicated) feature lists."""
    counts = Counter(feature for features in feature_lists for feature in features)
    return sorted(feature for feature, count in counts.items() if count >= min_df)


def design_matrix(feature_lists: Sequence[Sequence[str]], vocabulary: Sequence[str]) -> sparse.csr_matrix:
    """Binary CSR matrix (rows = examples, columns = ``vocabulary``); unknown features are ignored."""
    column = {feature: i for i, feature in enumerate(vocabulary)}
    indptr, indices = [0], []
    for features in feature_lists:
        indices.extend(column[f] for f in features if f in column)
        indptr.append(len(indices))
    data = np.ones(len(indices), dtype=np.float64)
    return sparse.csr_matrix(
        (data, np.asarray(indices, dtype=np.int64), np.asarray(indptr, dtype=np.int64)),
        shape=(len(feature_lists), len(vocabulary)),
    )


def fit_logistic(matrix: sparse.csr_matrix, labels: np.ndarray, alpha: float) -> tuple[np.ndarray, float]:
    """Fit an L2-regularised logistic regression with L-BFGS (deterministic).

    ``alpha`` weighs ``0.5·‖w‖²`` against the summed log-loss (``alpha = 1/C``); the intercept is
    not penalised. Returns ``(coefficients, intercept)``.
    """
    model = LogisticRegression(alpha=alpha, l1_ratio=0.0, solver="lbfgs", max_iter=MAX_ITERATIONS)
    model.fit(matrix, labels)
    return model.coef_.ravel().copy(), float(model.intercept_[0])


def entry_bytes(feature: str, weight: float) -> int:
    """UTF-8 bytes of one ``"feature":weight,`` line of the model file (see :func:`model_json`)."""
    return len(json.dumps(feature, ensure_ascii=False).encode("utf-8")) + len(json.dumps(weight)) + 3


def prune_weights(vocabulary: Sequence[str], coefficients: np.ndarray, budget_bytes: int,
                  decimals: int = WEIGHT_DECIMALS) -> dict[str, float]:
    """Keep the largest-|w| weights, rounded to ``decimals``, until ``budget_bytes`` is used.

    Weights that round to zero are dropped. The result is sorted by feature name.
    """
    kept: dict[str, float] = {}
    used = 0
    for i in np.argsort(-np.abs(coefficients), kind="stable"):
        weight = round(float(coefficients[i]), decimals)
        if weight == 0:
            break
        cost = entry_bytes(vocabulary[i], weight)
        if used + cost > budget_bytes:
            break
        kept[vocabulary[i]] = weight
        used += cost
    return dict(sorted(kept.items()))


def weight_vector(vocabulary: Sequence[str], weights: dict[str, float]) -> np.ndarray:
    """Dense vector aligned with ``vocabulary`` holding ``weights`` (0 elsewhere)."""
    column = {feature: i for i, feature in enumerate(vocabulary)}
    vector = np.zeros(len(vocabulary), dtype=np.float64)
    for feature, weight in weights.items():
        vector[column[feature]] = weight
    return vector


def model_json(model: dict) -> str:
    """Serialise a model object: one key per line (diff-friendly) with no indentation (small)."""
    return json.dumps(model, ensure_ascii=False, indent=0, separators=(",", ":")) + "\n"
