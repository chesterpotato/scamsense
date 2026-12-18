"""Evaluation metrics: thresholds at a target false-positive rate, hit rates, Wilson intervals."""

import math
from collections.abc import Sequence

import numpy as np

THRESHOLD_DECIMALS = 6
RATE_DECIMALS = 4
_Z_95 = 1.959963984540054


def threshold_at_fpr(negative_scores: Sequence[float], target_fpr: float,
                     decimals: int = THRESHOLD_DECIMALS) -> float:
    """Smallest ``decimals``-place threshold whose false-positive rate is at most ``target_fpr``.

    With ``k = floor(target_fpr · n)`` the threshold lies strictly above the (k+1)-th highest
    negative score, so at most ``k`` negatives score at or above it.
    """
    scores = np.sort(np.asarray(negative_scores, dtype=np.float64))[::-1]
    if scores.size == 0:
        raise ValueError("need at least one negative score")
    allowed = math.floor(target_fpr * scores.size)
    if allowed >= scores.size:
        return 0.0
    boundary = float(scores[allowed])
    scale = 10 ** decimals
    threshold = math.ceil(boundary * scale) / scale
    if threshold <= boundary:
        threshold = (math.floor(boundary * scale) + 1) / scale
    return threshold


def wilson_interval(successes: int, total: int) -> list[float] | None:
    """95 % Wilson score interval of a proportion, or None for an empty sample."""
    if total == 0:
        return None
    share = successes / total
    denominator = 1 + _Z_95**2 / total
    centre = (share + _Z_95**2 / (2 * total)) / denominator
    half = _Z_95 * math.sqrt(share * (1 - share) / total + _Z_95**2 / (4 * total**2)) / denominator
    return [round(max(0.0, centre - half), RATE_DECIMALS), round(min(1.0, centre + half), RATE_DECIMALS)]


def hit_rates(scores: Sequence[float], thresholds: dict[str, float]) -> dict:
    """Share of ``scores`` at or above each threshold, with counts and 95 % intervals.

    Returns ``{"n", "count": {level: k}, "rate": {level: k/n}, "ci95": {level: [lo, hi]}}``;
    rates are None for an empty sample.
    """
    values = np.asarray(scores, dtype=np.float64)
    counts = {level: int(np.sum(values >= t)) for level, t in thresholds.items()}
    return {
        "n": int(values.size),
        "count": counts,
        "rate": {level: round(k / values.size, RATE_DECIMALS) if values.size else None
                 for level, k in counts.items()},
        "ci95": {level: wilson_interval(k, int(values.size)) for level, k in counts.items()},
    }
