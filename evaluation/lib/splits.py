"""Deterministic dataset splits shared by prepare_datasets.py and train_domain_model.py."""

import hashlib
import re

# Temporal split of positives by first listing date (measures detection of NEW scam domains).
TRAIN_END = "2026-06-30"
VALIDATION_END = "2026-08-31"

# Random-but-reproducible split of negatives.
NEGATIVE_SPLIT_SEED = "scamsense-domain-model-negatives-v1"
NEGATIVE_TRAIN_SHARE = 0.8
NEGATIVE_VALIDATION_SHARE = 0.1

_ISO_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def eval_split(key: str) -> str:
    """Return ``'dev'`` when the first byte of SHA-256(key) is even, else ``'test'``.

    ``key`` is the ASCII registrable domain (or the IP literal for IP rows). This is the 50/50
    split of spec §7: ``dev`` for tuning the engine, ``test`` for reporting.
    """
    return "dev" if hashlib.sha256(key.encode("utf-8")).digest()[0] % 2 == 0 else "test"


def temporal_split(listed_date: str) -> str:
    """Return ``train`` (<= 2026-06-30), ``val`` (2026-07/08) or ``test`` (>= 2026-09-01)."""
    if not _ISO_DATE_RE.fullmatch(listed_date):
        raise ValueError(f"not an ISO date: {listed_date!r}")
    if listed_date <= TRAIN_END:
        return "train"
    if listed_date <= VALIDATION_END:
        return "val"
    return "test"


def hash_split(key: str, seed: str = NEGATIVE_SPLIT_SEED) -> str:
    """Assign ``key`` to train / val / test (80 / 10 / 10) with a seeded SHA-256 draw.

    Order-independent and stable: adding or removing other keys never moves this one.
    """
    digest = hashlib.sha256(f"{seed}\n{key}".encode("utf-8")).digest()
    draw = int.from_bytes(digest[:8], "big") / 2**64
    if draw < NEGATIVE_TRAIN_SHARE:
        return "train"
    if draw < NEGATIVE_TRAIN_SHARE + NEGATIVE_VALIDATION_SHARE:
        return "val"
    return "test"
