#!/usr/bin/env python3
"""Train the domain-pattern model (spec §2.9) and write extension/data/domain-model.json.

  evaluation/.venv/bin/python -I evaluation/train_domain_model.py             # train, evaluate, write
  evaluation/.venv/bin/python -I evaluation/train_domain_model.py --parity-only  # only rebuild the parity fixture

Reads evaluation/data/datasets/*.csv (run prepare_datasets.py first). Writes the model file,
evaluation/results/domain-model-metrics.{json,md} and tests/fixtures/domain-model-parity.json.

Protocol: positives are the Taiwanese fraud lists split by first listing date (train <= 2026-06,
validation 2026-07..08, test >= 2026-09, i.e. detection of NEW scam domains); negatives are
Tranco domains split 80/10/10 by a seeded hash. The vocabulary cut-off, the L2 strength and the
thresholds are chosen on validation data only; the test split is scored once, with the pruned and
rounded weights exactly as shipped.

Deviation: the negatives include the Tranco .tw domains ranked 200,001-1,000,000 (see
prepare_datasets.py); the report contains the same configuration trained without them.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
from scipy.special import expit

sys.path.insert(0, str(Path(__file__).resolve().parent))  # lets `python -I` find lib/

from lib import paths  # noqa: E402
from lib.corpus import SPLITS, Corpus, featurize, load_corpus  # noqa: E402
from lib.domain_model import LEVELS, MODEL_KIND, DomainModel  # noqa: E402
from lib.metrics import RATE_DECIMALS, threshold_at_fpr  # noqa: E402
from lib.model_eval import evaluate, scores, summary  # noqa: E402
from lib.model_report import render_markdown  # noqa: E402
from lib.parity import EDGE_CASES, TOLERANCE, parity_cases, sample_pairs  # noqa: E402
from lib.psl import PublicSuffixes  # noqa: E402
from lib.splits import TRAIN_END  # noqa: E402
from lib.training import (  # noqa: E402
    INTERCEPT_DECIMALS, build_vocabulary, design_matrix, fit_logistic, model_json, prune_weights,
    weight_vector,
)

FPR_TARGETS = {"high": 0.001, "medium": 0.005, "low": 0.02}
SEARCH_MIN_DF = (1, 2, 3)
SEARCH_ALPHAS = (0.3, 1.0, 3.0, 10.0)
MAX_MODEL_BYTES = 700_000
WEIGHT_BUDGET_BYTES = MAX_MODEL_BYTES - 10_000  # room for intercept, thresholds and metadata
PARITY_SAMPLE_SIZES = {"test_positive": 90, "test_negative": 60, "tw_sites": 40,
                       "tranco_top1000": 30, "phishing": 25}
PARITY_SEED = 20261218


def _training_set(corpus: Corpus, feats: dict, long_tail: bool) -> tuple[list[list[str]], np.ndarray]:
    positives = corpus.split("positives", "train")
    negatives = corpus.split("negatives", "train", long_tail=long_tail)
    return [feats[d][2] for d in positives + negatives], np.array([1] * len(positives) + [0] * len(negatives))


def _recall_at_targets(pos_scores: np.ndarray, neg_scores: np.ndarray) -> dict[str, float]:
    return {
        level: round(float(np.mean(pos_scores >= threshold_at_fpr(neg_scores, fpr))), RATE_DECIMALS)
        for level, fpr in FPR_TARGETS.items()
    }


def search(corpus: Corpus, feats: dict) -> tuple[dict, list[dict]]:
    """Grid search over min_df x alpha, scored on validation with the pruned, rounded weights.

    The criterion is the mean validation recall at the three target false-positive rates.
    Returns ``(best, table)`` where best holds ``row``, ``weights`` and ``intercept``.
    """
    train_features, labels = _training_set(corpus, feats, long_tail=True)
    val_pos = [feats[d][2] for d in corpus.split("positives", "val")]
    val_neg = [feats[d][2] for d in corpus.split("negatives", "val")]
    best, table = None, []
    for min_df in SEARCH_MIN_DF:
        vocabulary = build_vocabulary(train_features, min_df)
        x_train = design_matrix(train_features, vocabulary)
        x_pos, x_neg = design_matrix(val_pos, vocabulary), design_matrix(val_neg, vocabulary)
        for alpha in SEARCH_ALPHAS:
            coefficients, raw_intercept = fit_logistic(x_train, labels, alpha)
            weights = prune_weights(vocabulary, coefficients, WEIGHT_BUDGET_BYTES)
            intercept = round(raw_intercept, INTERCEPT_DECIMALS)
            shipped = weight_vector(vocabulary, weights)
            recall = _recall_at_targets(expit(x_pos @ shipped + intercept), expit(x_neg @ shipped + intercept))
            unpruned = _recall_at_targets(expit(x_pos @ coefficients + raw_intercept),
                                          expit(x_neg @ coefficients + raw_intercept))
            row = {
                "minDf": min_df, "alpha": alpha, "vocabulary": len(vocabulary), "shippedFeatures": len(weights),
                "validationRecall": recall,
                "validationMeanRecall": round(float(np.mean(list(recall.values()))), RATE_DECIMALS),
                "validationRecallUnpruned": unpruned,
            }
            table.append(row)
            print(f"  min_df={min_df} alpha={alpha:<4} vocabulary={len(vocabulary):>7,} "
                  f"shipped={len(weights):>6,} val recall@FPR 0.1/0.5/2% = {list(recall.values())}")
            if best is None or row["validationMeanRecall"] > best["row"]["validationMeanRecall"]:
                best = {"row": row, "weights": weights, "intercept": intercept}
    return best, table


def calibrate(weights: dict[str, float], intercept: float, val_negatives: list[str], feats: dict) -> DomainModel:
    """Attach thresholds at the target false-positive rates of the validation negatives."""
    draft = DomainModel(intercept, weights, {level: 1.0 for level in LEVELS})
    negative_scores = scores(draft, feats, val_negatives)
    return DomainModel(intercept, weights,
                       {level: threshold_at_fpr(negative_scores, fpr) for level, fpr in FPR_TARGETS.items()})


def ablation_without_long_tail(corpus: Corpus, feats: dict, row: dict) -> DomainModel:
    """The selected configuration trained and calibrated without the 台灣長尾網站 negatives."""
    train_features, labels = _training_set(corpus, feats, long_tail=False)
    vocabulary = build_vocabulary(train_features, row["minDf"])
    coefficients, intercept = fit_logistic(design_matrix(train_features, vocabulary), labels, row["alpha"])
    weights = prune_weights(vocabulary, coefficients, WEIGHT_BUDGET_BYTES)
    return calibrate(weights, round(intercept, INTERCEPT_DECIMALS),
                     corpus.split("negatives", "val", long_tail=False), feats)


def data_version() -> str:
    """Latest raw-data retrieval date: the model version follows the data, not the clock."""
    manifest = json.loads(paths.MANIFEST_PATH.read_text(encoding="utf-8"))
    return max(entry["retrieved"] for entry in manifest["sources"].values())


def _period(corpus: Corpus, split: str) -> str:
    months = sorted(corpus.first_listed[d][:7] for d in corpus.split("positives", split))
    return f"{months[0]}..{months[-1]}"


def build_model_file(model: DomainModel, row: dict, corpus: Corpus, metrics: dict) -> dict:
    """The object shipped as extension/data/domain-model.json (spec §2.9 format)."""
    test, benign = metrics["test"], metrics["benign"]
    return {
        "version": data_version(),
        "kind": MODEL_KIND,
        "intercept": model.intercept,
        "weights": model.weights,
        "thresholds": model.thresholds,
        "training": {
            "positives": len(corpus.split("positives", "train")),
            "negatives": len(corpus.split("negatives", "train")),
            "cutoff": TRAIN_END[:7],
            "validation": _period(corpus, "val"),
            "test": _period(corpus, "test"),
            "alpha": row["alpha"],
            "minDocumentFrequency": row["minDf"],
            "features": len(model.weights),
            "thresholdRule": "false-positive rate on validation negatives: high 0.1%, medium 0.5%, low 2%",
            "notes": "L2 logistic regression on the spec 2.9 features. Positives: registrable domains of "
                     "data.gov.tw 176455, 160055 and 165027 first listed up to the cutoff. Negatives: Tranco "
                     "N4J7W ranks 1,001-200,000 plus .tw domains ranked 200,001-1,000,000, without the "
                     "benign evaluation sets and fraud-listed domains. Weights pruned by |w| and rounded; "
                     "every metric uses exactly these weights (evaluation/results/domain-model-metrics.md).",
        },
        "metrics": {
            "test": {
                "positives": test["positives"]["n"], "negatives": test["negatives"]["n"],
                "recall": test["positives"]["rate"], "fpr": test["negatives"]["rate"], "rocAuc": test["rocAuc"],
            },
            "tranco_top1000": {"n": benign["tranco_top1000"]["n"], "fpr": benign["tranco_top1000"]["rate"]},
            "tw_sites": {"n": benign["tw_sites"]["n"], "fpr": benign["tw_sites"]["rate"]},
        },
    }


def _pairs(feats: dict, domains) -> list[tuple[str, str]]:
    return [feats[d][:2] for d in domains]


def write_parity_fixture(corpus: Corpus, feats: dict, psl: PublicSuffixes) -> int:
    """Rebuild tests/fixtures/domain-model-parity.json from the shipped model file."""
    model_bytes = paths.MODEL_PATH.read_bytes()
    model = DomainModel.from_json(json.loads(model_bytes))
    groups = {
        "test_positive": _pairs(feats, corpus.split("positives", "test")),
        "test_negative": _pairs(feats, corpus.split("negatives", "test")),
        "tw_sites": _pairs(feats, corpus.benign["tw_sites"]),
        "tranco_top1000": _pairs(feats, corpus.benign["tranco_top1000"]),
        "phishing": _pairs(feats, [d for domains in corpus.phishing.values() for d in domains]),
    }
    cases = parity_cases(model, list(EDGE_CASES) + sample_pairs(groups, PARITY_SAMPLE_SIZES, PARITY_SEED), psl)
    fixture = {
        "description": "Expected extractFeatures() and createDomainModel().score() output for the shipped "
                       "model, computed by evaluation/lib (Python). Regenerate with "
                       "`evaluation/.venv/bin/python -I evaluation/train_domain_model.py --parity-only`.",
        "model": "extension/data/domain-model.json",
        "modelVersion": json.loads(model_bytes)["version"],
        "modelSha256": hashlib.sha256(model_bytes).hexdigest(),
        "tolerance": TOLERANCE,
        "cases": cases,
    }
    paths.PARITY_FIXTURE_PATH.parent.mkdir(parents=True, exist_ok=True)
    paths.PARITY_FIXTURE_PATH.write_text(json.dumps(fixture, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return len(cases)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--parity-only", action="store_true",
                        help="keep the shipped model; only rebuild tests/fixtures/domain-model-parity.json")
    args = parser.parse_args(argv)

    corpus = load_corpus(paths.DATASETS_DIR)
    psl = PublicSuffixes()
    feats = featurize(corpus.all_domains(), psl)
    if args.parity_only:
        print(f"Parity fixture: {write_parity_fixture(corpus, feats, psl)} cases")
        return 0

    for split in SPLITS:
        print(f"{split:5}: {len(corpus.split('positives', split)):>7,} positives  "
              f"{len(corpus.split('negatives', split)):>7,} negatives")
    print("Validation search (pruned, rounded weights; the test split is not used):")
    best, table = search(corpus, feats)
    row = best["row"]
    print(f"Selected min_df={row['minDf']} alpha={row['alpha']}")
    model = calibrate(best["weights"], best["intercept"], corpus.split("negatives", "val"), feats)
    metrics = evaluate(model, corpus, feats)
    ablation = {
        "withTaiwanLongTail": summary(model, corpus, feats),
        "withoutTaiwanLongTail": summary(ablation_without_long_tail(corpus, feats, row), corpus, feats),
    }

    model_file = build_model_file(model, row, corpus, metrics)
    text = model_json(model_file)
    size = len(text.encode("utf-8"))
    if size > MAX_MODEL_BYTES:
        raise SystemExit(f"model file would be {size:,} bytes (> {MAX_MODEL_BYTES:,})")
    paths.MODEL_PATH.write_text(text, encoding="utf-8")
    if DomainModel.load(paths.MODEL_PATH) != model:
        raise SystemExit("model file does not round-trip to the evaluated model")

    report = {
        "modelVersion": model_file["version"],
        "modelFile": "extension/data/domain-model.json",
        "modelBytes": size,
        "selected": {"minDf": row["minDf"], "alpha": row["alpha"], "vocabulary": row["vocabulary"],
                     "shippedFeatures": len(model.weights)},
        "thresholds": model.thresholds,
        "fprTargets": FPR_TARGETS,
        "splits": {
            split: {"positives": len(corpus.split("positives", split)),
                    "negatives": len(corpus.split("negatives", split)),
                    "taiwanLongTailNegatives": len([d for d in corpus.split("negatives", split) if d in corpus.long_tail])}
            for split in SPLITS
        },
        "periods": {split: _period(corpus, split) for split in SPLITS},
        "removedOverlapWithTrain": corpus.removed_overlap,
        "search": table,
        "ablation": ablation,
    } | metrics
    paths.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (paths.RESULTS_DIR / "domain-model-metrics.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (paths.RESULTS_DIR / "domain-model-metrics.md").write_text(render_markdown(report), encoding="utf-8")

    test, benign = metrics["test"], metrics["benign"]
    print(f"Thresholds: {model.thresholds}")
    print(f"Test recall {test['positives']['rate']}  test FPR {test['negatives']['rate']}  ROC AUC {test['rocAuc']}")
    print(f"FPR tranco_top1000 {benign['tranco_top1000']['rate']}  tw_sites {benign['tw_sites']['rate']}  "
          f"tw long tail (test) {benign['tw_long_tail_test']['rate']}")
    print(f"Without the Taiwanese long tail: {ablation['withoutTaiwanLongTail']}")
    print(f"Model: {size:,} bytes, {len(model.weights):,} weights")
    print(f"Parity fixture: {write_parity_fixture(corpus, feats, psl)} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
