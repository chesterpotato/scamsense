"""Metrics of a domain-pattern model on the corpus, computed with the reference scorer."""

from collections import defaultdict
from collections.abc import Callable, Iterable

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from .corpus import Corpus
from .domain_model import DomainModel
from .metrics import RATE_DECIMALS, hit_rates

Features = dict[str, tuple[str, str, list[str]]]


def scores(model: DomainModel, feats: Features, domains: Iterable[str]) -> np.ndarray:
    """Probabilities exactly as the extension computes them."""
    return np.array([model.probability(feats[d][2]) for d in domains], dtype=np.float64)


def display_feature(feature: str) -> str:
    """``g:^on`` -> ``on`` (how the extension shows an n-gram)."""
    return feature.removeprefix("g:").removeprefix("^").removesuffix("$")


def _grouped(domains: list[str], values: np.ndarray, keys_of: Callable[[str], list[str]],
             thresholds: dict[str, float]) -> dict:
    groups = defaultdict(list)
    for domain, p in zip(domains, values):
        for key in keys_of(domain):
            groups[key].append(p)
    ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    return {key: hit_rates(group, thresholds) for key, group in ordered}


def benign_flags(model: DomainModel, corpus: Corpus, feats: Features) -> list[dict]:
    """Benign evaluation domains at or above the low threshold, highest p first."""
    flagged = []
    for set_name, members in corpus.benign.items():
        for domain, p in zip(members, scores(model, feats, members)):
            level = model.level(p)
            if level:
                flagged.append({
                    "set": set_name, "domain": domain, "source": members[domain], "p": round(float(p), 6),
                    "level": level,
                    "topFeatures": list(dict.fromkeys(
                        display_feature(t["feature"]) for t in model.top_features(feats[domain][2]))),
                })
    flagged.sort(key=lambda item: (-item["p"], item["domain"]))
    return flagged


def benign_rates(model: DomainModel, corpus: Corpus, feats: Features) -> dict:
    """False-positive rates on the benign evaluation sets and the held-out Taiwanese long tail."""
    thresholds = model.thresholds
    rates = {name: hit_rates(scores(model, feats, members), thresholds) for name, members in corpus.benign.items()}
    by_source = defaultdict(list)
    for domain, origin in corpus.benign["tw_sites"].items():
        for source in origin.split(";"):
            by_source[source].append(domain)
    rates["tw_sites_by_source"] = {
        source: hit_rates(scores(model, feats, domains), thresholds) for source, domains in sorted(by_source.items())
    }
    long_tail_test = [d for d in corpus.split("negatives", "test") if d in corpus.long_tail]
    rates["tw_long_tail_test"] = hit_rates(scores(model, feats, long_tail_test), thresholds)
    return rates


def evaluate(model: DomainModel, corpus: Corpus, feats: Features) -> dict:
    """Every reported metric: validation, test (overall, per category / source / month), benign sets."""
    thresholds = model.thresholds
    test_pos, test_neg = corpus.split("positives", "test"), corpus.split("negatives", "test")
    pos_p, neg_p = scores(model, feats, test_pos), scores(model, feats, test_neg)
    labels = np.concatenate([np.ones(len(pos_p)), np.zeros(len(neg_p))])
    combined = np.concatenate([pos_p, neg_p])
    return {
        "validation": {
            "positives": hit_rates(scores(model, feats, corpus.split("positives", "val")), thresholds),
            "negatives": hit_rates(scores(model, feats, corpus.split("negatives", "val")), thresholds),
        },
        "test": {
            "positives": hit_rates(pos_p, thresholds),
            "negatives": hit_rates(neg_p, thresholds),
            "rocAuc": round(float(roc_auc_score(labels, combined)), RATE_DECIMALS),
            "averagePrecision": round(float(average_precision_score(labels, combined)), RATE_DECIMALS),
            "byCategory": _grouped(test_pos, pos_p, lambda d: [corpus.category[d]], thresholds),
            "bySource": _grouped(test_pos, pos_p, lambda d: corpus.sources[d], thresholds),
            "byMonth": dict(sorted(_grouped(test_pos, pos_p, lambda d: [corpus.first_listed[d][:7]],
                                            thresholds).items())),
        },
        "benign": benign_rates(model, corpus, feats),
        "benignAboveLowThreshold": benign_flags(model, corpus, feats),
        "globalPhishing": {
            key: hit_rates(scores(model, feats, domains), thresholds) | {"excluded": corpus.phishing_excluded[key]}
            for key, domains in corpus.phishing.items()
        },
    }


def summary(model: DomainModel, corpus: Corpus, feats: Features) -> dict:
    """Headline numbers used to compare training variants (rates per threshold level)."""
    benign = benign_rates(model, corpus, feats)
    return {
        "thresholds": model.thresholds,
        "testRecall": hit_rates(scores(model, feats, corpus.split("positives", "test")), model.thresholds)["rate"],
        "testFprTranco1001To200000": hit_rates(
            scores(model, feats, corpus.split("negatives", "test", long_tail=False)), model.thresholds)["rate"],
        "fprTwLongTailTest": benign["tw_long_tail_test"]["rate"],
        "fprTrancoTop1000": benign["tranco_top1000"]["rate"],
        "fprTwSites": benign["tw_sites"]["rate"],
    }
