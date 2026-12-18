"""Training and evaluation corpus of the domain-pattern model, read from the normalised CSVs."""

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .csvio import read_rows
from .features import extract_features
from .psl import PublicSuffixes
from .sources import FAKE_INVESTMENT_CATEGORY, TAIWAN_LONG_TAIL_CATEGORY

FRAUD_FILES = {
    "165_dns_suspended": "165_dns_suspended.csv",
    "165_fake_investment": "165_fake_investment.csv",
    "moda_fraud_urls": "moda_fraud_urls.csv",
}
PHISHING_FILES = {"openphish": "openphish.csv", "phishtank": "phishtank.csv"}
BENIGN_FILES = {"tranco_top1000": "tranco_top1000.csv", "tw_sites": "tw_sites.csv"}
NEGATIVES_FILE = "tranco_train_negatives.csv"
# 165027 describes each row in free text ("疑似假冒…購物網站"); domains only listed there are grouped.
MODA_ONLY_GROUP = "電商詐騙（僅數位產業署清單）"
UNSPECIFIED_CATEGORY = "（未註明）"
# Phishing domains this popular are abused platforms, not attacker-chosen names (same cut-off as
# prepare_datasets.AMBIGUOUS_MAX_RANK).
POPULAR_MAX_RANK = 200_000
SPLITS = ("train", "val", "test")


@dataclass
class Corpus:
    """Every registrable domain the model is trained or evaluated on, with its role."""

    positives: dict[str, str] = field(default_factory=dict)  # domain -> "train" / "val" / "test"
    negatives: dict[str, str] = field(default_factory=dict)
    long_tail: set[str] = field(default_factory=set)  # negatives of category 台灣長尾網站
    first_listed: dict[str, str] = field(default_factory=dict)
    sources: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    category: dict[str, str] = field(default_factory=dict)
    benign: dict[str, dict[str, str]] = field(default_factory=dict)  # set name -> {domain: source(s)}
    phishing: dict[str, list[str]] = field(default_factory=dict)
    phishing_excluded: dict[str, int] = field(default_factory=dict)
    removed_overlap: dict[str, int] = field(default_factory=dict)

    def split(self, kind: str, split: str, *, long_tail: bool = True) -> list[str]:
        """Domains of ``kind`` ("positives" / "negatives") in ``split``, in file order.

        ``long_tail=False`` leaves out the 台灣長尾網站 negatives.
        """
        return [d for d, s in getattr(self, kind).items()
                if s == split and (long_tail or d not in self.long_tail)]

    def all_domains(self) -> set[str]:
        """Every domain that needs features."""
        domains = set(self.positives) | set(self.negatives)
        for members in self.benign.values():
            domains |= set(members)
        for members in self.phishing.values():
            domains |= set(members)
        return domains


def load_corpus(datasets_dir: Path) -> Corpus:
    """Read the CSVs written by prepare_datasets.py.

    Positives are fraud-listed domains with an ``ml_split``; their category is the 176455
    網站性質 when listed there, else the 160055 category, else :data:`MODA_ONLY_GROUP`.
    Validation and test domains that also occur in training are dropped (counted in
    ``removed_overlap``). The phishing CSVs are optional (openphish.csv may not be
    redistributed, see evaluation/README.md); a missing one is left out of ``phishing``.
    """
    corpus = Corpus()
    for key, name in FRAUD_FILES.items():
        for row in read_rows(datasets_dir / name):
            domain = row["domain"]
            corpus.sources[domain].append(key)
            if row["listed_date"] and row["listed_date"] < corpus.first_listed.get(domain, "9999"):
                corpus.first_listed[domain] = row["listed_date"]
            if row["ml_split"] and corpus.positives.setdefault(domain, row["ml_split"]) != row["ml_split"]:
                raise ValueError(f"{domain}: inconsistent ml_split across fraud files")
            label = {"165_dns_suspended": row["category"],
                     "165_fake_investment": FAKE_INVESTMENT_CATEGORY}.get(key, MODA_ONLY_GROUP)
            if label:
                corpus.category.setdefault(domain, label)

    for domain in corpus.sources:
        corpus.category.setdefault(domain, UNSPECIFIED_CATEGORY)
    for row in read_rows(datasets_dir / NEGATIVES_FILE):
        corpus.negatives[row["domain"]] = row["ml_split"]
        if row["category"] == TAIWAN_LONG_TAIL_CATEGORY:
            corpus.long_tail.add(row["domain"])
    for set_name, name in BENIGN_FILES.items():
        corpus.benign[set_name] = {r["domain"]: r["source"] for r in read_rows(datasets_dir / name)}
    for key, name in PHISHING_FILES.items():
        if not (datasets_dir / name).exists():
            continue
        kept, excluded = [], 0
        for row in read_rows(datasets_dir / name):
            popular = bool(row["rank"]) and int(row["rank"]) <= POPULAR_MAX_RANK
            if row["domain"] in corpus.sources or popular:
                excluded += 1
            else:
                kept.append(row["domain"])
        corpus.phishing[key], corpus.phishing_excluded[key] = kept, excluded

    trained = {d for d, s in corpus.positives.items() if s == "train"}
    trained |= {d for d, s in corpus.negatives.items() if s == "train"}
    for kind in ("positives", "negatives"):
        table = getattr(corpus, kind)
        overlap = [d for d, s in table.items() if s != "train" and d in trained]
        for domain in overlap:
            del table[domain]
        corpus.removed_overlap[kind] = len(overlap)
    return corpus


def featurize(domains: set[str], psl: PublicSuffixes) -> dict[str, tuple[str, str, list[str]]]:
    """``domain -> (sld, public suffix, sorted features)``."""
    result = {}
    for domain in sorted(domains):
        parts = psl.split(domain)
        if parts is None:
            raise ValueError(f"{domain} is a public suffix, not a registrable domain")
        result[domain] = (parts[0], parts[1], extract_features(*parts))
    return result
