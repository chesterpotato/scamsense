"""Cases of tests/fixtures/domain-model-parity.json (JS inference must match Python exactly)."""

import random
from collections.abc import Sequence

from .domain_model import DomainModel
from .features import extract_features
from .psl import PublicSuffixes

TOLERANCE = 1e-9

# Hand-picked edge cases: spec examples, every length / digit / hyphen bucket boundary, punycode
# labels, IDN suffixes, multi-label and PRIVATE-section public suffixes, an unknown TLD.
EDGE_CASES: tuple[tuple[str, str], ...] = (
    ("onlytoppc24", "com"), ("tgr91344", "com"), ("navers-shop", "com"), ("cathaybk-login", "com"),
    ("a", "com"), ("ab", "tw"), ("abc", "net"), ("abcd", "org"), ("abcde", "shop"),
    ("abcdefgh", "top"), ("abcdefghi", "xyz"), ("abcdefghijkl", "cc"), ("abcdefghijklm", "vip"),
    ("abcdefghijklmnop", "store"), ("abcdefghijklmnopq", "online"),
    ("abcdefghijklmnopqrstuvwx", "site"), ("abcdefghijklmnopqrstuvwxy", "com"), ("a" * 63, "com"),
    ("shop", "com"), ("shop1", "com"), ("shop12", "com"), ("shop123", "com"), ("shop1234", "com"),
    ("shop12345", "com"), ("0", "cc"), ("1234", "top"), ("9876543210", "xyz"), ("7-11", "com.tw"),
    ("a-b", "com"), ("a-b-c", "com"), ("a-b-c-d", "com"), ("a-b-c-d-e", "com"), ("x--y", "net"),
    ("tw-post-office-pay", "com"),
    ("xn--bcher-kva", "com"), ("xn--80ak6aa92e", "com"), ("xn--pple-43d", "com"),
    ("xn--kpry57d", "xn--kpry57d"), ("xn--fiqs8s", "com.tw"), ("bank", "xn--kprw13d"),
    ("cathaybk", "com.tw"), ("cathay-bk", "com.tw"), ("www", "gov.tw"), ("ntu", "edu.tw"),
    ("shopee", "tw"), ("bbc", "co.uk"), ("stock0372", "netlify.app"), ("myshop", "github.io"),
    ("coinbase_prologin_log", "web.app"), ("login-secure", "pages.dev"),
    ("shilic", "s3.ap-east-1.amazonaws.com"), ("example", "zzzz"),
)


def sample_pairs(groups: dict[str, Sequence[tuple[str, str]]], sizes: dict[str, int],
                 seed: int) -> list[tuple[str, str]]:
    """Deterministically sample ``sizes[name]`` (sld, suffix) pairs from each named group."""
    rng = random.Random(seed)
    picked: list[tuple[str, str]] = []
    for name in sorted(groups):
        population = sorted(set(groups[name]))
        picked.extend(rng.sample(population, min(sizes.get(name, 0), len(population))))
    return picked


def parity_cases(model: DomainModel, pairs: Sequence[tuple[str, str]], psl: PublicSuffixes) -> list[dict]:
    """``{sld, publicSuffix, features, p, topFeatures}`` for each distinct pair, in input order.

    Raises ValueError for a pair the PSL would split differently (it could never reach the model).
    """
    cases, seen = [], set()
    for sld, suffix in pairs:
        if (sld, suffix) in seen:
            continue
        if psl.split(f"{sld}.{suffix}") != (sld, suffix):
            raise ValueError(f"{sld}.{suffix} does not split into ({sld!r}, {suffix!r}) under the PSL")
        seen.add((sld, suffix))
        features = extract_features(sld, suffix)
        cases.append({
            "sld": sld,
            "publicSuffix": suffix,
            "features": features,
            "p": model.probability(features),
            "topFeatures": model.top_features(features),
        })
    return cases
