"""Feature extraction of the domain-pattern model (spec §2.9).

This must stay byte-for-byte equivalent to ``extractFeatures`` in
extension/src/core/domain-model.js; tests/unit/domain-model-parity.test.mjs checks both
implementations against tests/fixtures/domain-model-parity.json.
"""

NGRAM_SIZES = (3, 4, 5)
LENGTH_EDGES = (4, 8, 12, 16, 24)
DIGIT_EDGES = (0, 2, 4)
MAX_HYPHENS = 3
_ASCII_DIGITS = frozenset("0123456789")


def bucket(value: int, edges: tuple[int, ...]) -> str:
    """Label ``value`` with the bucket of inclusive upper ``edges``.

    ``bucket(5, (4, 8))`` -> ``'5-8'``; a bucket whose bounds coincide is a single number
    (``bucket(0, (0, 2))`` -> ``'0'``); values above the last edge give ``'<last+1>+'``.
    """
    lower = 0
    for edge in edges:
        if value <= edge:
            return str(edge) if lower == edge else f"{lower}-{edge}"
        lower = edge + 1
    return f"{lower}+"


def extract_features(sld: str, public_suffix: str) -> list[str]:
    """Return the sorted, de-duplicated binary features of a registrable domain.

    ``sld`` is ``HostInfo.sld`` (ASCII, punycode kept as ``xn--…``) and ``public_suffix`` is
    ``HostInfo.publicSuffix`` (e.g. ``com.tw``).
    """
    marked = f"^{sld}$"
    features = {
        "g:" + marked[i:i + n]
        for n in NGRAM_SIZES
        for i in range(len(marked) - n + 1)
    }
    features.add("tld:" + public_suffix)
    features.add("len:" + bucket(len(sld), LENGTH_EDGES))
    features.add("dig:" + bucket(sum(char in _ASCII_DIGITS for char in sld), DIGIT_EDGES))
    features.add("hyp:" + str(min(sld.count("-"), MAX_HYPHENS)))
    return sorted(features)
