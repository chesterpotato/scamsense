"""Public Suffix List parsing and registrable-domain (eTLD+1) reduction.

Implements the algorithm published at https://publicsuffix.org/list/ (normal, wildcard and
exception rules; ICANN and PRIVATE sections; unknown TLDs fall back to the implicit "*" rule),
the same way as the extension's ``core/psl.js``. Both sides read the same
``public_suffix_list.dat``, so they reduce a host to the same registrable domain, which is
what makes the hashed blocklist (spec section 6.1) match in the browser.
"""

from __future__ import annotations

import functools
from pathlib import Path

DEFAULT_PSL_PATH = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"


def _to_ascii_rule(rule: str) -> str:
    """Convert a PSL rule (Unicode labels allowed) to its ASCII form, label by label."""
    labels = []
    for label in rule.lower().split("."):
        if label.isascii():
            labels.append(label)
        else:
            labels.append("xn--" + label.encode("punycode").decode("ascii"))
    return ".".join(labels)


class PublicSuffixList:
    """Parsed PSL rules. Hosts passed in must be ASCII, lower-case, without a trailing dot."""

    def __init__(self, text: str) -> None:
        self._rules: set[str] = set()
        self._wildcards: set[str] = set()
        self._exceptions: set[str] = set()
        for line in text.splitlines():
            # Each line is only read up to the first whitespace; "//" starts a comment.
            fields = line.split()
            if not fields or fields[0].startswith("//"):
                continue
            rule = fields[0]
            if rule.startswith("!"):
                self._exceptions.add(_to_ascii_rule(rule[1:]))
            elif rule.startswith("*."):
                self._wildcards.add(_to_ascii_rule(rule[2:]))
            else:
                self._rules.add(_to_ascii_rule(rule))

    @classmethod
    def from_file(cls, path: Path) -> PublicSuffixList:
        """Load a ``public_suffix_list.dat`` file."""
        return cls(path.read_text(encoding="utf-8"))

    def __len__(self) -> int:
        return len(self._rules) + len(self._wildcards) + len(self._exceptions)

    def public_suffix(self, host: str) -> str:
        """Return the public suffix of ``host`` (e.g. ``com.tw`` for ``www.cathaybk.com.tw``)."""
        labels = host.split(".")
        count = len(labels)
        # An exception rule always prevails; its public suffix drops the rule's leftmost label.
        for i in range(count):
            if ".".join(labels[i:]) in self._exceptions:
                return ".".join(labels[i + 1 :])
        # Otherwise the matching rule with the most labels wins; scanning from the longest
        # candidate suffix makes the first hit the longest one.
        for i in range(count):
            candidate = ".".join(labels[i:])
            if candidate in self._rules:
                return candidate
            if i + 1 < count and ".".join(labels[i + 1 :]) in self._wildcards:
                return candidate
        return labels[-1]

    def registrable_domain(self, host: str) -> str | None:
        """Return the registrable domain (public suffix plus one label), or None if ``host``
        is itself a public suffix."""
        suffix = self.public_suffix(host)
        labels = host.split(".")
        suffix_len = suffix.count(".") + 1
        if len(labels) <= suffix_len:
            return None
        return ".".join(labels[-(suffix_len + 1) :])


@functools.cache
def default_psl() -> PublicSuffixList:
    """The PSL bundled with the backend (parsed once per process)."""
    return PublicSuffixList.from_file(DEFAULT_PSL_PATH)
