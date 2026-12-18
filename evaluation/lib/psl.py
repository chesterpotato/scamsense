"""Public Suffix List lookups backed by the extension's bundled list.

Python must use exactly the same list as the extension (extension/data/public_suffix_list.dat) so
that registrable domains, ``sld`` and ``publicSuffix`` agree between training and inference.
Both PSL sections are honoured (ICANN and PRIVATE, e.g. ``netlify.app``) and an unknown TLD is
its own public suffix, as in spec §2.1 (``psl.js``).
"""

from pathlib import Path

from publicsuffixlist import PublicSuffixList

from .paths import PSL_PATH


class PublicSuffixes:
    """Registrable-domain arithmetic for ASCII (punycode) lower-case hostnames."""

    def __init__(self, path: Path = PSL_PATH):
        with open(path, "rb") as handle:
            self._psl = PublicSuffixList(handle, accept_unknown=True, only_icann=False)

    def public_suffix(self, host: str) -> str | None:
        """Return the public suffix of ``host`` (e.g. ``com.tw``, ``netlify.app``)."""
        return self._psl.publicsuffix(host)

    def registrable_domain(self, host: str) -> str | None:
        """Return the eTLD+1 of ``host``, or None when ``host`` is itself a public suffix."""
        return self._psl.privatesuffix(host)

    def split(self, host: str) -> tuple[str, str] | None:
        """Return ``(sld, public_suffix)`` of the registrable domain of ``host``, or None.

        ``sld`` is the single label left of the public suffix, i.e. ``HostInfo.sld`` in spec §2.3.
        """
        registrable = self.registrable_domain(host)
        if registrable is None:
            return None
        suffix = self.public_suffix(registrable)
        return registrable[: -len(suffix) - 1], suffix
