"""Turn raw list values (bare hosts, URLs, URL fragments) into canonical ASCII hostnames.

String processing only: values are parsed, never resolved, fetched or visited. The rules follow the
tested research pipeline and are documented in evaluation/README.md ("資料清理規則").
"""

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_HOST_LENGTH = 253
MAX_URL_LENGTH = 2048

_INVISIBLE_CHARS = ("\ufeff", "\u200b")
_IDEOGRAPHIC_FULL_STOPS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_SCHEME_RE = re.compile(r"([a-z][a-z0-9+.-]*)://", re.IGNORECASE)
# LDH plus "_": Chrome resolves underscores in hostnames and phishing hosts use them.
_LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_TLD_RE = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}")


class RejectedValue(ValueError):
    """A list value that yields no usable hostname; ``reason`` is a stable, reportable code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ParsedValue:
    """Result of :func:`parse_list_value`."""

    host: str  # ASCII lower-case hostname (IDN labels as xn-- A-labels) or a compressed IP literal
    kind: str  # "domain", "ipv4" or "ipv6"
    url: str  # cleaned value with an explicit scheme, or "" when the value was only a hostname


def clean_value(value: str) -> str:
    """Apply the textual clean-up rules that precede URL parsing.

    Removes U+FEFF / U+200B and surrounding whitespace, applies NFKC, maps the ideographic full
    stops U+3002 / U+FF0E / U+FF61 to ".", cuts at the first internal whitespace and strips
    leading ";" characters.
    """
    text = value
    for char in _INVISIBLE_CHARS:
        text = text.replace(char, "")
    text = unicodedata.normalize("NFKC", text.strip()).translate(_IDEOGRAPHIC_FULL_STOPS)
    words = text.split(maxsplit=1)
    return words[0].lstrip(";") if words else ""


def parse_list_value(value: str) -> ParsedValue:
    """Extract the hostname from one raw list value.

    Values without a scheme are read as ``http://<value>``; userinfo is discarded, so
    ``https://bank.com@evil.example`` yields ``evil.example``. Raises :class:`RejectedValue` with
    one of: ``empty``, ``question_mark_prefix``, ``unsupported_scheme``, ``unparsable_url``,
    ``no_host``, ``empty_label``, ``idna_error``, ``bad_label``, ``single_label``, ``bad_tld``,
    ``too_long``.
    """
    text = clean_value(value)
    if not text:
        raise RejectedValue("empty")
    if text.startswith("?"):
        raise RejectedValue("question_mark_prefix")
    # WHATWG URL parsing (what Chrome does) treats "\" like "/" in http(s) URLs.
    text = text.replace("\\", "/")

    scheme = _SCHEME_RE.match(text)
    if scheme:
        if scheme.group(1).lower() not in ("http", "https"):
            raise RejectedValue("unsupported_scheme")
        candidate = scheme.group(0).lower() + text[scheme.end():]
    elif text.startswith("//"):
        candidate = "http:" + text
    else:
        candidate = "http://" + text

    try:
        parts = urlsplit(candidate)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise RejectedValue("unparsable_url") from None

    host = (hostname or "").rstrip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    if not host:
        raise RejectedValue("no_host")

    has_location = bool(
        scheme or port is not None or parts.username is not None
        or parts.path not in ("", "/") or parts.query or parts.fragment
    )
    url = candidate if has_location and len(candidate) <= MAX_URL_LENGTH else ""

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return ParsedValue(host=ip.compressed, kind=f"ipv{ip.version}", url=url)

    return ParsedValue(host=_ascii_hostname(host), kind="domain", url=url)


def _ascii_hostname(host: str) -> str:
    labels = []
    for label in host.split("."):
        if not label:
            raise RejectedValue("empty_label")
        if not label.isascii():
            try:
                label = label.encode("idna").decode("ascii")
            except UnicodeError:
                raise RejectedValue("idna_error") from None
        if not _LABEL_RE.fullmatch(label):
            raise RejectedValue("bad_label")
        labels.append(label)
    if len(labels) < 2:
        raise RejectedValue("single_label")
    if not _TLD_RE.fullmatch(labels[-1]):
        raise RejectedValue("bad_tld")
    ascii_host = ".".join(labels)
    if len(ascii_host) > MAX_HOST_LENGTH:
        raise RejectedValue("too_long")
    return ascii_host
