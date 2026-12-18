"""HTTPS-only download of the published raw datasets.

Only the fixed dataset URLs in :mod:`lib.sources` are fetched. URLs found *inside* the datasets are
never requested. Redirects are followed manually so that every hop is checked to be HTTPS before
any request is sent to it.
"""

import hashlib
import os
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

USER_AGENT = "ScamSense-evaluation/1.0 (academic research; dataset download)"
TIMEOUT_SECONDS = (15, 120)  # (connect, read)
MAX_REDIRECTS = 5
MAX_BYTES = 64 * 1024 * 1024
_CHUNK_BYTES = 1 << 16


class DownloadError(RuntimeError):
    """The dataset could not be downloaded safely."""


def sha256_file(path: Path) -> str:
    """Hex SHA-256 of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _require_https(url: str) -> None:
    if urlsplit(url).scheme != "https":
        raise DownloadError(f"refusing non-HTTPS URL: {url}")


def download(url: str, destination: Path, *, session: requests.Session | None = None,
             max_bytes: int = MAX_BYTES) -> int:
    """Download ``url`` to ``destination`` atomically and return the number of bytes written.

    Raises :class:`DownloadError` on a non-HTTPS hop, more than ``MAX_REDIRECTS`` redirects, a
    non-200 final status, an empty body, or a body larger than ``max_bytes``.
    """
    session = session or requests.Session()
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        _require_https(current)
        response = session.get(
            current, stream=True, timeout=TIMEOUT_SECONDS, allow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )
        try:
            if response.is_redirect:
                current = urljoin(current, response.headers["Location"])
                continue
            if response.status_code != 200:
                raise DownloadError(f"HTTP {response.status_code} from {current}")
            return _save_body(response, destination, max_bytes)
        finally:
            response.close()
    raise DownloadError(f"more than {MAX_REDIRECTS} redirects from {url}")


def _save_body(response: requests.Response, destination: Path, max_bytes: int) -> int:
    declared = response.headers.get("Content-Length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise DownloadError(f"response too large ({declared} bytes)")
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    written = 0
    try:
        with open(partial, "wb") as handle:
            for chunk in response.iter_content(_CHUNK_BYTES):
                written += len(chunk)
                if written > max_bytes:
                    raise DownloadError(f"response larger than {max_bytes} bytes")
                handle.write(chunk)
        if written == 0:
            raise DownloadError("empty response body")
        os.replace(partial, destination)
    finally:
        partial.unlink(missing_ok=True)
    return written
