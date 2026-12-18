"""evaluation/data/MANIFEST.json: provenance of every raw file (URL, retrieval date, SHA-256)."""

import json
from pathlib import Path

from .download import sha256_file
from .sources import Source

TIMEZONE_NOTE = "retrieved dates are calendar dates in Asia/Taipei (UTC+8)"


def load_manifest(path: Path) -> dict:
    """Return the manifest, or an empty one when the file does not exist yet."""
    if not path.exists():
        return {"note": TIMEZONE_NOTE, "sources": {}}
    return json.loads(path.read_text(encoding="utf-8"))


def save_manifest(path: Path, manifest: dict) -> None:
    """Write the manifest as stable, human-readable JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def record_raw_file(manifest: dict, source: Source, raw_path: Path, retrieved: str) -> dict:
    """Store the provenance of ``raw_path`` for ``source`` and return the entry."""
    entry = {
        "title": source.title,
        "publisher": source.publisher,
        "landingPage": source.landing_page,
        "url": source.url,
        "licence": source.licence,
        "citation": source.citation,
        "rawFile": f"raw/{source.raw_file}",
        "retrieved": retrieved,
        "sha256": sha256_file(raw_path),
        "bytes": raw_path.stat().st_size,
    }
    manifest.setdefault("sources", {})[source.key] = entry
    return entry
