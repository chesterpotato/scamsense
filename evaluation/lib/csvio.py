"""Reading and writing the normalised dataset CSVs in evaluation/data/datasets/."""

import csv
import re
from collections.abc import Iterable
from pathlib import Path

COLUMNS = (
    "domain", "host", "url", "source", "category", "listed_date", "created_date", "rank",
    "ml_split", "eval_split",
)
MAX_TEXT_LENGTH = 120

# C0/C1 controls and bidi marks/embeddings/overrides/isolates: they carry no information in these
# fields and can disguise text when a CSV is opened in a viewer.
_UNSAFE_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_FORMULA_PREFIXES = ("=", "+", "-", "@")


def strip_unsafe(value: str) -> str:
    """Remove control and bidirectional-formatting characters."""
    return _UNSAFE_CHARS_RE.sub("", value)


def clean_text(value: str, max_length: int = MAX_TEXT_LENGTH) -> str:
    """Make a free-text field safe to store and to open in a spreadsheet.

    Collapses whitespace (line breaks included) to single spaces, drops control / bidi
    characters, truncates, and prefixes an apostrophe when the text would otherwise start a
    spreadsheet formula (CSV injection).
    """
    text = " ".join(word for word in map(strip_unsafe, value.split()) if word)[:max_length]
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def write_rows(path: Path, rows: Iterable[dict]) -> int:
    """Atomically write rows with exactly :data:`COLUMNS` (UTF-8, LF); return the row count."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    count = 0
    with open(temporary, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
            count += 1
    temporary.replace(path)
    return count


def read_rows(path: Path) -> list[dict]:
    """Read a dataset CSV written by :func:`write_rows`, checking its header."""
    with open(path, encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != COLUMNS:
            raise ValueError(f"{path}: unexpected columns {reader.fieldnames}")
        return list(reader)
