"""UTC time helpers shared by the API models and services."""

from __future__ import annotations

from datetime import UTC, datetime


def utcnow() -> datetime:
    """Current time as an aware UTC datetime (the default injectable clock)."""
    return datetime.now(UTC)


def format_utc(moment: datetime) -> str:
    """ISO-8601 UTC timestamp with second precision, e.g. ``2026-12-18T00:00:00Z``."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: object) -> datetime | None:
    """Parse an ISO-8601 timestamp (``Z`` or offset; naive means UTC), or return None."""
    if not isinstance(value, str) or not 10 <= len(value.strip()) <= 64:
        return None
    text = value.strip()
    if text[-1] in "Zz":
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).replace(microsecond=0)
