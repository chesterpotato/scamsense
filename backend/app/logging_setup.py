"""Logging configuration.

Privacy rules (spec section 6.2): client IPs and queried domains never appear in the same
log line. The access log (uvicorn) records IPs and paths but no domains, because domains
travel in POST bodies; application logs mention queried domains only at DEBUG level and
never mention client IPs. Secrets are redacted from every log line as a last line of
defence.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

REDACTED = "[REDACTED]"


class RedactingFilter(logging.Filter):
    """Replaces any configured secret in a log record's message."""

    def __init__(self, secrets: Iterable[str]) -> None:
        super().__init__()
        self._secrets = tuple(secret for secret in secrets if secret)

    def filter(self, record: logging.LogRecord) -> bool:
        if self._secrets:
            message = record.getMessage()
            redacted = message
            for secret in self._secrets:
                redacted = redacted.replace(secret, REDACTED)
            if redacted != message:
                record.msg, record.args = redacted, None
        return True


def configure_logging(level: str, secrets: Iterable[str] = ()) -> None:
    """Set the level of the ``app`` loggers, silence per-request logs of the HTTP client
    and install a redacting stderr handler.

    An existing root handler (e.g. pytest's) is kept and only gets the redaction filter.
    """
    logging.getLogger("app").setLevel(level)
    # httpx logs every request URL at INFO, and RDAP URLs contain the queried domain.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(handler)
    redactor = RedactingFilter(secrets)
    handlers = list(root.handlers)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        handlers.extend(logging.getLogger(name).handlers)
    for handler in handlers:
        for existing in [f for f in handler.filters if isinstance(f, RedactingFilter)]:
            handler.removeFilter(existing)
        handler.addFilter(redactor)
