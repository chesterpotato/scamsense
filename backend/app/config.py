"""Runtime configuration, read from environment variables only (see ``backend/.env.example``).

Invalid values stop the service at start-up with a message naming the variable, instead of
running with a silently wrong (and possibly insecure) setting.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = BACKEND_DIR.parent

_ORIGIN_RE = re.compile(r"chrome-extension://[a-p]{32}|https?://[a-z0-9.-]+(?::[0-9]{1,5})?")
_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")


class ConfigError(ValueError):
    """An environment variable has an invalid value."""


@dataclass(frozen=True)
class Settings:
    """Effective configuration. Defaults match the design spec."""

    # repr=False keeps the key out of logs, tracebacks and debugger output.
    safe_browsing_api_key: str | None = field(default=None, repr=False)
    allowed_origins: tuple[str, ...] = ()
    trusted_proxy_hops: int = 0
    rate_limit_reputation_per_min: int = 60
    rate_limit_blocklist_per_min: int = 10
    blocklist_enabled: bool = True
    blocklist_sources_file: Path | None = None
    blocklist_cache_dir: Path = BACKEND_DIR / ".cache"
    blocklist_window_months: int = 12
    blocklist_refresh_hours: float = 12.0
    brands_json: Path = REPO_DIR / "extension" / "data" / "brands.json"
    rdap_timeout_seconds: float = 6.0
    force_ipv4: bool = True
    log_level: str = "INFO"
    enable_docs: bool = False

    @property
    def safe_browsing_enabled(self) -> bool:
        """True when a Safe Browsing API key is configured."""
        return bool(self.safe_browsing_api_key)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Build settings from ``env`` (default: ``os.environ``)."""
        reader = _EnvReader(os.environ if env is None else env)
        default = cls()
        return cls(
            safe_browsing_api_key=reader.secret("SAFE_BROWSING_API_KEY"),
            allowed_origins=reader.origins("ALLOWED_ORIGINS"),
            trusted_proxy_hops=reader.integer(
                "TRUSTED_PROXY_HOPS", default.trusted_proxy_hops, 0, 5
            ),
            rate_limit_reputation_per_min=reader.integer(
                "RATE_LIMIT_REPUTATION_PER_MIN", default.rate_limit_reputation_per_min, 1, 10_000
            ),
            rate_limit_blocklist_per_min=reader.integer(
                "RATE_LIMIT_BLOCKLIST_PER_MIN", default.rate_limit_blocklist_per_min, 1, 10_000
            ),
            blocklist_enabled=reader.boolean("BLOCKLIST_ENABLED", default.blocklist_enabled),
            blocklist_sources_file=reader.path("BLOCKLIST_SOURCES_FILE"),
            blocklist_cache_dir=reader.path("BLOCKLIST_CACHE_DIR") or default.blocklist_cache_dir,
            blocklist_window_months=reader.integer(
                "BLOCKLIST_WINDOW_MONTHS", default.blocklist_window_months, 1, 240
            ),
            blocklist_refresh_hours=reader.number(
                "BLOCKLIST_REFRESH_HOURS", default.blocklist_refresh_hours, 0.25, 24 * 7
            ),
            brands_json=reader.path("BRANDS_JSON") or default.brands_json,
            rdap_timeout_seconds=reader.number(
                "RDAP_TIMEOUT_SECONDS", default.rdap_timeout_seconds, 1.0, 30.0
            ),
            force_ipv4=reader.boolean("FORCE_IPV4", default.force_ipv4),
            log_level=reader.choice("LOG_LEVEL", default.log_level, _LOG_LEVELS),
            enable_docs=reader.boolean("ENABLE_DOCS", default.enable_docs),
        )


class _EnvReader:
    def __init__(self, env: Mapping[str, str]) -> None:
        self._env = env

    def _raw(self, name: str) -> str | None:
        value = self._env.get(name)
        if value is None or not value.strip():
            return None
        return value.strip()

    def secret(self, name: str) -> str | None:
        value = self._raw(name)
        if value is not None and not re.fullmatch(r"[A-Za-z0-9_\-]{10,200}", value):
            # Never include the value itself in the message.
            raise ConfigError(f"{name} has an unexpected format")
        return value

    def integer(self, name: str, default: int, low: int, high: int) -> int:
        value = self._raw(name)
        if value is None:
            return default
        try:
            number = int(value)
        except ValueError:
            raise ConfigError(f"{name} must be an integer") from None
        if not low <= number <= high:
            raise ConfigError(f"{name} must be between {low} and {high}")
        return number

    def number(self, name: str, default: float, low: float, high: float) -> float:
        value = self._raw(name)
        if value is None:
            return default
        try:
            number = float(value)
        except ValueError:
            raise ConfigError(f"{name} must be a number") from None
        if not low <= number <= high:
            raise ConfigError(f"{name} must be between {low} and {high}")
        return number

    def boolean(self, name: str, default: bool) -> bool:
        value = self._raw(name)
        if value is None:
            return default
        lowered = value.lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off"):
            return False
        raise ConfigError(f"{name} must be true or false")

    def choice(self, name: str, default: str, choices: tuple[str, ...]) -> str:
        value = self._raw(name)
        if value is None:
            return default
        if value.upper() not in choices:
            raise ConfigError(f"{name} must be one of {', '.join(choices)}")
        return value.upper()

    def path(self, name: str) -> Path | None:
        value = self._raw(name)
        return Path(value).expanduser() if value is not None else None

    def origins(self, name: str) -> tuple[str, ...]:
        value = self._raw(name)
        if value is None:
            return ()
        origins = tuple(
            part.strip().rstrip("/").lower() for part in value.split(",") if part.strip()
        )
        for origin in origins:
            if not _ORIGIN_RE.fullmatch(origin):
                raise ConfigError(
                    f"{name} entries must be chrome-extension://<id> or http(s)://host[:port]"
                )
        return origins
