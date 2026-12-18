"""Environment configuration and log redaction."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from app.config import BACKEND_DIR, ConfigError, Settings
from app.logging_setup import REDACTED, RedactingFilter, configure_logging

API_KEY = "AIzaTestKey_0123456789-abcdef"


def test_defaults_match_the_spec() -> None:
    settings = Settings.from_env({})
    assert settings.safe_browsing_api_key is None
    assert settings.safe_browsing_enabled is False
    assert settings.allowed_origins == ()
    assert settings.trusted_proxy_hops == 0
    assert (settings.rate_limit_reputation_per_min, settings.rate_limit_blocklist_per_min) == (
        60,
        10,
    )
    assert settings.blocklist_enabled is True
    assert settings.blocklist_sources_file is None
    assert settings.blocklist_cache_dir == BACKEND_DIR / ".cache"
    assert settings.blocklist_window_months == 12
    assert settings.blocklist_refresh_hours == 12.0
    assert settings.brands_json.parts[-3:] == ("extension", "data", "brands.json")
    assert settings.force_ipv4 is True
    assert settings.log_level == "INFO"
    assert settings.enable_docs is False


def test_values_from_environment(tmp_path: Path) -> None:
    settings = Settings.from_env(
        {
            "SAFE_BROWSING_API_KEY": f"  {API_KEY}  ",
            "ALLOWED_ORIGINS": "chrome-extension://" + "a" * 32 + ", http://localhost:3000/",
            "TRUSTED_PROXY_HOPS": "1",
            "RATE_LIMIT_REPUTATION_PER_MIN": "120",
            "BLOCKLIST_ENABLED": "false",
            "BLOCKLIST_SOURCES_FILE": str(tmp_path / "sources.json"),
            "BLOCKLIST_CACHE_DIR": str(tmp_path),
            "BLOCKLIST_WINDOW_MONTHS": "24",
            "BLOCKLIST_REFRESH_HOURS": "0.5",
            "RDAP_TIMEOUT_SECONDS": "3",
            "FORCE_IPV4": "no",
            "LOG_LEVEL": "debug",
            "ENABLE_DOCS": "1",
        }
    )
    assert settings.safe_browsing_api_key == API_KEY and settings.safe_browsing_enabled
    assert settings.allowed_origins == ("chrome-extension://" + "a" * 32, "http://localhost:3000")
    assert settings.trusted_proxy_hops == 1
    assert settings.rate_limit_reputation_per_min == 120
    assert settings.blocklist_enabled is False
    assert settings.blocklist_sources_file == tmp_path / "sources.json"
    assert settings.blocklist_cache_dir == tmp_path
    assert (settings.blocklist_window_months, settings.blocklist_refresh_hours) == (24, 0.5)
    assert settings.rdap_timeout_seconds == 3.0
    assert settings.force_ipv4 is False
    assert settings.log_level == "DEBUG"
    assert settings.enable_docs is True


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SAFE_BROWSING_API_KEY", "short"),
        ("SAFE_BROWSING_API_KEY", "has spaces in the middle of it"),
        ("SAFE_BROWSING_API_KEY", "key\nX-Injected: 1"),
        ("ALLOWED_ORIGINS", "*"),
        ("ALLOWED_ORIGINS", "chrome-extension://*"),
        ("ALLOWED_ORIGINS", "https://evil.example/path"),
        ("TRUSTED_PROXY_HOPS", "9"),
        ("TRUSTED_PROXY_HOPS", "-1"),
        ("TRUSTED_PROXY_HOPS", "one"),
        ("RATE_LIMIT_REPUTATION_PER_MIN", "0"),
        ("BLOCKLIST_WINDOW_MONTHS", "0"),
        ("BLOCKLIST_REFRESH_HOURS", "nan"),
        ("RDAP_TIMEOUT_SECONDS", "0.1"),
        ("FORCE_IPV4", "maybe"),
        ("LOG_LEVEL", "TRACE"),
    ],
)
def test_invalid_values_stop_startup(name: str, value: str) -> None:
    with pytest.raises(ConfigError) as info:
        Settings.from_env({name: value})
    assert name in str(info.value)
    if name == "SAFE_BROWSING_API_KEY":
        assert value not in str(info.value)


def test_api_key_is_not_in_repr() -> None:
    settings = Settings.from_env({"SAFE_BROWSING_API_KEY": API_KEY})
    assert API_KEY not in repr(settings)
    assert API_KEY not in str(settings)


def test_redacting_filter() -> None:
    record = logging.LogRecord(
        "app", logging.WARNING, __file__, 1, "key=%s url=%s", (API_KEY, "x"), None
    )
    assert RedactingFilter([API_KEY]).filter(record) is True
    assert record.getMessage() == f"key={REDACTED} url=x"
    untouched = logging.LogRecord("app", logging.INFO, __file__, 1, "nothing %d", (1,), None)
    RedactingFilter([API_KEY]).filter(untouched)
    assert untouched.getMessage() == "nothing 1"


def test_configure_logging_is_idempotent_and_redacts(caplog) -> None:
    configure_logging("INFO", secrets=[API_KEY])
    configure_logging("INFO", secrets=[API_KEY])
    for handler in logging.getLogger().handlers:
        assert sum(isinstance(f, RedactingFilter) for f in handler.filters) == 1
    assert logging.getLogger("httpx").level == logging.WARNING
    with caplog.at_level(logging.INFO, logger="app"):
        logging.getLogger("app.test").warning("leaked %s", API_KEY)
    assert API_KEY not in caplog.text
    assert REDACTED in caplog.text
