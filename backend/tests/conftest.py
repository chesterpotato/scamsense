"""Shared test helpers.

Tests never use the network: outbound HTTP goes through ``httpx.MockTransport`` (see
:class:`MockUpstream`) and any socket connection to a non-loopback address fails the test.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.psl import PublicSuffixList, default_psl

FIXTURES = Path(__file__).parent / "fixtures"
BLOCKLIST_FIXTURES = FIXTURES / "blocklist"
NOW = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
EXTENSION_ORIGIN = "chrome-extension://" + "abcdefghijklmnopabcdefghijklmnop"

Handler = Callable[[httpx.Request], httpx.Response | Awaitable[httpx.Response]]


def _is_local(address: object) -> bool:
    if isinstance(address, tuple) and address:
        host = str(address[0])
        if host == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False
    return isinstance(address, (str, bytes))  # AF_UNIX path


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that tries to open a non-loopback connection."""
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def connect(self: socket.socket, address: Any) -> Any:
        if not _is_local(address):
            raise RuntimeError(f"tests must not use the network (tried {address!r})")
        return real_connect(self, address)

    def connect_ex(self: socket.socket, address: Any) -> Any:
        if not _is_local(address):
            raise RuntimeError(f"tests must not use the network (tried {address!r})")
        return real_connect_ex(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="session")
def psl() -> PublicSuffixList:
    return default_psl()


class MockUpstream:
    """Canned upstream servers keyed by URL without query string; records every request.

    Unknown URLs answer 418 and are listed in ``unmatched`` so tests can assert on them.
    """

    def __init__(self) -> None:
        self.routes: dict[str, Handler] = {}
        self.requests: list[httpx.Request] = []
        self.unmatched: list[str] = []

    def add(self, url: str, handler: Handler | httpx.Response) -> None:
        if isinstance(handler, httpx.Response):
            response = handler
            self.routes[url] = lambda _request: response
        else:
            self.routes[url] = handler

    def add_json(self, url: str, data: object, status: int = 200, **headers: str) -> None:
        body = json.dumps(data).encode()
        self.add(url, lambda _r: httpx.Response(status, content=body, headers=headers or None))

    def requests_to(self, url_prefix: str) -> list[httpx.Request]:
        return [r for r in self.requests if str(r.url).startswith(url_prefix)]

    async def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        handler = self.routes.get(str(request.url.copy_with(query=None)))
        if handler is None:
            self.unmatched.append(str(request.url))
            return httpx.Response(418)
        result = handler(request)
        if not isinstance(result, httpx.Response):
            result = await result
        return result

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def client(self) -> httpx.AsyncClient:
        """An outbound client configured like the application's, on the mock transport."""
        from app.httpfetch import create_http_client

        return create_http_client(transport=self.transport)


@pytest.fixture
def upstream() -> MockUpstream:
    return MockUpstream()


def load_fixture_json(relative: str) -> Any:
    return json.loads((FIXTURES / relative).read_text(encoding="utf-8"))


@pytest.fixture
def make_settings(tmp_path: Path) -> Callable[..., Settings]:
    """Settings that read the local fixture lists and keep state in ``tmp_path``."""

    def factory(**overrides: Any) -> Settings:
        values: dict[str, Any] = {
            "blocklist_sources_file": BLOCKLIST_FIXTURES / "sources.json",
            "blocklist_cache_dir": tmp_path / "cache",
            "blocklist_window_months": 240,
            "brands_json": FIXTURES / "brands.json",
            "rate_limit_reputation_per_min": 1000,
            "rate_limit_blocklist_per_min": 1000,
            "force_ipv4": False,
            "log_level": "DEBUG",
        }
        values.update(overrides)
        return Settings(**values)

    return factory


def wait_until(predicate: Callable[[], bool], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition not reached in time")
        time.sleep(0.01)


@pytest.fixture
def api(make_settings: Callable[..., Settings], upstream: MockUpstream) -> Callable[..., Any]:
    """Context manager factory: ``with api(**settings) as client`` runs the full app
    (lifespan included) against ``upstream`` and waits for the blocklist if enabled."""

    @contextmanager
    def start(*, wait_for_blocklist: bool = True, **overrides: Any) -> Iterator[TestClient]:
        settings = make_settings(**overrides)
        app = create_app(settings, transport=upstream.transport)
        with TestClient(app, base_url="https://testserver") as client:
            if wait_for_blocklist and settings.blocklist_enabled:
                wait_until(lambda: app.state.services.blocklist.snapshot is not None)
            yield client

    return start
