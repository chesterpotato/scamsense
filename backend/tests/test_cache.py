"""TTL LRU cache and de-duplication of concurrent lookups."""

from __future__ import annotations

import asyncio

import pytest

from app.cache import SingleFlight, TTLCache


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_ttl_expiry() -> None:
    clock = FakeClock()
    cache: TTLCache[str, int] = TTLCache(10, clock)
    cache.set("a", 1, ttl=60)
    assert cache.get("a") == 1
    clock.now += 59.9
    assert cache.get("a") == 1
    clock.now += 0.2
    assert cache.get("a") is None
    assert len(cache) == 0


def test_lru_eviction_keeps_recently_used() -> None:
    cache: TTLCache[str, int] = TTLCache(2, FakeClock())
    cache.set("a", 1, ttl=60)
    cache.set("b", 2, ttl=60)
    assert cache.get("a") == 1  # "a" becomes most recently used
    cache.set("c", 3, ttl=60)
    assert cache.get("b") is None
    assert cache.get("a") == 1
    assert cache.get("c") == 3


def test_non_positive_ttl_removes_entry() -> None:
    cache: TTLCache[str, int] = TTLCache(2, FakeClock())
    cache.set("a", 1, ttl=60)
    cache.set("a", 2, ttl=0)
    assert cache.get("a") is None


@pytest.mark.anyio
async def test_single_flight_runs_once_for_concurrent_callers() -> None:
    flight: SingleFlight[str, int] = SingleFlight()
    calls = 0
    release = asyncio.Event()

    async def work() -> int:
        nonlocal calls
        calls += 1
        await release.wait()
        return 42

    waiters = [asyncio.create_task(flight.run("k", work)) for _ in range(20)]
    await asyncio.sleep(0)
    assert len(flight) == 1
    release.set()
    assert await asyncio.gather(*waiters) == [42] * 20
    assert calls == 1
    assert len(flight) == 0


@pytest.mark.anyio
async def test_single_flight_shares_exceptions_and_resets() -> None:
    flight: SingleFlight[str, int] = SingleFlight()

    async def fail() -> int:
        await asyncio.sleep(0)
        raise ValueError("boom")

    results = await asyncio.gather(
        flight.run("k", fail), flight.run("k", fail), return_exceptions=True
    )
    assert all(isinstance(result, ValueError) for result in results)

    async def succeed() -> int:
        return 7

    assert await flight.run("k", succeed) == 7


@pytest.mark.anyio
async def test_cancelled_caller_does_not_cancel_shared_work() -> None:
    flight: SingleFlight[str, int] = SingleFlight()
    release = asyncio.Event()

    async def work() -> int:
        await release.wait()
        return 1

    first = asyncio.create_task(flight.run("k", work))
    second = asyncio.create_task(flight.run("k", work))
    await asyncio.sleep(0)
    first.cancel()
    await asyncio.sleep(0)
    release.set()
    assert await second == 1
    with pytest.raises(asyncio.CancelledError):
        await first
