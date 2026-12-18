"""Token-bucket rate limiting and client attribution (spec section 6.2)."""

from __future__ import annotations

import pytest

from app.ratelimit import RateLimiter, bucket_key, client_ip


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_burst_then_refill() -> None:
    clock = FakeClock()
    limiter = RateLimiter(60, clock=clock)
    assert all(limiter.acquire("a") == 0 for _ in range(60))
    wait = limiter.acquire("a")
    assert wait == pytest.approx(1.0)
    clock.now += 1.0
    assert limiter.acquire("a") == 0
    assert limiter.acquire("a") > 0


def test_keys_are_independent() -> None:
    limiter = RateLimiter(1, clock=FakeClock())
    assert limiter.acquire("a") == 0
    assert limiter.acquire("a") > 0
    assert limiter.acquire("b") == 0


def test_custom_burst() -> None:
    clock = FakeClock()
    limiter = RateLimiter(60, burst=2, clock=clock)
    assert limiter.acquire("a") == 0
    assert limiter.acquire("a") == 0
    assert limiter.acquire("a") == pytest.approx(1.0)
    clock.now += 600
    assert [limiter.acquire("a") for _ in range(3)][:2] == [0, 0]  # capped at burst


def test_rejected_calls_do_not_consume_tokens() -> None:
    clock = FakeClock()
    limiter = RateLimiter(60, burst=1, clock=clock)
    assert limiter.acquire("a") == 0
    for _ in range(10):
        assert limiter.acquire("a") > 0
    clock.now += 1.0
    assert limiter.acquire("a") == 0


def test_bucket_table_is_bounded() -> None:
    limiter = RateLimiter(1, max_keys=3, clock=FakeClock())
    for key in ["a", "b", "c", "d"]:
        limiter.acquire(key)
    assert limiter.acquire("a") == 0  # "a" was evicted, so it starts with a full bucket
    assert limiter.acquire("d") > 0


def test_invalid_rate() -> None:
    with pytest.raises(ValueError):
        RateLimiter(0)


def _scope(peer: str, *xff: str) -> dict:
    headers = [(b"x-forwarded-for", value.encode()) for value in xff]
    return {"type": "http", "client": (peer, 1234), "headers": headers}


@pytest.mark.parametrize(
    ("hops", "xff", "expected"),
    [
        (0, ("1.1.1.1",), "10.0.0.1"),  # untrusted header ignored
        (1, ("203.0.113.9",), "203.0.113.9"),
        (1, ("6.6.6.6, 203.0.113.9",), "203.0.113.9"),  # forged left entry ignored
        (1, ("6.6.6.6", "203.0.113.9"), "203.0.113.9"),  # multiple header lines
        (2, ("6.6.6.6, 203.0.113.9, 10.1.1.1",), "203.0.113.9"),
        (2, ("203.0.113.9",), "10.0.0.1"),  # too few entries: fail closed to the peer
        (1, ("not-an-ip",), "10.0.0.1"),
        (1, (), "10.0.0.1"),
    ],
)
def test_client_ip(hops: int, xff: tuple[str, ...], expected: str) -> None:
    assert client_ip(_scope("10.0.0.1", *xff), hops) == expected


@pytest.mark.parametrize(
    ("ip", "key"),
    [
        ("203.0.113.9", "203.0.113.9"),
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:ffff::1", "2001:db8:1:2::/64"),
        ("::ffff:203.0.113.9", "203.0.113.9"),
        ("testclient", "testclient"),
    ],
)
def test_bucket_key(ip: str, key: str) -> None:
    assert bucket_key(ip) == key
