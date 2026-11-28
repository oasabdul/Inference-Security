from __future__ import annotations

from inference_security.config import RateLimitSettings
from inference_security.ratelimit import RateLimiter


class Clock:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def test_rate_limiter_disabled_always_allows():
    limiter = RateLimiter(RateLimitSettings(enabled=False), clock=Clock())
    for _ in range(100):
        assert limiter.check("key", 1).allowed is True


def test_rate_limiter_enforces_and_slides():
    clock = Clock()
    limiter = RateLimiter(RateLimitSettings(enabled=True, default_rpm=2), clock=clock)
    assert limiter.check("key:one", None).allowed is True
    second = limiter.check("key:one", None)
    assert second.allowed is True
    assert second.remaining == 0
    denied = limiter.check("key:one", None)
    assert denied.allowed is False
    assert 1 <= denied.retry_after <= 60

    clock.advance(61)
    assert limiter.check("key:one", None).allowed is True


def test_rate_limiter_per_identifier_and_custom_rpm():
    clock = Clock()
    limiter = RateLimiter(RateLimitSettings(enabled=True, default_rpm=100), clock=clock)
    assert limiter.check("key:a", 1).allowed is True
    assert limiter.check("key:a", 1).allowed is False
    assert limiter.check("key:b", 1).allowed is True
    assert limiter.check("ip:127.0.0.1", 2).allowed is True


def test_rate_limiter_evicts_old_identifiers_without_error():
    clock = Clock()
    limiter = RateLimiter(
        RateLimitSettings(enabled=True, max_tracked_principals=100), clock=clock
    )
    for index in range(150):
        limiter.check(f"key:{index}", 100)
    assert limiter.check("key:final", 1).allowed is True