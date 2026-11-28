"""Small single-process sliding-window rate limiter.

This protects the admin API from bursts in one process. It is not a distributed
quota, not a billing mechanism, and not a substitute for a gateway rate limiter.
Tenant/key limits are also returned by ``/v1/authenticate`` for enforcement at
the inference gateway.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from .config import RateLimitSettings


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    retry_after: int = 0
    remaining: int = 0


class RateLimiter:
    def __init__(
        self,
        settings: RateLimitSettings,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.settings = settings
        self._clock = clock or time.monotonic
        self._windows: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, identifier: str, rpm: int | None) -> RateLimitDecision:
        if not self.settings.enabled:
            return RateLimitDecision(allowed=True, remaining=rpm or self.settings.default_rpm)
        limit = rpm or self.settings.default_rpm
        now = self._clock()
        cutoff = now - 60.0
        with self._lock:
            window = self._windows.get(identifier)
            if window is None:
                if len(self._windows) >= self.settings.max_tracked_principals:
                    # Evict the least recently created identifier. This loses
                    # rate history for that identifier; it does not grant quota.
                    evicted = next(iter(self._windows))
                    self._windows.pop(evicted, None)
                window = deque()
                self._windows[identifier] = window
            while window and window[0] <= cutoff:
                window.popleft()
            if len(window) >= limit:
                oldest = window[0]
                retry_after = max(1, math.ceil(60.0 - (now - oldest)))
                return RateLimitDecision(
                    allowed=False, retry_after=retry_after, remaining=0
                )
            window.append(now)
            return RateLimitDecision(allowed=True, remaining=max(0, limit - len(window)))