"""Sliding-window rate limiting."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

WINDOW_SECONDS = 60.0


class RateLimiter:
    """Allows N calls per minute and says how long a caller must wait for a slot."""

    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._per_minute = per_minute
        self._clock = clock
        self._slots: deque[float] = deque()
        self._lock = threading.Lock()

    def reserve(self, max_wait: float) -> float | None:
        """Reserve a slot and return the delay before using it, or None if too long."""
        with self._lock:
            now = self._clock()
            while self._slots and self._slots[0] <= now - WINDOW_SECONDS:
                self._slots.popleft()
            if len(self._slots) < self._per_minute:
                slot = now
            else:
                slot = self._slots[-self._per_minute] + WINDOW_SECONDS
            if slot - now > max_wait:
                return None
            self._slots.append(slot)
            return slot - now


_shared: dict[tuple[str, int], RateLimiter] = {}


def shared_limiter(source: str, per_minute: int) -> RateLimiter:
    """One limiter per source for the whole process, so the UI's runs share quota."""
    return _shared.setdefault((source, per_minute), RateLimiter(per_minute))
