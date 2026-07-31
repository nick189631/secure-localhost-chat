"""Small in-memory rate limiters for expensive or abusive operations."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Hashable


class SlidingWindowLimiter:
    """Block a key after too many events within a sliding time window."""

    def __init__(
        self,
        *,
        max_events: int,
        window_seconds: float,
        block_seconds: float,
        max_keys: int = 2_048,
    ) -> None:
        if min(max_events, window_seconds, block_seconds, max_keys) <= 0:
            raise ValueError("Rate limiter values must be positive.")
        self._max_events = max_events
        self._window = float(window_seconds)
        self._block = float(block_seconds)
        self._max_keys = int(max_keys)
        self._events: dict[Hashable, deque[float]] = {}
        self._blocked_until: dict[Hashable, float] = {}
        self._last_seen: dict[Hashable, float] = {}
        self._lock = threading.Lock()

    def _remove_key(self, key: Hashable) -> None:
        self._events.pop(key, None)
        self._blocked_until.pop(key, None)
        self._last_seen.pop(key, None)

    def _prune(self, current: float) -> None:
        cutoff = current - self._window
        for key in list(self._events):
            events = self._events[key]
            while events and events[0] <= cutoff:
                events.popleft()
            if not events and self._blocked_until.get(key, 0.0) <= current:
                self._remove_key(key)
        for key, deadline in list(self._blocked_until.items()):
            if deadline <= current and not self._events.get(key):
                self._remove_key(key)

    def retry_after(self, key: Hashable, *, now: float | None = None) -> int:
        current = time.monotonic() if now is None else now
        with self._lock:
            self._prune(current)
            deadline = self._blocked_until.get(key, 0.0)
            if deadline <= current:
                if key in self._blocked_until:
                    self._blocked_until.pop(key, None)
                return 0
            self._last_seen[key] = current
            return max(1, math.ceil(deadline - current))

    def record(self, key: Hashable, *, now: float | None = None) -> int:
        current = time.monotonic() if now is None else now
        with self._lock:
            self._prune(current)
            if key not in self._last_seen:
                while len(self._last_seen) >= self._max_keys:
                    oldest = min(self._last_seen, key=self._last_seen.__getitem__)
                    self._remove_key(oldest)
            self._last_seen[key] = current
            deadline = self._blocked_until.get(key, 0.0)
            if deadline > current:
                return max(1, math.ceil(deadline - current))
            events = self._events.setdefault(key, deque())
            cutoff = current - self._window
            while events and events[0] <= cutoff:
                events.popleft()
            events.append(current)
            if len(events) >= self._max_events:
                deadline = current + self._block
                self._blocked_until[key] = deadline
                events.clear()
                return max(1, math.ceil(self._block))
            return 0

    def clear(self, key: Hashable) -> None:
        with self._lock:
            self._remove_key(key)

    @property
    def key_count(self) -> int:
        """Return retained key count for bounded-state regression tests."""

        with self._lock:
            return len(self._last_seen)


class WeightedSlidingWindowLimiter:
    """Bound both event count and cumulative cost for each retained key."""

    def __init__(
        self,
        *,
        max_events: int,
        max_cost: int,
        window_seconds: float,
        block_seconds: float,
        max_keys: int = 2_048,
    ) -> None:
        if min(
            max_events,
            max_cost,
            window_seconds,
            block_seconds,
            max_keys,
        ) <= 0:
            raise ValueError("Rate limiter values must be positive.")
        self._max_events = int(max_events)
        self._max_cost = int(max_cost)
        self._window = float(window_seconds)
        self._block = float(block_seconds)
        self._max_keys = int(max_keys)
        self._events: dict[Hashable, deque[tuple[float, int]]] = {}
        self._costs: dict[Hashable, int] = {}
        self._blocked_until: dict[Hashable, float] = {}
        self._last_seen: dict[Hashable, float] = {}
        self._lock = threading.Lock()

    def _remove_key(self, key: Hashable) -> None:
        self._events.pop(key, None)
        self._costs.pop(key, None)
        self._blocked_until.pop(key, None)
        self._last_seen.pop(key, None)

    def _prune(self, current: float) -> None:
        cutoff = current - self._window
        for key in list(self._events):
            events = self._events[key]
            cost = self._costs.get(key, 0)
            while events and events[0][0] <= cutoff:
                _, expired_cost = events.popleft()
                cost -= expired_cost
            self._costs[key] = max(0, cost)
            if not events and self._blocked_until.get(key, 0.0) <= current:
                self._remove_key(key)
        for key, deadline in list(self._blocked_until.items()):
            if deadline <= current and not self._events.get(key):
                self._remove_key(key)

    def retry_after(self, key: Hashable, *, now: float | None = None) -> int:
        current = time.monotonic() if now is None else now
        with self._lock:
            self._prune(current)
            deadline = self._blocked_until.get(key, 0.0)
            if deadline <= current:
                if key in self._blocked_until:
                    self._blocked_until.pop(key, None)
                return 0
            self._last_seen[key] = current
            return max(1, math.ceil(deadline - current))

    def record(
        self,
        key: Hashable,
        *,
        cost: int,
        now: float | None = None,
    ) -> int:
        if isinstance(cost, bool) or not isinstance(cost, int) or cost <= 0:
            raise ValueError("Rate-limit cost must be a positive integer.")
        current = time.monotonic() if now is None else now
        with self._lock:
            self._prune(current)
            if key not in self._last_seen:
                while len(self._last_seen) >= self._max_keys:
                    oldest = min(self._last_seen, key=self._last_seen.__getitem__)
                    self._remove_key(oldest)
            self._last_seen[key] = current
            deadline = self._blocked_until.get(key, 0.0)
            if deadline > current:
                return max(1, math.ceil(deadline - current))

            events = self._events.setdefault(key, deque())
            accumulated_cost = self._costs.get(key, 0)
            if (
                len(events) >= self._max_events
                or accumulated_cost + cost > self._max_cost
            ):
                deadline = current + self._block
                self._blocked_until[key] = deadline
                events.clear()
                self._costs[key] = 0
                return max(1, math.ceil(self._block))

            events.append((current, cost))
            self._costs[key] = accumulated_cost + cost
            return 0

    def clear(self, key: Hashable) -> None:
        with self._lock:
            self._remove_key(key)

    @property
    def key_count(self) -> int:
        """Return retained key count for bounded-state regression tests."""

        with self._lock:
            return len(self._last_seen)
