"""Per-upstream circuit breaker state machine."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from typing import Literal

CircuitState = Literal["closed", "open", "half_open"]


class CircuitBreaker:
    """Bounded-window circuit breaker supporting closed -> open -> half_open -> closed."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        failure_window_s: float = 30.0,
        recovery_timeout_s: float = 20.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold <= 0:
            raise ValueError("failure_threshold must be > 0")
        self.failure_threshold = failure_threshold
        self.failure_window_s = failure_window_s
        self.recovery_timeout_s = recovery_timeout_s
        self._clock = clock
        self._state: CircuitState = "closed"
        self._failures: deque[float] = deque()
        self._opened_at: float | None = None
        self._probe_in_flight = False

    @property
    def state(self) -> CircuitState:
        """Current effective circuit state (evaluates open -> half_open expiry)."""
        if (
            self._state == "open"
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self.recovery_timeout_s
        ):
            return "half_open"
        return self._state

    @property
    def is_open(self) -> bool:
        """Return True when circuit is open (blocks normal traffic/list)."""
        return self.state == "open"

    def before_call(self) -> tuple[bool, CircuitState]:
        """Authorize a downstream attempt; returns ``(allowed, state)``."""
        now = self._clock()
        if self._state == "closed":
            return True, "closed"

        if self._state == "open":
            if self._opened_at is not None and (now - self._opened_at) >= self.recovery_timeout_s:
                self._state = "half_open"
                self._probe_in_flight = True
                return True, "half_open"
            return False, "open"

        # half_open allows only one concurrent probe at a time.
        if self._probe_in_flight:
            return False, "half_open"
        self._probe_in_flight = True
        return True, "half_open"

    def record_success(self) -> bool:
        """Record successful call; return True if circuit transitioned back to closed."""
        self._probe_in_flight = False
        self._failures.clear()
        was_non_closed = self._state != "closed"
        self._state = "closed"
        self._opened_at = None
        return was_non_closed

    def record_failure(self) -> bool:
        """Record failure; return True if circuit transitioned to open."""
        now = self._clock()
        self._probe_in_flight = False

        if self._state == "half_open":
            self._state = "open"
            self._opened_at = now
            self._failures.clear()
            return True

        cutoff = now - self.failure_window_s
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()
        self._failures.append(now)

        if self._state == "closed" and len(self._failures) >= self.failure_threshold:
            self._state = "open"
            self._opened_at = now
            self._failures.clear()
            return True
        return False
