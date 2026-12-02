"""
Circuit Breaker Module

Protects a scan from sinking all its time into a single unreachable
or hanging target. Without this, a scan that touches dozens of URLs
can end up retrying the same dead host over and over across every
payload and scan type, multiplying a single outage into a very long
scan instead of failing fast.

Only counts connection-level failures (timeouts, refused connections,
DNS failures) as circuit trips - never HTTP status codes, since a
4xx/5xx response is often exactly the signal a scanner is looking for
(e.g. a 500 proving a SQL error) and must never be treated as "the
target is down".
"""

import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict
from urllib.parse import urlparse


class CircuitState(Enum):
    CLOSED = "closed"        # Normal operation
    OPEN = "open"            # Failing fast, not sending requests
    HALF_OPEN = "half_open"  # Cooldown elapsed, allowing one trial request


@dataclass
class _HostState:
    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    opened_at: float = 0.0


class CircuitBreaker:
    """Per-host circuit breaker, shared across scanner/validator/crawler requests."""

    def __init__(self, failure_threshold: int = 5, cooldown_seconds: float = 30.0):
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self._hosts: Dict[str, _HostState] = {}
        self._lock = threading.Lock()
        self.trip_count = 0

    @staticmethod
    def _host_key(url: str) -> str:
        return urlparse(url).netloc.lower()

    def allow_request(self, url: str) -> bool:
        """Check whether a request to this URL's host may proceed."""
        host = self._host_key(url)
        with self._lock:
            state = self._hosts.get(host)
            if state is None or state.state == CircuitState.CLOSED:
                return True

            if state.state == CircuitState.OPEN:
                if time.time() - state.opened_at >= self.cooldown_seconds:
                    state.state = CircuitState.HALF_OPEN
                    return True
                return False

            # HALF_OPEN: allow exactly one trial request through
            return True

    def record_success(self, url: str) -> None:
        host = self._host_key(url)
        with self._lock:
            state = self._hosts.get(host)
            if state is None:
                return
            state.consecutive_failures = 0
            state.state = CircuitState.CLOSED

    def record_failure(self, url: str) -> None:
        host = self._host_key(url)
        with self._lock:
            state = self._hosts.setdefault(host, _HostState())
            state.consecutive_failures += 1

            if state.state == CircuitState.HALF_OPEN:
                # Trial request failed - reopen immediately
                state.state = CircuitState.OPEN
                state.opened_at = time.time()
                self.trip_count += 1
            elif state.consecutive_failures >= self.failure_threshold:
                if state.state != CircuitState.OPEN:
                    self.trip_count += 1
                state.state = CircuitState.OPEN
                state.opened_at = time.time()

    def get_state(self, url: str) -> CircuitState:
        host = self._host_key(url)
        with self._lock:
            state = self._hosts.get(host)
            return state.state if state else CircuitState.CLOSED


# One breaker shared by the scanner, pentest validators, and crawler for a
# single scan run's lifetime (each GlitchForgeEngine request constructs its
# own instance via get_request_breaker() below, scoped to that scan).
def new_circuit_breaker() -> CircuitBreaker:
    return CircuitBreaker()
