"""Tests for the per-scan circuit breaker (app/security/circuit_breaker.py)."""

import time
from unittest.mock import patch

from app.security.circuit_breaker import CircuitBreaker, CircuitState


def test_allows_requests_when_closed():
    cb = CircuitBreaker(failure_threshold=3, cooldown_seconds=30)
    assert cb.allow_request("http://example.com/a") is True


def test_opens_after_threshold_consecutive_failures():
    cb = CircuitBreaker(failure_threshold=3, cooldown_seconds=30)
    url = "http://dead-host.example/page"

    for _ in range(3):
        cb.record_failure(url)

    assert cb.get_state(url) == CircuitState.OPEN
    assert cb.allow_request(url) is False


def test_success_resets_failure_count():
    cb = CircuitBreaker(failure_threshold=3, cooldown_seconds=30)
    url = "http://flaky-host.example/page"

    cb.record_failure(url)
    cb.record_failure(url)
    cb.record_success(url)
    cb.record_failure(url)
    cb.record_failure(url)

    # Only 2 consecutive failures since the reset - should still be closed
    assert cb.get_state(url) == CircuitState.CLOSED
    assert cb.allow_request(url) is True


def test_half_open_after_cooldown_then_closes_on_success():
    cb = CircuitBreaker(failure_threshold=2, cooldown_seconds=10)
    url = "http://dead-host.example/page"

    cb.record_failure(url)
    cb.record_failure(url)
    assert cb.get_state(url) == CircuitState.OPEN
    assert cb.allow_request(url) is False

    with patch("app.security.circuit_breaker.time.time", return_value=time.time() + 11):
        assert cb.allow_request(url) is True
        assert cb.get_state(url) == CircuitState.HALF_OPEN
        cb.record_success(url)

    assert cb.get_state(url) == CircuitState.CLOSED


def test_half_open_trial_failure_reopens_immediately():
    cb = CircuitBreaker(failure_threshold=2, cooldown_seconds=10)
    url = "http://dead-host.example/page"

    cb.record_failure(url)
    cb.record_failure(url)

    with patch("app.security.circuit_breaker.time.time", return_value=time.time() + 11):
        assert cb.allow_request(url) is True  # half-open trial
        cb.record_failure(url)
        assert cb.get_state(url) == CircuitState.OPEN


def test_different_hosts_tracked_independently():
    cb = CircuitBreaker(failure_threshold=2, cooldown_seconds=30)
    cb.record_failure("http://host-a.example/x")
    cb.record_failure("http://host-a.example/y")

    assert cb.get_state("http://host-a.example/x") == CircuitState.OPEN
    assert cb.allow_request("http://host-b.example/z") is True


def test_trip_count_increments_once_per_open_transition():
    cb = CircuitBreaker(failure_threshold=2, cooldown_seconds=30)
    url = "http://dead-host.example/page"

    cb.record_failure(url)
    cb.record_failure(url)
    cb.record_failure(url)  # still open, must not double-count

    assert cb.trip_count == 1
