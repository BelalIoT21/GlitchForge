"""Tests for the scan result cache / idempotency layer."""

from unittest.mock import patch

from app.services.scan_cache import ScanCache, fingerprint


def test_fingerprint_is_stable_regardless_of_key_order():
    a = fingerprint("http://x.com", ["xss", "sql"], {"b": "2", "a": "1"}, True, 20)
    b = fingerprint("http://x.com", ["sql", "xss"], {"a": "1", "b": "2"}, True, 20)
    assert a == b


def test_fingerprint_differs_for_different_cookies():
    a = fingerprint("http://x.com", ["sql"], {"PHPSESSID": "aaa"})
    b = fingerprint("http://x.com", ["sql"], {"PHPSESSID": "bbb"})
    assert a != b


def test_first_request_proceeds():
    cache = ScanCache()
    outcome, result = cache.begin("key1")
    assert outcome == "ok"
    assert result is None


def test_duplicate_in_flight_request_rejected():
    cache = ScanCache()
    cache.begin("key1")
    outcome, result = cache.begin("key1")
    assert outcome == "duplicate"
    assert cache.duplicate_rejections == 1


def test_completed_scan_served_from_cache():
    cache = ScanCache()
    cache.begin("key1")
    cache.complete("key1", {"vulnerabilities_found": 2})

    outcome, result = cache.begin("key1")
    assert outcome == "cached"
    assert result == {"vulnerabilities_found": 2}
    assert cache.hits == 1


def test_cache_expires_after_ttl():
    cache = ScanCache(cache_ttl=60)
    cache.begin("key1")
    cache.complete("key1", {"ok": True})

    with patch("app.services.scan_cache.time.time", return_value=__import__("time").time() + 61):
        outcome, _ = cache.begin("key1")

    assert outcome == "ok"  # expired, treated as a fresh request


def test_release_allows_immediate_retry_after_failure():
    cache = ScanCache()
    cache.begin("key1")
    cache.release("key1")

    outcome, _ = cache.begin("key1")
    assert outcome == "ok"


def test_abandoned_in_progress_entry_eventually_retriable():
    cache = ScanCache(in_progress_ttl=30)
    cache.begin("key1")  # never completed or released - simulates a crashed worker

    with patch("app.services.scan_cache.time.time", return_value=__import__("time").time() + 31):
        outcome, _ = cache.begin("key1")

    assert outcome == "ok"


def test_different_fingerprints_do_not_collide():
    cache = ScanCache()
    cache.begin("key1")
    outcome, _ = cache.begin("key2")
    assert outcome == "ok"
