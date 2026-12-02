"""
Scan Result Cache / Idempotency Module

Two related concerns, handled together since they share the same
request fingerprint:

- Caching: an identical scan request (same URL, scan types, cookies,
  crawl settings) completed recently returns the cached result
  instantly instead of re-running the whole pipeline.
- Idempotency: an identical scan request already running (e.g. a
  double-submitted form, or a user double-clicking "Scan") is
  rejected rather than kicking off a second concurrent scan of the
  same target with the same parameters.

Scoped to a single process with an in-memory store - correct for the
current single-server deployment. Revisit with a shared store (e.g.
Redis) only once there's an actual multi-process/multi-server
deployment to coordinate across.
"""

import hashlib
import json
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

CACHE_TTL_SECONDS = 120          # How long a completed result is served from cache
IN_PROGRESS_TTL_SECONDS = 600    # Safety valve: an "in progress" entry older than
                                  # this is assumed abandoned (e.g. worker crashed)
                                  # and no longer blocks a retry.


def fingerprint(
    url: str,
    scan_types: list,
    cookies: Optional[Dict[str, str]] = None,
    crawl: bool = False,
    max_urls: Optional[int] = None,
) -> str:
    """Stable fingerprint for a scan request's parameters."""
    payload = {
        "url": url,
        "scan_types": sorted(scan_types or []),
        "cookies": sorted((cookies or {}).items()),
        "crawl": bool(crawl),
        "max_urls": max_urls,
    }
    blob = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@dataclass
class _Entry:
    status: str  # "in_progress" | "done"
    created_at: float
    result: Optional[Dict] = None
    completed_at: Optional[float] = None


class ScanCache:
    """Thread-safe cache + in-flight tracker for scan requests."""

    def __init__(self, cache_ttl: int = CACHE_TTL_SECONDS, in_progress_ttl: int = IN_PROGRESS_TTL_SECONDS):
        self.cache_ttl = cache_ttl
        self.in_progress_ttl = in_progress_ttl
        self._entries: Dict[str, _Entry] = {}
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.duplicate_rejections = 0

    def begin(self, key: str) -> Tuple[str, Optional[Dict]]:
        """
        Attempt to start a scan for this fingerprint.

        Returns (outcome, result) where outcome is one of:
        - "cached": a completed result within TTL is returned
        - "duplicate": an identical scan is already running
        - "ok": caller should proceed with the scan
        """
        now = time.time()
        with self._lock:
            entry = self._entries.get(key)

            if entry is not None:
                if entry.status == "done" and now - entry.completed_at < self.cache_ttl:
                    self.hits += 1
                    return "cached", entry.result
                if entry.status == "in_progress" and now - entry.created_at < self.in_progress_ttl:
                    self.duplicate_rejections += 1
                    return "duplicate", None
                # Stale entry (expired cache or abandoned in-progress) - fall through to replace it

            self._entries[key] = _Entry(status="in_progress", created_at=now)
            self.misses += 1
            return "ok", None

    def complete(self, key: str, result: Dict) -> None:
        with self._lock:
            self._entries[key] = _Entry(
                status="done", created_at=time.time(), result=result, completed_at=time.time()
            )

    def release(self, key: str) -> None:
        """Release an in-progress entry without caching a result (e.g. on error)."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.status == "in_progress":
                del self._entries[key]

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "hits": self.hits,
                "misses": self.misses,
                "duplicate_rejections": self.duplicate_rejections,
                "entries": len(self._entries),
            }


# Process-wide singleton - scan requests across all users share this cache,
# which is the point (identical requests, even from different users, hit
# the same cache entry).
_scan_cache = ScanCache()


def get_scan_cache() -> ScanCache:
    return _scan_cache
