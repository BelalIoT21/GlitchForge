"""
Observability Module

Lightweight, in-process metrics registry - no external dependency,
since there's no deployment yet to ship metrics to. Structured so it
could be swapped for a real metrics backend (e.g. Prometheus) later
without touching call sites, but doesn't build out anything for that
future need now.

Exposed at GET /api/metrics for operational visibility into request
volume, scan outcomes, cache effectiveness, and circuit breaker trips.
"""

import threading
import time
from collections import deque
from typing import Dict, List


class _Metrics:
    def __init__(self, duration_window: int = 200):
        self._lock = threading.Lock()
        self._counters: Dict[str, int] = {}
        self._scan_durations: deque = deque(maxlen=duration_window)
        self.started_at = time.time()

    def increment(self, name: str, by: int = 1) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + by

    def record_scan_duration(self, seconds: float) -> None:
        with self._lock:
            self._scan_durations.append(seconds)

    def _percentile(self, values: List[float], pct: float) -> float:
        if not values:
            return 0.0
        ordered = sorted(values)
        idx = min(len(ordered) - 1, int(len(ordered) * pct))
        return round(ordered[idx], 3)

    def snapshot(self) -> Dict:
        with self._lock:
            durations = list(self._scan_durations)
            counters = dict(self._counters)

        return {
            "uptime_seconds": round(time.time() - self.started_at, 1),
            "counters": counters,
            "scan_duration_seconds": {
                "count": len(durations),
                "avg": round(sum(durations) / len(durations), 3) if durations else 0.0,
                "p50": self._percentile(durations, 0.50),
                "p95": self._percentile(durations, 0.95),
                "max": round(max(durations), 3) if durations else 0.0,
            },
        }


_metrics = _Metrics()


def get_metrics() -> _Metrics:
    return _metrics
