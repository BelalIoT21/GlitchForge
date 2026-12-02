"""Tests for the in-process observability/metrics registry."""

from app.services.observability import _Metrics


def test_increment_and_snapshot():
    m = _Metrics()
    m.increment('scans_started')
    m.increment('scans_started')
    m.increment('scans_failed', by=3)

    snap = m.snapshot()
    assert snap['counters']['scans_started'] == 2
    assert snap['counters']['scans_failed'] == 3


def test_scan_duration_percentiles():
    m = _Metrics()
    for d in [1.0, 2.0, 3.0, 4.0, 5.0]:
        m.record_scan_duration(d)

    snap = m.snapshot()
    assert snap['scan_duration_seconds']['count'] == 5
    assert snap['scan_duration_seconds']['max'] == 5.0
    assert snap['scan_duration_seconds']['avg'] == 3.0


def test_empty_durations_do_not_error():
    m = _Metrics()
    snap = m.snapshot()
    assert snap['scan_duration_seconds']['count'] == 0
    assert snap['scan_duration_seconds']['avg'] == 0.0


def test_duration_window_is_bounded():
    m = _Metrics(duration_window=3)
    for d in [1.0, 2.0, 3.0, 4.0, 5.0]:
        m.record_scan_duration(d)

    snap = m.snapshot()
    assert snap['scan_duration_seconds']['count'] == 3
