"""Tests for the SSRF guard that blocks scans of internal network targets."""

from unittest.mock import patch

from app.security import ssrf_guard


def test_loopback_target_rejected():
    is_safe, reason = ssrf_guard.is_safe_scan_target("http://127.0.0.1/vulnerable")
    assert is_safe is False
    assert reason


def test_private_rfc1918_target_rejected():
    def fake_getaddrinfo(host, port):
        return [(2, 1, 6, '', ('10.0.5.4', 0))]

    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        is_safe, reason = ssrf_guard.is_safe_scan_target("http://internal.example/")
    assert is_safe is False


def test_cloud_metadata_endpoint_rejected():
    """169.254.169.254 is the AWS/GCP/Azure instance metadata endpoint."""

    def fake_getaddrinfo(host, port):
        return [(2, 1, 6, '', ('169.254.169.254', 0))]

    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        is_safe, reason = ssrf_guard.is_safe_scan_target("http://metadata.example/")
    assert is_safe is False


def test_public_target_allowed():
    def fake_getaddrinfo(host, port):
        return [(2, 1, 6, '', ('93.184.216.34', 0))]

    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        is_safe, reason = ssrf_guard.is_safe_scan_target("http://example.com/")
    assert is_safe is True


def test_unresolvable_hostname_rejected():
    import socket

    with patch("socket.getaddrinfo", side_effect=socket.gaierror("no such host")):
        is_safe, reason = ssrf_guard.is_safe_scan_target("http://does-not-resolve.invalid/")
    assert is_safe is False


def test_allow_private_scan_targets_override():
    with patch.object(ssrf_guard, "ALLOW_PRIVATE_SCAN_TARGETS", True):
        is_safe, reason = ssrf_guard.is_safe_scan_target("http://127.0.0.1/")
    assert is_safe is True
