"""
SSRF Guard Module

Prevents scan targets from pointing at internal/private network
resources (loopback, RFC1918 ranges, link-local, cloud metadata
endpoints). This matters once scans are triggered by a hosted,
multi-tenant service: without it, a user could point GlitchForge
at the scanning server's own internal network.

OWASP Reference: Server-Side Request Forgery (OWASP Top 10 - A10:2021)
"""

import ipaddress
import os
import socket
from typing import Tuple
from urllib.parse import urlparse

# Set to "true" only for local development/testing (e.g. scanning a
# DVWA container on localhost). Must stay unset/false in any
# environment reachable by real users.
ALLOW_PRIVATE_SCAN_TARGETS = os.getenv('ALLOW_PRIVATE_SCAN_TARGETS', 'false').lower() == 'true'


def _is_unsafe_ip(ip_str: str) -> bool:
    """Check whether an IP address points at a non-public network range."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # Unparseable - treat as unsafe

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def is_safe_scan_target(url: str) -> Tuple[bool, str]:
    """
    Check that a scan target does not resolve to an internal/private
    network resource.

    Args:
        url: The target URL to check (scheme + hostname are used)

    Returns:
        Tuple of (is_safe, reason). reason is empty when is_safe is True.
    """
    if ALLOW_PRIVATE_SCAN_TARGETS:
        return True, ""

    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        return False, "URL has no hostname"

    try:
        addr_infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False, f"Could not resolve hostname '{hostname}'"

    resolved_ips = {info[4][0] for info in addr_infos}
    for ip_str in resolved_ips:
        if _is_unsafe_ip(ip_str):
            return False, (
                f"'{hostname}' resolves to a private/internal address ({ip_str}). "
                "Scanning internal network resources is not allowed."
            )

    return True, ""
