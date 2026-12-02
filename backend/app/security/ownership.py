"""
Domain Ownership Verification Module

GlitchForge performs real exploitation to prove vulnerabilities (see
app/core/pentester/) - it must not be pointed at a target the
requester does not control. This module implements a stateless-ish,
accountless domain-ownership proof, modeled on the verification flows
used by Google Search Console / Let's Encrypt:

1. A caller requests a challenge for a domain and receives a random
   token plus three ways to prove control of that domain: a meta tag,
   a well-known file, or a DNS TXT record.
2. The caller places the proof, then asks to verify. If any one of
   the three methods is found with the matching token, the domain is
   marked verified for a time-boxed window (VERIFICATION_TTL_SECONDS).
3. Scan endpoints check is_domain_verified() before scanning.

No user accounts exist yet, so verification is keyed purely by
hostname and persisted in a local SQLite file - this is intentionally
simple and is expected to move onto user accounts/a real database in
a later phase (see roadmap).
"""

import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlparse

import dns.resolver
import dns.exception
import requests

from app.utils.logger import get_logger

logger = get_logger("OwnershipVerification")

DB_PATH = Path(__file__).parent.parent.parent / 'data' / 'ownership.db'

CHALLENGE_TTL_SECONDS = 60 * 60          # 1 hour to place the proof
VERIFICATION_TTL_SECONDS = 60 * 60 * 24  # 24 hours before re-verification is required

META_TAG_NAME = "glitchforge-verification"
WELL_KNOWN_PATH = "/.well-known/glitchforge-verification.txt"
DNS_TXT_PREFIX = "_glitchforge-verification"

REQUEST_TIMEOUT = 10


@contextmanager
def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS challenges (
                hostname TEXT PRIMARY KEY,
                netloc TEXT NOT NULL,
                token TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS verified_domains (
                hostname TEXT PRIMARY KEY,
                verified_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                method TEXT NOT NULL
            )
        """)
        yield conn
        conn.commit()
    finally:
        conn.close()


def normalize_hostname(url: str) -> Optional[str]:
    """Extract a lowercased hostname from a URL, or None if absent."""
    hostname = urlparse(url).hostname
    return hostname.lower() if hostname else None


def _is_ip_address(hostname: str) -> bool:
    return bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", hostname)) or ":" in hostname


def create_challenge(url: str) -> Dict:
    """
    Create (or replace) a pending verification challenge for the
    hostname in `url`.

    The full URL (not just the hostname) is required so that, if the
    target runs on a non-default port (e.g. a staging app on :8081),
    the meta-tag/well-known-file checks later hit that same port
    instead of silently falling back to 80/443. DNS TXT verification
    is still keyed on the bare hostname, since DNS records have no
    concept of a port.

    Returns a dict describing the token and the three proof methods.
    """
    hostname = normalize_hostname(url)
    netloc = urlparse(url).netloc.lower()
    token = secrets.token_urlsafe(24)
    now = time.time()
    expires_at = now + CHALLENGE_TTL_SECONDS

    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO challenges (hostname, netloc, token, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (hostname, netloc, token, now, expires_at),
        )

    methods = {
        "meta_tag": {
            "description": f"Add this tag to the <head> of your homepage",
            "snippet": f'<meta name="{META_TAG_NAME}" content="{token}" />',
        },
        "well_known_file": {
            "description": f"Create a file at this path containing only the token",
            "url": f"{WELL_KNOWN_PATH}",
            "content": token,
        },
        "dns_txt": {
            "description": "Add this DNS TXT record (skip if the target is a bare IP address)",
            "host": f"{DNS_TXT_PREFIX}.{hostname}",
            "type": "TXT",
            "value": token,
        } if not _is_ip_address(hostname) else None,
    }

    return {
        "hostname": hostname,
        "token": token,
        "expires_at": expires_at,
        "methods": {k: v for k, v in methods.items() if v is not None},
    }


def _check_meta_tag(netloc: str, token: str) -> bool:
    for scheme in ("https", "http"):
        try:
            resp = requests.get(f"{scheme}://{netloc}/", timeout=REQUEST_TIMEOUT, verify=False)
        except requests.RequestException:
            continue
        pattern = re.compile(
            rf'<meta[^>]+name=["\']{re.escape(META_TAG_NAME)}["\'][^>]+content=["\']({re.escape(token)})["\']',
            re.IGNORECASE,
        )
        if pattern.search(resp.text):
            return True
    return False


def _check_well_known_file(netloc: str, token: str) -> bool:
    for scheme in ("https", "http"):
        try:
            resp = requests.get(
                f"{scheme}://{netloc}{WELL_KNOWN_PATH}", timeout=REQUEST_TIMEOUT, verify=False
            )
        except requests.RequestException:
            continue
        if resp.status_code == 200 and resp.text.strip() == token:
            return True
    return False


def _check_dns_txt(hostname: str, token: str) -> bool:
    if _is_ip_address(hostname):
        return False
    record_name = f"{DNS_TXT_PREFIX}.{hostname}"
    try:
        answers = dns.resolver.resolve(record_name, "TXT", lifetime=REQUEST_TIMEOUT)
    except (dns.exception.DNSException, Exception):
        return False
    for rdata in answers:
        value = b"".join(rdata.strings).decode("utf-8", errors="ignore")
        if value == token:
            return True
    return False


def verify_challenge(hostname: str) -> Dict:
    """
    Attempt to verify a pending challenge for a hostname using any of
    the three proof methods. Marks the domain verified on success.
    """
    with _connect() as conn:
        row = conn.execute(
            "SELECT netloc, token, expires_at FROM challenges WHERE hostname = ?", (hostname,)
        ).fetchone()

    if row is None:
        return {"verified": False, "error": "no_pending_challenge",
                "message": "No verification challenge found for this domain. Request one first."}

    netloc, token, expires_at = row
    if time.time() > expires_at:
        return {"verified": False, "error": "challenge_expired",
                "message": "The verification challenge expired. Request a new one."}

    for method_name, check_fn, target in (
        ("meta_tag", _check_meta_tag, netloc),
        ("well_known_file", _check_well_known_file, netloc),
        ("dns_txt", _check_dns_txt, hostname),
    ):
        try:
            if check_fn(target, token):
                _mark_verified(hostname, method_name)
                logger.info(f"Domain verified: {hostname} via {method_name}")
                return {
                    "verified": True,
                    "method": method_name,
                    "expires_at": time.time() + VERIFICATION_TTL_SECONDS,
                }
        except Exception as e:
            logger.debug(f"Verification check '{method_name}' errored for {hostname}: {e}")

    return {"verified": False, "error": "token_not_found",
            "message": "The verification token was not found via any method. "
                        "Double-check it was placed correctly and try again."}


def _mark_verified(hostname: str, method: str) -> None:
    now = time.time()
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO verified_domains (hostname, verified_at, expires_at, method) "
            "VALUES (?, ?, ?, ?)",
            (hostname, now, now + VERIFICATION_TTL_SECONDS, method),
        )
        conn.execute("DELETE FROM challenges WHERE hostname = ?", (hostname,))


def is_domain_verified(hostname: str) -> bool:
    """Check whether a hostname currently has an unexpired verification."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT expires_at FROM verified_domains WHERE hostname = ?", (hostname,)
        ).fetchone()
    return row is not None and time.time() <= row[0]


def get_verification_status(hostname: str) -> Dict:
    with _connect() as conn:
        row = conn.execute(
            "SELECT verified_at, expires_at, method FROM verified_domains WHERE hostname = ?",
            (hostname,),
        ).fetchone()

    if row is None or time.time() > row[1]:
        return {"hostname": hostname, "verified": False}

    verified_at, expires_at, method = row
    return {
        "hostname": hostname,
        "verified": True,
        "verified_at": verified_at,
        "expires_at": expires_at,
        "method": method,
    }
