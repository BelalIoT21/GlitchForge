"""Tests for domain ownership verification (app/security/ownership.py)."""

from unittest.mock import patch, MagicMock

import pytest

from app.security import ownership


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    """Each test gets its own throwaway SQLite file."""
    monkeypatch.setattr(ownership, "DB_PATH", tmp_path / "ownership_test.db")


class FakeResponse:
    def __init__(self, text="", status_code=200):
        self.text = text
        self.status_code = status_code


def test_verify_fails_with_no_pending_challenge():
    result = ownership.verify_challenge("example.com")
    assert result["verified"] is False
    assert result["error"] == "no_pending_challenge"


def test_meta_tag_verification_succeeds():
    created = ownership.create_challenge("https://example.com/some/page")
    token = created["token"]
    assert "meta_tag" in created["methods"]

    page = f'<html><head><meta name="glitchforge-verification" content="{token}" /></head></html>'

    with patch("app.security.ownership.requests.get", return_value=FakeResponse(page)):
        result = ownership.verify_challenge("example.com")

    assert result["verified"] is True
    assert result["method"] == "meta_tag"
    assert ownership.is_domain_verified("example.com") is True


def test_well_known_file_verification_succeeds():
    created = ownership.create_challenge("https://example.com/")
    token = created["token"]

    def fake_get(url, timeout=None, verify=None):
        if url.endswith("/.well-known/glitchforge-verification.txt"):
            return FakeResponse(token, status_code=200)
        return FakeResponse("<html>no proof here</html>")

    with patch("app.security.ownership.requests.get", side_effect=fake_get):
        result = ownership.verify_challenge("example.com")

    assert result["verified"] is True
    assert result["method"] == "well_known_file"


def test_dns_txt_verification_succeeds():
    created = ownership.create_challenge("https://example.com/")
    token = created["token"]
    assert created["methods"]["dns_txt"]["host"] == "_glitchforge-verification.example.com"

    fake_rdata = MagicMock()
    fake_rdata.strings = [token.encode("utf-8")]

    with patch("app.security.ownership.requests.get", return_value=FakeResponse("<html></html>")), \
         patch("app.security.ownership.dns.resolver.resolve", return_value=[fake_rdata]):
        result = ownership.verify_challenge("example.com")

    assert result["verified"] is True
    assert result["method"] == "dns_txt"


def test_dns_txt_method_omitted_for_bare_ip():
    created = ownership.create_challenge("http://203.0.113.5/")
    assert "dns_txt" not in created["methods"]


def test_verification_fails_when_token_absent_everywhere():
    ownership.create_challenge("https://example.com/")

    with patch("app.security.ownership.requests.get", return_value=FakeResponse("<html>nothing here</html>")), \
         patch("app.security.ownership.dns.resolver.resolve", side_effect=Exception("no record")):
        result = ownership.verify_challenge("example.com")

    assert result["verified"] is False
    assert result["error"] == "token_not_found"
    assert ownership.is_domain_verified("example.com") is False


def test_wrong_token_in_meta_tag_does_not_verify():
    """A stale/mismatched token reflected on the page must not pass."""
    ownership.create_challenge("https://example.com/")
    page = '<meta name="glitchforge-verification" content="some-other-token" />'

    with patch("app.security.ownership.requests.get", return_value=FakeResponse(page)), \
         patch("app.security.ownership.dns.resolver.resolve", side_effect=Exception("no record")):
        result = ownership.verify_challenge("example.com")

    assert result["verified"] is False


def test_challenge_expiry_blocks_verification():
    created = ownership.create_challenge("https://example.com/")

    with patch("app.security.ownership.time.time", return_value=created["expires_at"] + 1):
        result = ownership.verify_challenge("example.com")

    assert result["verified"] is False
    assert result["error"] == "challenge_expired"


def test_is_domain_verified_false_for_unknown_domain():
    assert ownership.is_domain_verified("never-seen.example") is False


def test_normalize_hostname_lowercases_and_strips_scheme():
    assert ownership.normalize_hostname("HTTPS://Example.COM/path?q=1") == "example.com"
    assert ownership.normalize_hostname("not a url") is None


def test_meta_tag_check_uses_the_challenged_port_not_default():
    """
    Regression test: a target on a non-default port (e.g. a local test
    app on :8081) must be checked on that same port, not silently on
    80/443. Caught during real DVWA (:8081) end-to-end testing.
    """
    created = ownership.create_challenge("http://localhost:8081/")
    token = created["token"]
    page = f'<meta name="glitchforge-verification" content="{token}" />'

    requested_urls = []

    def fake_get(url, timeout=None, verify=None):
        requested_urls.append(url)
        if ":8081" in url:
            return FakeResponse(page)
        return FakeResponse("<html>wrong port, nothing here</html>")

    with patch("app.security.ownership.requests.get", side_effect=fake_get):
        result = ownership.verify_challenge("localhost")

    assert result["verified"] is True
    assert any(":8081" in u for u in requested_urls)


def test_dns_txt_record_name_has_no_port():
    """DNS TXT records have no port concept - the record name must stay bare."""
    created = ownership.create_challenge("http://localhost:8081/")
    assert created["methods"]["dns_txt"]["host"] == "_glitchforge-verification.localhost"
