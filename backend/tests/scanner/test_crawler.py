"""
Regression test for URLCrawler skipping logout-like endpoints.

Many apps (DVWA included) destroy the session server-side on a GET to
a logout endpoint. Since every scan request reuses the same session
cookie, following that link mid-crawl silently de-authenticates every
request for the rest of the crawl AND the entire scanning phase that
follows - manifesting as "almost nothing found" on a site that
actually has plenty of (authenticated-only) vulnerabilities.
"""

from unittest.mock import patch

from app.core.scanner.crawler import URLCrawler


class FakeResponse:
    def __init__(self, text: str, status_code: int = 200):
        self.text = text
        self.content = text.encode("utf-8")
        self.status_code = status_code


HOMEPAGE = """
<html><body>
<a href="/vulnerabilities/sqli/">SQL Injection</a>
<a href="/logout.php">Logout</a>
</body></html>
"""

SQLI_PAGE = """
<html><body>
<form method="GET"><input type="text" name="id"><input type="submit" value="Submit"></form>
</body></html>
"""


def test_crawler_never_requests_logout_endpoint():
    requested_urls = []

    def fake_get(url, headers=None, cookies=None, timeout=None, allow_redirects=None, verify=None):
        requested_urls.append(url)
        if url.endswith("/logout.php"):
            # If the crawler actually requested this, the bug has regressed.
            raise AssertionError("Crawler must never request a logout-like endpoint")
        if url.endswith("/vulnerabilities/sqli/"):
            return FakeResponse(SQLI_PAGE)
        return FakeResponse(HOMEPAGE)

    crawler = URLCrawler({"cookies": {"PHPSESSID": "abc"}, "max_urls": 50})

    with patch("app.core.scanner.crawler.requests.get", side_effect=fake_get):
        discovered = crawler.crawl("http://example.local/")

    assert not any("logout" in u.lower() for u in requested_urls)
    assert not any("logout" in u.lower() for u in discovered)
    assert any("sqli" in u for u in discovered)


def test_crawler_skips_logout_style_variants():
    """Covers common spellings, not just DVWA's exact 'logout.php'."""
    crawler = URLCrawler({})
    for path in ["/logout.php", "/sign-out", "/log_off", "/user/signout", "/Logout"]:
        assert crawler._LOGOUT_PATTERN.search(path), f"expected '{path}' to match the logout pattern"

    for path in ["/login.php", "/vulnerabilities/sqli/", "/logs/output.txt"]:
        assert not crawler._LOGOUT_PATTERN.search(path), f"expected '{path}' NOT to match the logout pattern"
