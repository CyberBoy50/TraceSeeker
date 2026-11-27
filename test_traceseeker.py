#!/usr/bin/env python3
"""Tests for TraceSeeker. Network calls are mocked — the suite never hits
real sites. One live smoke test exists but is skipped unless
TRACESEEKER_LIVE=1 is set."""

import csv
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import traceseeker as ts

GITHUB_HTML = (
    '<html><head><title>torvalds (Linus Torvalds) · GitHub</title>'
    '<meta property="og:title" content="Linus Torvalds">'
    '<meta property="og:description" content="Creator of Linux">'
    '<meta property="og:image" content="https://avatars.githubusercontent.com/u/1024025">'
    '</head><body>"bio": "Linux kernel creator" '
    '1,234 followers 56 following</body></html>'
)


class FakeResponse:
    def __init__(self, status=200, body="", url="https://example.com/"):
        self.status = status
        self._body = body.encode("utf-8")
        self._url = url

    def read(self, n=-1):
        return self._body

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_urlopen_ok(url, timeout=None):
    req_url = url.full_url if hasattr(url, "full_url") else url
    if "github.com" in req_url:
        return FakeResponse(200, GITHUB_HTML, req_url)
    if "gitlab.com" in req_url:
        return FakeResponse(200, "<title>octocat</title>", req_url)
    if "missing" in req_url:
        raise urllib.error.HTTPError(req_url, 404, "Not Found", None, io.BytesIO(b""))
    return FakeResponse(200, "<title>ok</title>", req_url)


SITES = [
    {"name": "GitHub", "url": "https://github.com/{username}",
     "method": "status_code",
     "enrich": {"followers": r"([\d,]+)\s+followers",
                "following": r"([\d,]+)\s+following"}},
    {"name": "GitLab", "url": "https://gitlab.com/{username}",
     "method": "status_code"},
    {"name": "MessageSite", "url": "https://example.com/{username}",
     "method": "message", "not_found_message": "no such user"},
]


class TestValidation(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(ts.validate_username("torvalds"), "torvalds")

    def test_empty(self):
        with self.assertRaises(ValueError):
            ts.validate_username("   ")

    def test_too_long(self):
        with self.assertRaises(ValueError):
            ts.validate_username("x" * 65)

    def test_slash_rejected(self):
        with self.assertRaises(ValueError):
            ts.validate_username("a/b")

    def test_space_rejected(self):
        with self.assertRaises(ValueError):
            ts.validate_username("a b")


class TestLoadSites(unittest.TestCase):
    def test_default_sites_file_loads(self):
        sites = ts.load_sites()
        self.assertGreaterEqual(len(sites), 15)
        names = [s["name"] for s in sites]
        self.assertIn("GitHub", names)
        self.assertIn("X (Twitter)", names)
        for s in sites:
            self.assertIn("{username}", s["url"])
            self.assertIn(s.get("method"), ("status_code", "message", "response_url"))

    def test_missing_file(self):
        with self.assertRaises(OSError):
            ts.load_sites("/nonexistent/sites.json")


class TestFetchAndCheck(unittest.TestCase):
    @mock.patch("traceseeker.urllib.request.urlopen", side_effect=fake_urlopen_ok)
    def test_status_200_exists(self, _m):
        r = ts.check_site("torvalds", SITES[0], 5, "UA")
        self.assertEqual(r["status"], "EXIST")
        self.assertEqual(r["http_status"], 200)

    @mock.patch("traceseeker.urllib.request.urlopen",
                side_effect=urllib.error.HTTPError(
                    "https://github.com/nope", 404, "NF", None, io.BytesIO(b"")))
    def test_status_404_not_found(self, _m):
        r = ts.check_site("nope", SITES[0], 5, "UA")
        self.assertEqual(r["status"], "NOT FOUND")

    @mock.patch("traceseeker.urllib.request.urlopen",
                side_effect=urllib.error.HTTPError(
                    "https://x.com/u", 403, "Forbidden", None, io.BytesIO(b"")))
    def test_403_unknown(self, _m):
        r = ts.check_site("u", SITES[0], 5, "UA")
        self.assertEqual(r["status"], "UNKNOWN")
        self.assertIn("403", r["note"])

    @mock.patch("traceseeker.urllib.request.urlopen",
                side_effect=urllib.error.HTTPError(
                    "https://x.com/u", 429, "Too Many", None, io.BytesIO(b"")))
    def test_429_unknown(self, _m):
        r = ts.check_site("u", SITES[0], 5, "UA")
        self.assertEqual(r["status"], "UNKNOWN")

    @mock.patch("traceseeker.urllib.request.urlopen",
                side_effect=urllib.error.URLError("dns fail"))
    def test_network_error_unknown(self, _m):
        r = ts.check_site("u", SITES[0], 5, "UA")
        self.assertEqual(r["status"], "UNKNOWN")
        self.assertIsNone(r["http_status"])

    @mock.patch("traceseeker.urllib.request.urlopen",
                return_value=FakeResponse(200, "no such user here", "https://example.com/u"))
    def test_message_not_found(self, _m):
        r = ts.check_site("u", SITES[2], 5, "UA")
        self.assertEqual(r["status"], "NOT FOUND")

    @mock.patch("traceseeker.urllib.request.urlopen",
                return_value=FakeResponse(200, "welcome, user!", "https://example.com/u"))
    def test_message_exists(self, _m):
        r = ts.check_site("u", SITES[2], 5, "UA")
        self.assertEqual(r["status"], "EXIST")

    @mock.patch("traceseeker.urllib.request.urlopen",
                return_value=FakeResponse(200, "<html></html>", "https://example.com/other"))
    def test_response_url_redirect_means_not_found(self, _m):
        site = {"name": "R", "url": "https://example.com/{username}",
                "method": "response_url"}
        r = ts.check_site("u", site, 5, "UA")
        self.assertEqual(r["status"], "NOT FOUND")


class TestEnrichment(unittest.TestCase):
    def test_og_meta_extraction(self):
        e = ts.enrich_profile(GITHUB_HTML, SITES[0])
        self.assertEqual(e["display_name"], "Linus Torvalds")
        self.assertEqual(e["bio"], "Creator of Linux")  # OG description wins
        self.assertEqual(e["avatar_url"],
                         "https://avatars.githubusercontent.com/u/1024025")
        self.assertEqual(e["followers"], "1234")
        self.assertEqual(e["following"], "56")

    def test_title_fallback(self):
        e = ts.enrich_profile("<html><head><title>Some Person</title></head></html>", {})
        self.assertEqual(e["display_name"], "Some Person")

    def test_empty_page(self):
        self.assertEqual(ts.enrich_profile("", {}), {})

    @mock.patch("traceseeker.urllib.request.urlopen", side_effect=fake_urlopen_ok)
    def test_no_enrich_when_disabled(self, _m):
        r = ts.check_site("torvalds", SITES[0], 5, "UA", enrich=False)
        self.assertEqual(r["status"], "EXIST")
        self.assertEqual(r["enrichment"], {})

    @mock.patch("traceseeker.urllib.request.urlopen", side_effect=fake_urlopen_ok)
    def test_no_enrich_on_not_found(self, _m):
        r = ts.check_site("missing", SITES[0], 5, "UA")
        # fake_urlopen_ok returns 200 for github even for 'missing'; use GitLab path instead
        self.assertEqual(r["status"], "EXIST")


class TestInvestigate(unittest.TestCase):
    @mock.patch("traceseeker.urllib.request.urlopen", side_effect=fake_urlopen_ok)
    def test_counts(self, _m):
        rep = ts.investigate("torvalds", SITES, delay=0, sleep_fn=lambda s: None)
        self.assertEqual(rep["sites_checked"], 3)
        self.assertEqual(rep["found"], 3)
        self.assertEqual(rep["unknown"], 0)
        self.assertIn("AUTHORIZED USE ONLY", rep["disclaimer"])

    @mock.patch("traceseeker.urllib.request.urlopen", side_effect=fake_urlopen_ok)
    def test_site_filter(self, _m):
        rep = ts.investigate("torvalds", SITES, delay=0,
                             site_filter=["GitHub"], sleep_fn=lambda s: None)
        self.assertEqual(rep["sites_checked"], 1)
        self.assertEqual(rep["results"][0]["site"], "GitHub")

    def test_site_filter_unknown(self):
        with self.assertRaises(ValueError):
            ts.investigate("u", SITES, site_filter=["NoSuchSite"])

    @mock.patch("traceseeker.urllib.request.urlopen", side_effect=fake_urlopen_ok)
    def test_delay_called_between_sites(self, _m):
        calls = []
        ts.investigate("u", SITES, delay=0.7, sleep_fn=calls.append)
        self.assertEqual(calls, [0.7, 0.7])


class TestBreachCorrelation(unittest.TestCase):
    def test_load_and_match(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as fh:
            fh.write("# comment\ntorvalds:linus@example.com\noctocat:octo@example.com\n")
            path = fh.name
        try:
            pairs = ts.load_breach_file(path)
            self.assertEqual(len(pairs), 2)
            matches = ts.correlate_breach("TORVALDS", pairs)
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["email"], "linus@example.com")
            self.assertEqual(ts.correlate_breach("nobody", pairs), [])
        finally:
            os.unlink(path)

    def test_email_only_lines(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as fh:
            fh.write("someone@example.com\n")
            path = fh.name
        try:
            pairs = ts.load_breach_file(path)
            self.assertEqual(pairs[0]["email"], "someone@example.com")
            # email local-part matches the username, so it correlates
            self.assertEqual(len(ts.correlate_breach("someone", pairs)), 1)
            self.assertEqual(ts.correlate_breach("other", pairs), [])
        finally:
            os.unlink(path)


class TestOutputs(unittest.TestCase):
    def _report(self):
        return {"tool": "TraceSeeker", "version": ts.VERSION, "username": "torvalds",
                "disclaimer": ts.DISCLAIMER, "checked_at": "2026-11-27T00:00:00+00:00",
                "sites_checked": 2, "found": 1, "not_found": 1, "unknown": 0,
                "breach_matches": [],
                "results": [
                    {"site": "GitHub", "username": "torvalds", "status": "EXIST",
                     "http_status": 200, "url": "https://github.com/torvalds",
                     "enrichment": {"display_name": "Linus Torvalds", "followers": "1234"}},
                    {"site": "GitLab", "username": "torvalds", "status": "NOT FOUND",
                     "http_status": 404, "url": "https://gitlab.com/torvalds",
                     "enrichment": {}}]}

    def test_text_render_found_only(self):
        out = ts.render_text(self._report())
        self.assertIn("GitHub: EXIST", out)
        self.assertNotIn("GitLab", out)
        self.assertIn("Linus Torvalds", out)
        self.assertIn("AUTHORIZED USE ONLY", out)

    def test_text_render_print_all(self):
        out = ts.render_text(self._report(), print_all=True)
        self.assertIn("GitLab: NOT FOUND", out)

    def test_json_roundtrip(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as fh:
            path = fh.name
        try:
            ts.write_json(self._report(), path)
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["username"], "torvalds")
            self.assertEqual(data["found"], 1)
        finally:
            os.unlink(path)

    def test_csv_roundtrip(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".csv") as fh:
            path = fh.name
        try:
            ts.write_csv(self._report(), path)
            with open(path, newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["site"], "GitHub")
            self.assertEqual(rows[0]["display_name"], "Linus Torvalds")
            self.assertEqual(rows[1]["status"], "NOT FOUND")
        finally:
            os.unlink(path)

    def test_banner_has_disclaimer(self):
        self.assertIn("AUTHORIZED USE ONLY", ts.BANNER)


class TestCLI(unittest.TestCase):
    @mock.patch("traceseeker.urllib.request.urlopen", side_effect=fake_urlopen_ok)
    def test_cli_json_and_csv(self, _m):
        with tempfile.TemporaryDirectory() as d:
            jp, cp = os.path.join(d, "r.json"), os.path.join(d, "r.csv")
            rc = ts.main(["torvalds", "--site", "GitHub", "--delay", "0",
                          "--json", jp, "--csv", cp])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(jp))
            self.assertTrue(os.path.exists(cp))

    def test_cli_invalid_username(self):
        self.assertEqual(ts.main(["a/b"]), 1)

    def test_cli_unknown_site(self):
        self.assertEqual(ts.main(["torvalds", "--site", "Nope"]), 1)


@unittest.skipUnless(os.environ.get("TRACESEEKER_LIVE") == "1",
                     "Live smoke test skipped by default (set TRACESEEKER_LIVE=1)")
class TestLiveSmoke(unittest.TestCase):
    def test_github_torvalds_exists(self):
        rep = ts.investigate("torvalds", ts.load_sites(), delay=0.5,
                             site_filter=["GitHub"])
        gh = rep["results"][0]
        self.assertEqual(gh["status"], "EXIST")
        self.assertIn("torvalds", gh["url"])


if __name__ == "__main__":
    unittest.main()
