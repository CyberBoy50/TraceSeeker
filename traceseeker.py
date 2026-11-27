#!/usr/bin/env python3
"""
TraceSeeker v1.0.0 — username investigator with profile enrichment.

An upgrade of sherlock by the Sherlock Project
(https://github.com/sherlock-project/sherlock, MIT, 114,583 stars, v0.16.0):
sherlock checks whether a username exists across 400+ social networks and
reports existence only. TraceSeeker keeps the existence check, adds public
profile enrichment (display name, bio, follower/following counts, avatar URL
— only from public pages, never behind a login), local breach-file
correlation hooks (no breach service is ever queried), and JSON + CSV +
text reports, with the site list in its own updateable file (sites.json).

Pure Python 3.12, stdlib only (urllib). Sequential requests with a small
delay between sites so no site is hammered.

AUTHORIZED USE ONLY — only investigate usernames and accounts you own or
have written permission to investigate. The operator alone is responsible.

Usage:
    python traceseeker.py torvalds
    python traceseeker.py torvalds octocat --site GitHub --site GitLab
    python traceseeker.py torvalds --json report.json --csv report.csv
    python traceseeker.py torvalds --breach-file breaches.txt
    python traceseeker.py torvalds --delay 1.0 --timeout 15 --print-all
"""

from __future__ import annotations

import argparse
import csv
import html as html_lib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
DEFAULT_USER_AGENT = (
    "TraceSeeker/1.0.0 (OSINT username investigator; "
    "authorized use only; +https://github.com/CyberBoy50/TraceSeeker)"
)
DISCLAIMER = (
    "AUTHORIZED USE ONLY — only investigate usernames and accounts you own "
    "or have written permission to investigate. The operator alone is "
    "responsible."
)

BANNER = f"""TraceSeeker v{VERSION} — username investigator (upgrade of sherlock)
{DISCLAIMER}"""

# Generic Open Graph / meta enrichment, applied to every profile page
# before any site-specific regexes. Only public page content, no login.
OG_PATTERNS = {
    "display_name": r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)["\']',
    "bio": r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\']([^"\']+)["\']',
    "avatar_url": r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']',
}
TITLE_PATTERN = r"<title>([^<]{1,200})</title>"


def load_sites(path: str | None = None) -> list[dict]:
    """Load the site list from sites.json (next to this script by default)."""
    if path is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sites.json")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    sites = data.get("sites", [])
    if not isinstance(sites, list) or not sites:
        raise ValueError(f"No sites found in {path}")
    return sites


def validate_username(username: str) -> str:
    """Reject empty, over-long or path-like usernames before any request."""
    username = username.strip()
    if not username:
        raise ValueError("Username must not be empty.")
    if len(username) > 64:
        raise ValueError("Username is too long (max 64 characters).")
    if re.search(r"[\s/\\?#@]", username):
        raise ValueError(
            f"Invalid username {username!r}: no spaces, slashes, '?', '#' or '@'."
        )
    return username


def fetch(url: str, timeout: float, user_agent: str) -> tuple[int | None, str, str]:
    """One GET. Returns (status, final_url, body_text). status None on error."""
    req = urllib.request.Request(
        url, headers={"User-Agent": user_agent, "Accept-Language": "en-US,en;q=0.9"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(200_000).decode("utf-8", errors="replace")
            return resp.status, resp.geturl(), body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(200_000).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return exc.code, exc.geturl() or url, body
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, url, f"ERROR: {exc}"


def enrich_profile(body: str, site: dict) -> dict:
    """Extract public profile fields from a fetched profile page.

    Generic Open Graph meta tags first, then any site-specific regexes from
    sites.json (site-specific wins). Everything here is public page content.
    """
    enriched: dict[str, str] = {}
    for field, pattern in OG_PATTERNS.items():
        m = re.search(pattern, body, re.IGNORECASE)
        if m:
            enriched[field] = html_lib.unescape(m.group(1)).strip()
    for field, pattern in (site.get("enrich") or {}).items():
        try:
            m = re.search(pattern, body)
        except re.error:
            continue
        if m:
            enriched[field] = html_lib.unescape(m.group(1)).strip()
    # Fall back to the page <title> as a display-name hint if nothing else.
    if "display_name" not in enriched:
        m = re.search(TITLE_PATTERN, body, re.IGNORECASE)
        if m:
            enriched["display_name"] = html_lib.unescape(m.group(1)).strip()
    # Normalise follower/following counts: strip commas, keep digits only.
    for field in ("followers", "following"):
        if field in enriched:
            enriched[field] = re.sub(r"[^\d]", "", enriched[field])
    return enriched


def check_site(username: str, site: dict, timeout: float, user_agent: str,
               enrich: bool = True) -> dict:
    """Check one site. Returns a result dict with status EXIST / NOT FOUND /
    UNKNOWN and any public enrichment."""
    url = site["url"].replace("{username}", urllib.parse.quote(username))
    status, final_url, body = fetch(url, timeout, user_agent)
    result: dict = {
        "site": site["name"], "username": username, "url": url,
        "status": "UNKNOWN", "http_status": status, "enrichment": {},
    }
    if status is None:
        result["note"] = "Network error (site unreachable or blocked)."
        return result
    if status in (403, 429):
        result["note"] = (
            f"HTTP {status}: site blocked the automated request "
            "(rate limit / bot protection). Cannot confirm."
        )
        return result
    method = site.get("method", "status_code")
    if method == "status_code":
        if status == 200:
            result["status"] = "EXIST"
        elif status == 404:
            result["status"] = "NOT FOUND"
        else:
            result["note"] = f"Unexpected HTTP {status}; cannot confirm."
    elif method == "message":
        marker = site.get("not_found_message", "")
        if status == 404 or (marker and marker in body):
            result["status"] = "NOT FOUND"
        elif status == 200:
            result["status"] = "EXIST"
        else:
            result["note"] = f"Unexpected HTTP {status}; cannot confirm."
    elif method == "response_url":
        result["status"] = (
            "EXIST" if final_url.rstrip("/") == url.rstrip("/") else "NOT FOUND"
        )
    if result["status"] == "EXIST" and enrich:
        result["enrichment"] = enrich_profile(body, site)
    return result


def load_breach_file(path: str) -> list[dict]:
    """Load a local breach-format file. Lines: 'username:email' or 'email'.

    The file is read locally only. No breach service is queried, no key
    is needed, nothing leaves the machine."""
    pairs: list[dict] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                user, email = line.split(":", 1)
                pairs.append({"username": user.strip(), "email": email.strip()})
            elif "@" in line:
                pairs.append({"username": "", "email": line})
    return pairs


def correlate_breach(username: str, pairs: list[dict]) -> list[dict]:
    """Match the username (case-insensitive) against local breach pairs."""
    target = username.lower()
    return [
        p for p in pairs
        if p.get("username", "").lower() == target
        or (p.get("email") and p["email"].lower().startswith(target + "@"))
    ]


def investigate(username: str, sites: list[dict], timeout: float = 10.0,
                delay: float = 0.5, user_agent: str = DEFAULT_USER_AGENT,
                enrich: bool = True, site_filter: list[str] | None = None,
                sleep_fn=time.sleep) -> dict:
    """Check a username across the (filtered) site list, sequentially."""
    username = validate_username(username)
    chosen = sites
    if site_filter:
        wanted = {s.lower() for s in site_filter}
        chosen = [s for s in sites if s["name"].lower() in wanted]
        missing = wanted - {s["name"].lower() for s in chosen}
        if missing:
            raise ValueError(f"Unknown site(s): {', '.join(sorted(missing))}")
    results = []
    for i, site in enumerate(chosen):
        if i > 0 and delay > 0:
            sleep_fn(delay)
        results.append(check_site(username, site, timeout, user_agent, enrich))
    found = sum(1 for r in results if r["status"] == "EXIST")
    return {
        "tool": "TraceSeeker", "version": VERSION, "username": username,
        "disclaimer": DISCLAIMER,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "sites_checked": len(results), "found": found,
        "not_found": sum(1 for r in results if r["status"] == "NOT FOUND"),
        "unknown": sum(1 for r in results if r["status"] == "UNKNOWN"),
        "results": results, "breach_matches": [],
    }


def render_text(report: dict, print_all: bool = False) -> str:
    lines = [BANNER, "", f"Username: {report['username']}",
             f"Checked:  {report['sites_checked']} sites | "
             f"Found: {report['found']} | Not found: {report['not_found']} | "
             f"Unknown: {report['unknown']}", ""]
    for r in report["results"]:
        if r["status"] == "NOT FOUND" and not print_all:
            continue
        mark = {"EXIST": "[+]", "NOT FOUND": "[-]", "UNKNOWN": "[?]"}[r["status"]]
        lines.append(f"{mark} {r['site']}: {r['status']} — {r['url']}")
        if r.get("note"):
            lines.append(f"    Note: {r['note']}")
        for key, val in r.get("enrichment", {}).items():
            if val:
                lines.append(f"    {key}: {val}")
    if report.get("breach_matches"):
        lines.append("")
        lines.append(f"Breach-file matches (local file only): "
                     f"{len(report['breach_matches'])}")
        for m in report["breach_matches"]:
            lines.append(f"    {m.get('username') or '(no username)'} : "
                         f"{m.get('email')}")
    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines)


def write_json(report: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)


def write_csv(report: dict, path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["username", "site", "status", "http_status", "url",
                         "display_name", "bio", "followers", "following",
                         "avatar_url", "note"])
        for r in report["results"]:
            e = r.get("enrichment", {})
            writer.writerow([r["username"], r["site"], r["status"],
                             r.get("http_status") or "", r["url"],
                             e.get("display_name", ""), e.get("bio", ""),
                             e.get("followers", ""), e.get("following", ""),
                             e.get("avatar_url", ""), r.get("note", "")])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="traceseeker",
        description="TraceSeeker — username investigator with public profile "
                    "enrichment (upgrade of sherlock). " + DISCLAIMER)
    parser.add_argument("usernames", nargs="+", help="Username(s) to investigate")
    parser.add_argument("--site", action="append", dest="sites",
                        help="Limit to this site (repeatable)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="Seconds to wait per request (default 10)")
    parser.add_argument("--delay", type=float, default=0.5,
                        help="Seconds between requests (default 0.5)")
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT,
                        help="User-Agent header to send")
    parser.add_argument("--no-enrich", action="store_true",
                        help="Skip public profile enrichment")
    parser.add_argument("--print-all", action="store_true",
                        help="Show NOT FOUND sites too (default: found/unknown only)")
    parser.add_argument("--json", dest="json_out", help="Write JSON report here")
    parser.add_argument("--csv", dest="csv_out", help="Write CSV report here")
    parser.add_argument("--breach-file",
                        help="Local breach-format file (username:email per line) "
                             "to correlate locally. No breach service is queried.")
    parser.add_argument("--sites-file", help="Custom sites.json path")
    parser.add_argument("--version", action="version", version=f"TraceSeeker {VERSION}")
    args = parser.parse_args(argv)

    print(BANNER)
    print()
    try:
        sites = load_sites(args.sites_file)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error loading site list: {exc}", file=sys.stderr)
        return 1
    breach_pairs: list[dict] = []
    if args.breach_file:
        try:
            breach_pairs = load_breach_file(args.breach_file)
        except OSError as exc:
            print(f"Error reading breach file: {exc}", file=sys.stderr)
            return 1
        print(f"Breach file loaded locally: {len(breach_pairs)} entries "
              f"(no breach service queried).")
    exit_code = 0
    for username in args.usernames:
        try:
            report = investigate(username, sites, timeout=args.timeout,
                                 delay=args.delay, user_agent=args.user_agent,
                                 enrich=not args.no_enrich,
                                 site_filter=args.sites)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if breach_pairs:
            report["breach_matches"] = correlate_breach(username, breach_pairs)
        print(render_text(report, print_all=args.print_all))
        if args.json_out:
            path = args.json_out
            if len(args.usernames) > 1:
                base, ext = os.path.splitext(path)
                path = f"{base}_{username}{ext}"
            write_json(report, path)
            print(f"JSON report written: {path}")
        if args.csv_out:
            path = args.csv_out
            if len(args.usernames) > 1:
                base, ext = os.path.splitext(path)
                path = f"{base}_{username}{ext}"
            write_csv(report, path)
            print(f"CSV report written: {path}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
