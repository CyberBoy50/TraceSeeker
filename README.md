# TraceSeeker

**A username investigator with public profile enrichment — pure Python 3.12, stdlib only, no dependencies.**

TraceSeeker checks whether a username exists across a curated list of major sites, then — where a public profile page exposes it **without any login** — enriches the result with the display name, bio, follower/following counts, and avatar URL. Reports come as text, JSON, and CSV. The site list lives in its own file (`sites.json`) so it can be updated without touching code.

## Upgrade of

**sherlock by the Sherlock Project — https://github.com/sherlock-project/sherlock** (MIT, 114,583 stars, v0.16.0, created 2018). Sherlock is the classic OSINT username hunter: it searches a username across 400+ social networks and reports where accounts exist (CSV/XLSX/JSON output, proxy support, site filtering).

## How TraceSeeker improves on sherlock

| Area | sherlock (original) | TraceSeeker (this tool) |
|---|---|---|
| Existence check | 400+ sites, status/message/redirect detection | Curated major-site list (20 sites) with the same three detection methods |
| Profile enrichment | None — existence only | Public profile data where the page exposes it without login: display name, bio, followers/following, avatar URL (generic Open Graph meta tags + per-site regexes) |
| Breach / email correlation | None | Hooks for an optional **user-supplied local** breach-format file (`username:email` per line), correlated locally. **No paid breach API is queried and no key is needed — ever.** |
| Site list | Large built-in `data.json`, goes stale | `sites.json` in its own file — add, remove, or fix a site without code changes |
| Dependencies | `requests` and more (pip install) | **Stdlib only** (`urllib`) — runs anywhere Python 3.12 runs |
| Request behaviour | Concurrent, fast | Sequential with a small delay (default 0.5s) between sites — does not hammer sites |
| Output | TXT/CSV/XLSX/JSON | Text + JSON + CSV, all carrying the disclaimer |

## Install

No dependencies. Python 3.12+ only:

```bash
git clone https://github.com/CyberBoy50/TraceSeeker.git
cd TraceSeeker
python --version   # 3.12+
```

## Usage

```bash
# Check one username across all sites
python traceseeker.py torvalds

# Limit to specific sites
python traceseeker.py torvalds --site GitHub --site GitLab --site Reddit

# JSON + CSV reports
python traceseeker.py torvalds --json report.json --csv report.csv

# Show NOT FOUND sites too (default shows found/unknown only)
python traceseeker.py torvalds --print-all

# Slower, gentler requests
python traceseeker.py torvalds --delay 1.0 --timeout 15

# Skip enrichment (existence only, like sherlock)
python traceseeker.py torvalds --no-enrich

# Correlate against a local breach-format file (username:email per line)
# The file is read locally only — no breach service is queried.
python traceseeker.py torvalds --breach-file breaches.txt

# Multiple usernames (JSON/CSV get one file per username)
python traceseeker.py torvalds octocat --json report.json
```

Example output (live run, 2026-11-27):

```
[+] GitLab: EXIST — https://gitlab.com/torvalds
    display_name: torvalds · GitLab
[?] GitHub: UNKNOWN — https://github.com/torvalds
    Note: Network error (site unreachable or blocked).
```

Statuses: `EXIST`, `NOT FOUND`, `UNKNOWN` (site blocked the request with 403/429, network error, or an unexpected HTTP status — TraceSeeker never guesses).

## Updating the site list

Edit `sites.json`. Each entry:

```json
{
  "name": "GitHub",
  "url": "https://github.com/{username}",
  "method": "status_code",
  "enrich": {"followers": "([\\d,]+)\\s+followers"}
}
```

- `method`: `status_code` (200 = exists, 404 = not found), `message` (a `not_found_message` in the body means NOT FOUND — for sites that return 200 for missing users), or `response_url` (redirect away from the profile URL means NOT FOUND).
- `enrich`: optional regexes (first capture group) run on the public profile page. Generic Open Graph tags (`og:title`, `og:description`, `og:image`) are always tried first.
- `note`: a human-readable caveat shown in the code comments (e.g. a site that usually blocks automated requests).

## Breach-file format

Plain text, one entry per line, `#` lines ignored:

```
torvalds:linus@example.com
octocat:octo@example.com
someone@example.com
```

Matches are by username (case-insensitive) or by email local-part. The file never leaves your machine.

## Tests

Stdlib `unittest` only — no extra packages. Network calls are mocked; the suite never hits real sites:

```bash
python -m unittest test_traceseeker -v
# Ran 35 tests — OK (skipped=1)
```

The 1 skipped test is a live smoke test (GitHub `torvalds` exists) that only runs with `TRACESEEKER_LIVE=1`:

```bash
TRACESEEKER_LIVE=1 python -m unittest test_traceseeker.TestLiveSmoke -v
```

Coverage: username validation, site-list loading, all three detection methods, 403/429/network-error → UNKNOWN, Open Graph + site-specific enrichment, enrichment disabled / not-found cases, sequential delay, site filtering, local breach-file load + correlation, text/JSON/CSV output, CLI end-to-end, disclaimer banner.

## Project layout

```
traceseeker.py       CLI: site checking, enrichment, breach correlation, reporting
sites.json           Curated, updateable site list (20 sites)
test_traceseeker.py  35-test unittest suite (mocked network + opt-in live smoke)
README.md            this file
LICENSE              MIT
.gitignore
```

## Remaining limits (honest)

- **Curated list, not 400+ sites.** 20 major sites vs sherlock's 400+. Adding sites is easy (`sites.json`), but coverage is narrower by design.
- **Bot protection is the real limit.** X, Instagram, LinkedIn, and Facebook usually return 403/429 to unauthenticated automated requests, so those results are honestly `UNKNOWN` rather than guessed. No login bypass is attempted — ever.
- **Enrichment is best-effort.** It reads only what a public page exposes; many sites show little or nothing without JavaScript or login. Follower counts come from page text/regexes and can break if a site changes its markup.
- **Detection is heuristic.** A site that returns 200 for every username, or changes its "not found" wording, can produce a false EXIST; a site that changes its error page can produce a false NOT FOUND. `UNKNOWN` is used whenever the signal is ambiguous.
- **Sequential and slow by design.** ~0.5s delay between sites keeps it polite; a full run over 20 sites takes ~10–20 seconds.
- **No proxy support** (sherlock has it), no XLSX output, no multi-username similarity search (`{?}` wildcards).
- **Breach correlation is local-file only.** No live breach API, no HaveIBeenPwned lookup — that is deliberate, not a missing feature: it needs no key and leaks nothing.
- **Live smoke test** depends on real network access to github.com; from this VM GitHub returned a network error on the live run, so the live result was honestly reported as UNKNOWN.

## License

MIT — see `LICENSE`. Original code by Jahanzaib Yousaf (CyberBoy50). sherlock is MIT © Sherlock Project, creator Siddharth Dushantha.

## Disclaimer

AUTHORIZED USE ONLY — only investigate usernames and accounts you own or have written permission to investigate. The operator alone is responsible.

This tool was built for ethical, authorized security testing only. You are using it on your own responsibility. The authors are not responsible for how you use it, or for anything that happens because of your use. Only investigate usernames and accounts you own or have explicit written permission to investigate — investigating anyone else's accounts without permission may be illegal (for example, PECA 2016 in Pakistan). No login bypass, no scraping behind auth, no private data.
