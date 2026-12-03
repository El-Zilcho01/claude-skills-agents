# Threat Intelligence Dashboard

Supporting scripts for the `news-agent` — aggregates cybersecurity **news +
authoritative vulnerability feeds** and renders a SOC-style intelligence
dashboard:
severity-prioritized breaking news, active-threat grouping, CISA KEV / NVD / MSRC
vulnerability intelligence, threat-actor and malware tables, IOC extraction, MITRE
ATT&CK mapping, trend analysis, and prioritized recommendations.

**Narrative sources:** BleepingComputer, The Hacker News, Krebs on Security, Dark
Reading, SecurityWeek, CISA Alerts & Advisories, CERT/CC, Google Project Zero,
Google Threat Intelligence / TAG, Cisco Talos, Unit 42 (Palo Alto), Rapid7, SANS
Internet Storm Center.

**Authoritative structured feeds (rendered verbatim):** CISA Known Exploited
Vulnerabilities (KEV) catalog, NIST National Vulnerability Database (NVD),
Microsoft Security Response Center (MSRC) Security Update Guide.

## How it works

```
feeds.json    ─► fetch_news.py  ─► data/raw_articles.json ─┐
                                                           ├─► [Claude analysis + KEV cross-ref] ─► data/analysis.json ─┐
fetch_vulns.py ─────────────────► data/raw_vulns.json  ────┘        (verbatim vuln feeds) ─────────────────────────────┴─► render_dashboard.py ─► data/dashboard.html
```

- **`fetch_news.py`** — dependency-free (Python stdlib only) RSS 2.0 / Atom
  fetcher. Per-feed timeout + retries, cross-source de-duplication, timestamp
  normalization, and regex extraction of candidate CVEs/IOCs. Resilient: one dead
  feed never aborts the run, and an optional HTML fallback kicks in if a feed is
  unreachable.
- **`fetch_vulns.py`** — dependency-free fetcher for the *structured* feeds: the
  CISA KEV catalog (recent additions + the full CVE-ID set used for
  cross-referencing), NVD recent-window High/Critical CVEs (with CVSS), and the
  MSRC Update Guide. Writes `data/raw_vulns.json`, rendered verbatim.
- **Claude** reads both raw JSONs and produces `data/analysis.json` (severity,
  summaries, categorization, MITRE, trends, recommendations) per
  `ANALYSIS_SCHEMA.md`, cross-referencing news CVEs against the KEV catalog.
- **`render_dashboard.py`** — turns the analysis + structured feeds into a single
  self-contained `dashboard.html` (inline CSS/JS, no external requests, dark SOC
  theme, responsive, expandable sections).

## Usage

Ask Claude for a "threat intel dashboard" / "cyber news briefing" / "KEV
briefing" / "SOC morning brief" — this dispatches to the `news-agent`
(`~/.claude/agents/news-agent.md`), which runs the whole pipeline below and
opens/serves the dashboard.

Manual run:
```bash
cd ~/.claude/agents/news-agent
python3 fetch_news.py                        # -> data/raw_articles.json
python3 fetch_vulns.py                        # -> data/raw_vulns.json (KEV/NVD/MSRC)
# ...produce data/analysis.json (see ANALYSIS_SCHEMA.md)...
python3 render_dashboard.py --open           # -> data/dashboard.html
```

`fetch_vulns.py` tunables: `--kev-window-days 30 --nvd-window-days 3
--nvd-min-cvss 7.0 --msrc-max 40`. Set `$NVD_API_KEY` for a higher NVD rate limit
(optional for the default short window).

**Audit feed health without building anything:**
```bash
python3 fetch_news.py --health     # per-feed status/redirect/parse/item-count; exits non-zero if any feed is broken
```
Reports each feed as `ok` / `redirect` (with the canonical URL to switch to) /
`EMPTY` / `NOT-A-FEED` / `ERROR` / `disabled`. Does not fetch articles or rewrite
any data file — safe to run any time or from a scheduled monitor.

`render_dashboard.py` can also run directly on `data/raw_articles.json` for a
quick, analysis-free Breaking-News-only preview:
```bash
python3 render_dashboard.py --input data/raw_articles.json
```

## Adding / changing sources (no code changes)

Edit **`feeds.json`**:
```json
{
  "name": "CISA Alerts",
  "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
  "enabled": true,
  "html_fallback": "https://www.cisa.gov/news-events/cybersecurity-advisories"
}
```
- `name` (required) — shown as the source label / pill.
- `url` (required) — RSS 2.0 or Atom feed; format is auto-detected.
- `enabled` (optional, default `true`) — set `false` to mute without deleting.
- `html_fallback` (optional) — an article-index URL scraped only if the feed
  fails, so the section is never totally empty.

Tunables live under `feeds.json > settings`: `max_per_feed`, `timeout_seconds`,
`retries`, `user_agent`, `dedupe_title_jaccard` (title-similarity threshold for
merging cross-source duplicates; raise toward 1.0 to merge less aggressively).

> Comment markers (objects with no `url`, e.g. `{"_group": "..."}`) are allowed in
> the `feeds` array and skipped by the fetcher.

**Structured CVE feeds (CISA KEV, NVD, MSRC)** are *not* in `feeds.json` — they are
JSON/machine feeds handled by `fetch_vulns.py` and rendered verbatim. Tune them via
its CLI flags (see Usage), not by editing config.

## Files
| File | Purpose |
|------|---------|
| `../news-agent.md` | Agent definition — orchestration instructions the news-agent follows |
| `ANALYSIS_SCHEMA.md` | The `analysis.json` contract used by the renderer |
| `feeds.json` | Configurable **narrative** feed sources + settings |
| `fetch_news.py` | RSS/Atom fetch, dedup, IOC/CVE extraction |
| `fetch_vulns.py` | **Structured** CISA KEV / NVD / MSRC fetch → verbatim vuln tables |
| `render_dashboard.py` | Analysis JSON + vuln JSON → self-contained HTML dashboard |
| `data/` | Generated artifacts (`raw_articles.json`, `raw_vulns.json`, `analysis.json`, `dashboard.html`) |

## Resilience notes
- No third-party Python packages — runs anywhere with `python3`.
- Every feed is fetched independently; failures are recorded in the `sources[]`
  health block and surfaced on the dashboard as status badges.
- The renderer is defensive: missing/empty sections render clean placeholders, so
  a partial analysis still produces a valid dashboard.
- IOCs are **candidates** — the analysis step curates them and the dashboard
  footer reminds operators to validate before blocking.

## Extending
- New section? Add a `render_*` function in `render_dashboard.py`, a `section(...)`
  call in `build_html`, and document the field in `ANALYSIS_SCHEMA.md`.
- New feed format? `parse_feed` already handles RSS 2.0 + Atom; extend it there.
