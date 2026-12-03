#!/usr/bin/env python3
"""
fetch_vulns.py — Authoritative structured-vulnerability aggregator for the
Threat Intelligence Dashboard.

Companion to fetch_news.py. Where fetch_news.py handles *narrative* RSS/Atom
sources (news, advisories, vendor blogs), this script handles *structured CVE
feeds* that are machine records rather than articles, and that must be rendered
**verbatim** — you never want an LLM paraphrasing a KEV due-date or a CVSS score.

Sources
  * CISA KEV  — the full Known Exploited Vulnerabilities catalog (JSON). Provides
    recent additions plus the complete CVE-ID set for cross-referencing news CVEs.
  * NVD       — NIST National Vulnerability Database recent-window CVEs (REST 2.0
    JSON API), filtered to High/Critical (or KEV-listed) and enriched with CVSS.
  * MSRC      — Microsoft Security Response Center "Security Update Guide" RSS
    (per-CVE machine feed); recently added/revised Microsoft CVEs.

Design goals mirror fetch_news.py: ZERO third-party dependencies (stdlib only),
per-source try/except so one dead source never aborts the run, timeouts+retries.

Output: data/raw_vulns.json — consumed directly by render_dashboard.py (verbatim
tables) and read by the analysis layer for CVE cross-referencing.

Usage:
    python3 fetch_vulns.py [--output data/raw_vulns.json]
                           [--kev-window-days 30] [--nvd-window-days 3]
                           [--nvd-min-cvss 7.0] [--msrc-max 40] [--quiet]

NVD note: set $NVD_API_KEY for a higher rate limit (50 req/30s vs 5). A short
recent window fits in a single page, so a key is optional here.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MSRC_URL = "https://api.msrc.microsoft.com/update-guide/rss"

DEFAULT_UA = "Mozilla/5.0 (compatible; ThreatIntelDashboard/1.0; +SOC-intel-aggregator)"
RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def log(msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(msg, file=sys.stderr)


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ---------------------------------------------------------------------------
# Networking (same resilient pattern as fetch_news.py)
# ---------------------------------------------------------------------------
def http_get(url: str, timeout: int, retries: int, user_agent: str,
             headers: dict | None = None) -> bytes:
    ctx = ssl.create_default_context()
    last_err: Exception | None = None
    base_headers = {"User-Agent": user_agent, "Accept": "application/json, application/xml, text/xml, */*"}
    if headers:
        base_headers.update(headers)
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=base_headers)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.read()
        except (urllib.error.URLError, urllib.error.HTTPError, ssl.SSLError, TimeoutError, OSError) as e:
            last_err = e
            if attempt < retries:
                time.sleep(2.0 * (attempt + 1))  # NVD is rate-limited; back off generously
    raise last_err if last_err else RuntimeError("unknown fetch error")


def strip_html(text: str) -> str:
    if not text:
        return ""
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def normalize_date(raw: str | None) -> str | None:
    if not raw:
        return None
    raw = raw.strip()
    try:
        d = parsedate_to_datetime(raw)
        if d is not None:
            if d.tzinfo is None:
                d = d.replace(tzinfo=dt.timezone.utc)
            return d.astimezone(dt.timezone.utc).isoformat()
    except (TypeError, ValueError):
        pass
    try:
        d = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc).isoformat()
    except ValueError:
        return None


def _parse_date_only(raw: str | None) -> dt.datetime | None:
    """KEV uses bare YYYY-MM-DD strings."""
    if not raw:
        return None
    try:
        return dt.datetime.strptime(raw.strip()[:10], "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def nvd_detail_link(cve: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve.upper()}"


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------
def fetch_kev(window_days: int, timeout: int, retries: int, ua: str, quiet: bool) -> tuple[dict, dict]:
    log(f"[fetch] CISA KEV catalog <- {KEV_URL}", quiet)
    raw = http_get(KEV_URL, timeout, retries, ua)
    doc = json.loads(raw)
    vulns = doc.get("vulnerabilities", []) or []
    cutoff = now_utc() - dt.timedelta(days=window_days)

    all_ids: list[str] = []
    recent: list[dict] = []
    for v in vulns:
        cve = (v.get("cveID") or "").upper()
        if cve:
            all_ids.append(cve)
        added = _parse_date_only(v.get("dateAdded"))
        if added and added >= cutoff:
            recent.append({
                "cve": cve,
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "name": v.get("vulnerabilityName", ""),
                "date_added": v.get("dateAdded", ""),
                "due_date": v.get("dueDate", ""),
                "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                "short_description": v.get("shortDescription", ""),
                "required_action": v.get("requiredAction", ""),
                "cwes": v.get("cwes", []) or [],
                "link": nvd_detail_link(cve) if cve else "",
            })
    # newest first
    recent.sort(key=lambda r: r.get("date_added", ""), reverse=True)

    kev = {
        "catalog_version": doc.get("catalogVersion", ""),
        "date_released": doc.get("dateReleased", ""),
        "total_count": doc.get("count", len(vulns)),
        "window_days": window_days,
        "recent_count": len(recent),
        "recent_additions": recent,
        "all_cve_ids": sorted(set(all_ids)),
    }
    status = {"name": "CISA KEV", "url": KEV_URL, "status": "ok",
              "count": len(recent), "total": kev["total_count"], "error": None}
    return kev, status


# ---------------------------------------------------------------------------
# NVD (REST 2.0)
# ---------------------------------------------------------------------------
def _nvd_cvss(metrics: dict) -> dict:
    """Pick the best-available CVSS metric: v4.0 > v3.1 > v3.0 > v2."""
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        arr = metrics.get(key)
        if arr:
            data = arr[0].get("cvssData", {})
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or arr[0].get("baseSeverity")  # v2 severity lives one level up
            if score is not None:
                return {"score": score, "severity": (sev or "").upper(),
                        "version": ver, "vector": data.get("vectorString", "")}
    return {"score": None, "severity": "", "version": "", "vector": ""}


def _nvd_desc(cve_obj: dict) -> str:
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _nvd_cwe(cve_obj: dict) -> str:
    for w in cve_obj.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("lang") == "en" and d.get("value", "").startswith("CWE-"):
                return d["value"]
    return ""


def fetch_nvd(window_days: int, min_cvss: float, kev_ids: set[str],
              timeout: int, retries: int, ua: str, quiet: bool) -> tuple[dict, dict]:
    end = now_utc()
    start = end - dt.timedelta(days=window_days)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else None

    items: list[dict] = []
    total = 0
    start_index = 0
    page = 2000
    pages_fetched = 0
    while True:
        params = urllib.parse.urlencode({
            "pubStartDate": start.strftime(fmt),
            "pubEndDate": end.strftime(fmt),
            "resultsPerPage": page,
            "startIndex": start_index,
        })
        url = f"{NVD_URL}?{params}"
        log(f"[fetch] NVD window {window_days}d (startIndex={start_index}) <- {NVD_URL}", quiet)
        raw = http_get(url, timeout, retries, ua, headers=headers)
        doc = json.loads(raw)
        total = doc.get("totalResults", 0)
        for entry in doc.get("vulnerabilities", []):
            cve_obj = entry.get("cve", {})
            cve = (cve_obj.get("id") or "").upper()
            cvss = _nvd_cvss(cve_obj.get("metrics", {}))
            in_kev = cve in kev_ids
            score = cvss["score"]
            # keep High/Critical, anything KEV-listed, or (rare) unscored KEV items
            if not (in_kev or (score is not None and score >= min_cvss)):
                continue
            items.append({
                "cve": cve,
                "published": cve_obj.get("published", ""),
                "last_modified": cve_obj.get("lastModified", ""),
                "cvss_score": score,
                "cvss_severity": cvss["severity"],
                "cvss_version": cvss["version"],
                "vector": cvss["vector"],
                "cwe": _nvd_cwe(cve_obj),
                "status": cve_obj.get("vulnStatus", ""),
                "in_kev": "Yes" if in_kev else "No",
                "description": _nvd_desc(cve_obj)[:400],
                "link": nvd_detail_link(cve),
            })
        pages_fetched += 1
        start_index += page
        if start_index >= total or pages_fetched >= 10:  # safety cap
            break
        time.sleep(6 if not api_key else 0.6)  # respect NVD rate limits between pages

    # KEV-listed first, then by CVSS score desc
    items.sort(key=lambda r: (r["in_kev"] == "Yes", r["cvss_score"] or 0), reverse=True)

    nvd = {
        "window_days": window_days,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "min_cvss": min_cvss,
        "total_in_window": total,
        "kept_count": len(items),
        "api_key_used": bool(api_key),
        "items": items,
    }
    status = {"name": "NVD", "url": NVD_URL, "status": "ok",
              "count": len(items), "total": total, "error": None}
    return nvd, status


# ---------------------------------------------------------------------------
# MSRC Security Update Guide (RSS, per-CVE)
# ---------------------------------------------------------------------------
def fetch_msrc(max_items: int, kev_ids: set[str], timeout: int, retries: int,
               ua: str, quiet: bool) -> tuple[dict, dict]:
    log(f"[fetch] MSRC Update Guide <- {MSRC_URL}", quiet)
    raw = http_get(MSRC_URL, timeout, retries, ua)
    root = ET.fromstring(raw.lstrip())
    items: list[dict] = []
    for it in root.iter("item"):
        title = strip_html((it.findtext("title") or ""))
        link = (it.findtext("link") or "").strip()
        guid = (it.findtext("guid") or "").strip()
        cat = (it.findtext("category") or "").strip()
        note = strip_html((it.findtext("description") or ""))
        pub = normalize_date(it.findtext("pubDate"))
        m = RE_CVE.search(guid) or RE_CVE.search(title)
        cve = m.group(0).upper() if m else ""
        items.append({
            "cve": cve,
            "title": title,
            "link": link or (nvd_detail_link(cve) if cve else ""),
            "category": cat,
            "note": note,
            "published": pub,
            "in_kev": "Yes" if cve in kev_ids else "No",
        })
    # newest first, then cap
    items.sort(key=lambda r: (r.get("published") or ""), reverse=True)
    items = items[:max_items]

    msrc = {"total_in_feed": sum(1 for _ in root.iter("item")), "kept_count": len(items), "items": items}
    status = {"name": "MSRC Update Guide", "url": MSRC_URL, "status": "ok",
              "count": len(items), "total": msrc["total_in_feed"], "error": None}
    return msrc, status


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch structured vuln feeds (KEV/NVD/MSRC) -> raw_vulns.json")
    ap.add_argument("--output", default=os.path.join(HERE, "data", "raw_vulns.json"))
    ap.add_argument("--kev-window-days", type=int, default=30)
    ap.add_argument("--nvd-window-days", type=int, default=3)
    ap.add_argument("--nvd-min-cvss", type=float, default=7.0)
    ap.add_argument("--msrc-max", type=int, default=40)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    ua = DEFAULT_UA
    sources: list[dict] = []

    # --- KEV first: its CVE-ID set enriches NVD + MSRC (in_kev flags) ---
    kev, kev_ids = {}, set()
    try:
        kev, st = fetch_kev(args.kev_window_days, args.timeout, args.retries, ua, args.quiet)
        kev_ids = set(kev.get("all_cve_ids", []))
        sources.append(st)
    except Exception as e:  # noqa: BLE001 — resilience
        err = f"{type(e).__name__}: {e}"
        log(f"[warn] CISA KEV failed ({err})", args.quiet)
        sources.append({"name": "CISA KEV", "url": KEV_URL, "status": "failed",
                        "count": 0, "total": 0, "error": err})

    nvd = {}
    try:
        nvd, st = fetch_nvd(args.nvd_window_days, args.nvd_min_cvss, kev_ids,
                            args.timeout, args.retries, ua, args.quiet)
        sources.append(st)
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
        log(f"[warn] NVD failed ({err})", args.quiet)
        sources.append({"name": "NVD", "url": NVD_URL, "status": "failed",
                        "count": 0, "total": 0, "error": err})

    msrc = {}
    try:
        msrc, st = fetch_msrc(args.msrc_max, kev_ids, args.timeout, args.retries, ua, args.quiet)
        sources.append(st)
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
        log(f"[warn] MSRC failed ({err})", args.quiet)
        sources.append({"name": "MSRC Update Guide", "url": MSRC_URL, "status": "failed",
                        "count": 0, "total": 0, "error": err})

    now = now_utc().isoformat()
    doc = {
        "generated_at": now,
        "last_refresh": now,
        "sources": sources,
        "kev": kev,
        "nvd": nvd,
        "msrc": msrc,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)

    ok = sum(1 for s in sources if s["status"] == "ok")
    log(f"[done] KEV recent={kev.get('recent_count', 0)} "
        f"NVD kept={nvd.get('kept_count', 0)} MSRC kept={msrc.get('kept_count', 0)} "
        f"-> {args.output} ({ok}/{len(sources)} sources ok)", args.quiet)
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
