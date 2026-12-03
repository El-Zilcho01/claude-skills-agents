#!/usr/bin/env python3
"""
fetch_news.py — Resilient RSS/Atom aggregator for the Cybersecurity News Dashboard.

Design goals (see README.md):
  * ZERO third-party dependencies — uses only the Python standard library so it
    runs anywhere without `pip install`. RSS/Atom are parsed with xml.etree.
  * Configurable — all sources live in feeds.json; add a feed by editing config,
    never this file.
  * Resilient — every feed is fetched inside its own try/except with timeout and
    retries. One dead feed never aborts the run; its status is recorded instead.
  * Prefers RSS/Atom feeds; falls back to a light HTML scrape only if a feed
    is unreachable AND an `html_fallback` URL is configured.

Output: a single JSON document (default data/raw_articles.json) containing feed
health status, the deduplicated article list, and regex-extracted *candidate*
indicators (CVEs / IOCs) for the analysis layer to curate.

Usage:
    python3 fetch_news.py [--config feeds.json] [--output data/raw_articles.json]
                          [--max N] [--quiet]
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
import urllib.request
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))

# XML namespaces commonly seen across RSS 2.0 / Atom / Dublin Core / content module
NS = {
    "atom": "http://www.w3.org/2005/Atom",
    "dc": "http://purl.org/dc/elements/1.1/",
    "content": "http://purl.org/rss/1.0/modules/content/",
}

# ---------------------------------------------------------------------------
# Indicator / CVE extraction patterns. These produce *candidates* only; the
# analysis layer (Claude) is responsible for discarding false positives such as
# the publisher's own domain appearing in a link.
# ---------------------------------------------------------------------------
RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
# defanged and normal domains / urls
RE_URL = re.compile(r"\b(?:https?|hxxps?)://[^\s\"'<>)]+", re.IGNORECASE)
RE_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|info|biz|xyz|top|gov|edu|mil|co|us|uk|de|fr|nl|br|in|ir|kp)\b"
)
RE_REGKEY = re.compile(r"\bHK(?:EY_)?(?:LM|CU|CR|U|CC|LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT)\\[^\s\"'<>]+", re.IGNORECASE)
RE_MALFILE = re.compile(r"\b[\w.-]+\.(?:exe|dll|scr|ps1|bat|vbs|js|jar|hta|lnk|iso|img|bin|elf|apk|msi|dmg|py|sh)\b", re.IGNORECASE)

# Words that look like tokens but shouldn't count toward title-similarity dedupe
STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "as",
    "at", "by", "from", "is", "are", "be", "new", "how", "why", "what", "that",
    "this", "it", "its", "into", "over", "after", "amid", "via", "s",
}


def log(msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(msg, file=sys.stderr)


# ---------------------------------------------------------------------------
# Networking
# ---------------------------------------------------------------------------
def http_get(url: str, timeout: int, retries: int, user_agent: str) -> bytes:
    """GET a URL with retries + exponential backoff. Raises on final failure."""
    ctx = ssl.create_default_context()
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": user_agent,
                "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, text/html;q=0.8, */*;q=0.5",
            })
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.read()
        except (urllib.error.URLError, urllib.error.HTTPError, ssl.SSLError, TimeoutError, OSError) as e:
            last_err = e
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    raise last_err if last_err else RuntimeError("unknown fetch error")


def http_get_full(url: str, timeout: int, retries: int, user_agent: str):
    """Like http_get, but also returns the final (post-redirect) URL and HTTP
    status. Used by the --health audit to flag permanent redirects."""
    ctx = ssl.create_default_context()
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": user_agent,
                "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, text/html;q=0.8, */*;q=0.5",
            })
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.read(), resp.geturl(), getattr(resp, "status", 200)
        except (urllib.error.URLError, urllib.error.HTTPError, ssl.SSLError, TimeoutError, OSError) as e:
            last_err = e
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    raise last_err if last_err else RuntimeError("unknown fetch error")


# ---------------------------------------------------------------------------
# Feed health audit (--health): verify every feed without building anything
# ---------------------------------------------------------------------------
def health_check(cfg: dict, quiet: bool = False) -> int:
    """Check every configured feed and print a status table. Returns non-zero if
    any ENABLED feed is unhealthy (error / not-a-feed / empty). Redirects and
    disabled feeds are reported as warnings but do not fail the run."""
    s = cfg.get("settings", {})
    timeout = s.get("timeout_seconds", 20)
    retries = s.get("retries", 2)
    default_ua = s.get("user_agent", "CyberNewsDashboard/1.0")

    rows: list[tuple[str, str, str]] = []  # (name, status, note)
    unhealthy = 0
    for feed in cfg.get("feeds", []):
        url = feed.get("url")
        if not url:  # comment / marker object
            continue
        name = feed.get("name", "?")
        if not feed.get("enabled", True):
            rows.append((name, "disabled", "muted in config"))
            continue
        ua = feed.get("user_agent", default_ua)
        try:
            raw, final, code = http_get_full(url, timeout, retries, ua)
            redirected = final.rstrip("/") != url.rstrip("/")
            try:
                items = parse_feed(raw, name)
                n = len(items)
            except ET.ParseError:
                items, n = [], -1
            if n < 0:
                rows.append((name, "NOT-A-FEED", f"HTTP {code}, response did not parse as RSS/Atom"))
                unhealthy += 1
            elif n == 0:
                rows.append((name, "EMPTY", f"HTTP {code}, parsed but 0 items"))
                unhealthy += 1
            elif redirected:
                rows.append((name, "redirect", f"HTTP {code}, {n} items -> update url to: {final}"))
            else:
                rows.append((name, "ok", f"HTTP {code}, {n} items"))
        except Exception as e:  # noqa: BLE001
            rows.append((name, "ERROR", f"{type(e).__name__}: {e}"))
            unhealthy += 1

    if not quiet:
        w = max((len(r[0]) for r in rows), default=4)
        print(f"{'FEED':{w}}  {'STATUS':10}  NOTE", file=sys.stderr)
        print("-" * (w + 60), file=sys.stderr)
        for nm, st, note in rows:
            print(f"{nm:{w}}  {st:10}  {note}", file=sys.stderr)
        ok = sum(1 for r in rows if r[1] == "ok")
        redirs = sum(1 for r in rows if r[1] == "redirect")
        print("-" * (w + 60), file=sys.stderr)
        print(f"[health] {ok} ok, {redirs} redirect(s), {unhealthy} unhealthy "
              f"of {len(rows)} feed(s)", file=sys.stderr)
    return 1 if unhealthy else 0


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------
def strip_html(text: str) -> str:
    if not text:
        return ""
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def normalize_date(raw: str | None) -> str | None:
    """Parse RFC-822 (RSS) or ISO-8601 (Atom) dates to a UTC ISO-8601 string."""
    if not raw:
        return None
    raw = raw.strip()
    # RFC-822 (e.g. 'Tue, 29 Jul 2026 14:03:00 +0000')
    try:
        d = parsedate_to_datetime(raw)
        if d is not None:
            if d.tzinfo is None:
                d = d.replace(tzinfo=dt.timezone.utc)
            return d.astimezone(dt.timezone.utc).isoformat()
    except (TypeError, ValueError):
        pass
    # ISO-8601 (Atom), tolerate trailing Z
    try:
        d = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc).isoformat()
    except ValueError:
        return None


def _text(el) -> str:
    return (el.text or "").strip() if el is not None else ""


def parse_feed(raw: bytes, source_name: str) -> list[dict]:
    """Parse RSS 2.0 or Atom bytes into a list of normalized article dicts."""
    # Tolerate leading whitespace / BOM
    root = ET.fromstring(raw.lstrip())
    tag = root.tag.lower()
    items: list[dict] = []

    if tag.endswith("rss") or root.find("channel") is not None:
        for it in root.iter("item"):
            title = strip_html(_text(it.find("title")))
            link = _text(it.find("link"))
            desc = it.find("description")
            content = it.find("content:encoded", NS)
            body = strip_html(_text(content) or _text(desc))
            pub = _text(it.find("pubDate")) or _text(it.find("dc:date", NS))
            author = _text(it.find("dc:creator", NS)) or _text(it.find("author"))
            cats = [strip_html(_text(c)) for c in it.findall("category") if _text(c)]
            if title or link:
                items.append(_mk_article(source_name, title, link, body, pub, author, cats))
    else:
        # Atom
        for it in root.iter("{http://www.w3.org/2005/Atom}entry"):
            title = strip_html(_text(it.find("atom:title", NS)))
            link = ""
            for l in it.findall("atom:link", NS):
                rel = l.get("rel", "alternate")
                if rel == "alternate" or not link:
                    link = l.get("href", "") or link
            summary = it.find("atom:summary", NS)
            content = it.find("atom:content", NS)
            body = strip_html(_text(content) or _text(summary))
            pub = _text(it.find("atom:published", NS)) or _text(it.find("atom:updated", NS))
            author = _text(it.find("./atom:author/atom:name", NS))
            cats = [c.get("term", "") for c in it.findall("atom:category", NS) if c.get("term")]
            if title or link:
                items.append(_mk_article(source_name, title, link, body, pub, author, cats))
    return items


def _mk_article(source, title, link, body, pub, author, cats) -> dict:
    summary = body[:600]
    indicators = extract_indicators(f"{title}. {body}")
    return {
        "source": source,
        "sources": [source],
        "title": title,
        "link": link,
        "links": [link] if link else [],
        "summary": summary,
        "author": author,
        "categories": cats,
        "published": normalize_date(pub),
        "published_raw": pub,
        "candidate_indicators": indicators,
    }


def extract_indicators(text: str) -> dict:
    """Regex sweep for candidate CVEs / IOCs. Order matters for hashes."""
    hashes = {
        "sha256": sorted(set(RE_SHA256.findall(text))),
    }
    # remove sha256 hits before matching shorter hashes to avoid overlap
    remaining = RE_SHA256.sub(" ", text)
    hashes["sha1"] = sorted(set(RE_SHA1.findall(remaining)))
    remaining = RE_SHA1.sub(" ", remaining)
    hashes["md5"] = sorted(set(RE_MD5.findall(remaining)))

    domains = sorted(set(d.lower() for d in RE_DOMAIN.findall(text)))
    urls = sorted(set(RE_URL.findall(text)))
    return {
        "cves": sorted(set(c.upper() for c in RE_CVE.findall(text))),
        "ips": sorted(set(RE_IPV4.findall(text))),
        "domains": domains,
        "urls": urls,
        "hashes": {k: v for k, v in hashes.items() if v},
        "registry_keys": sorted(set(RE_REGKEY.findall(text))),
        "filenames": sorted(set(f.lower() for f in RE_MALFILE.findall(text))),
    }


# ---------------------------------------------------------------------------
# Deduplication / cross-source merge
# ---------------------------------------------------------------------------
def title_tokens(title: str) -> set[str]:
    toks = re.findall(r"[a-z0-9]+", title.lower())
    return {t for t in toks if t not in STOPWORDS and len(t) > 2}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def dedupe(articles: list[dict], threshold: float) -> list[dict]:
    """Merge articles that are the same story (same link, or similar title).

    Cross-source coverage of one event is merged into a single intelligence item
    that lists every publication and link, keeping the longest summary.
    """
    merged: list[dict] = []
    token_cache: list[set[str]] = []
    seen_links: dict[str, int] = {}

    for art in articles:
        toks = title_tokens(art["title"])
        link = (art.get("link") or "").rstrip("/").lower()

        hit = -1
        if link and link in seen_links:
            hit = seen_links[link]
        else:
            for i, existing_toks in enumerate(token_cache):
                if jaccard(toks, existing_toks) >= threshold:
                    hit = i
                    break

        if hit >= 0:
            m = merged[hit]
            for s in art["sources"]:
                if s not in m["sources"]:
                    m["sources"].append(s)
            for l in art["links"]:
                if l and l not in m["links"]:
                    m["links"].append(l)
            if len(art["summary"]) > len(m["summary"]):
                m["summary"] = art["summary"]
            # union indicators
            _merge_indicators(m["candidate_indicators"], art["candidate_indicators"])
            # keep earliest known publish time, but remember all
            if art.get("published") and (not m.get("published") or art["published"] < m["published"]):
                pass  # keep earliest as canonical "first reported"
            token_cache[hit] = token_cache[hit] | toks
        else:
            merged.append(art)
            token_cache.append(toks)
            if link:
                seen_links[link] = len(merged) - 1

    return merged


def _merge_indicators(dst: dict, src: dict) -> None:
    for k in ("cves", "ips", "domains", "urls", "registry_keys", "filenames"):
        dst[k] = sorted(set(dst.get(k, [])) | set(src.get(k, [])))
    dh, sh = dst.setdefault("hashes", {}), src.get("hashes", {})
    for algo, vals in sh.items():
        dh[algo] = sorted(set(dh.get(algo, [])) | set(vals))


# ---------------------------------------------------------------------------
# Optional lightweight HTML fallback (only used when a feed is unreachable)
# ---------------------------------------------------------------------------
def html_fallback_articles(url: str, source_name: str, limit: int, raw: bytes) -> list[dict]:
    """Very light-weight anchor scrape: grab article-looking links + text.

    Intentionally minimal — real content comes from RSS. This just prevents a
    totally empty section if a feed is temporarily down.
    """
    text = raw.decode("utf-8", "replace")
    out: list[dict] = []
    seen = set()
    for m in re.finditer(r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', text, re.I | re.S):
        href, label = m.group(1), strip_html(m.group(2))
        if not label or len(label) < 25:
            continue
        if href.startswith("/"):
            base = re.match(r"(https?://[^/]+)", url)
            href = (base.group(1) if base else "") + href
        if not href.startswith("http") or href in seen:
            continue
        seen.add(href)
        out.append(_mk_article(source_name, label, href, "", None, "", []))
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def load_config(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        log(f"[warn] could not load config {path}: {e}; using built-in defaults")
        return {
            "settings": {"max_per_feed": 25, "timeout_seconds": 20, "retries": 2,
                         "user_agent": "CyberNewsDashboard/1.0", "dedupe_title_jaccard": 0.6},
            "feeds": [
                {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "enabled": True},
                {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "enabled": True},
                {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "enabled": True},
            ],
        }


def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch cybersecurity news feeds -> raw_articles.json")
    ap.add_argument("--config", default=os.path.join(HERE, "feeds.json"))
    ap.add_argument("--output", default=os.path.join(HERE, "data", "raw_articles.json"))
    ap.add_argument("--max", type=int, default=None, help="override max_per_feed")
    ap.add_argument("--health", action="store_true",
                    help="audit every feed (status/redirect/parse/item-count) and exit "
                         "without fetching articles or building the dashboard")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    cfg = load_config(args.config)
    if args.health:
        return health_check(cfg, quiet=args.quiet)
    s = cfg.get("settings", {})
    max_per_feed = args.max or s.get("max_per_feed", 25)
    timeout = s.get("timeout_seconds", 20)
    retries = s.get("retries", 2)
    ua = s.get("user_agent", "CyberNewsDashboard/1.0")
    threshold = s.get("dedupe_title_jaccard", 0.6)

    now = dt.datetime.now(dt.timezone.utc).isoformat()
    all_articles: list[dict] = []
    feed_status: list[dict] = []

    for feed in cfg.get("feeds", []):
        # Skip structural markers / comment objects (e.g. {"_group": "..."} or
        # {"_comment": "..."}) that carry no url — they annotate feeds.json only.
        if not feed.get("url"):
            continue
        if not feed.get("enabled", True):
            feed_status.append({"name": feed.get("name"), "url": feed.get("url"),
                                "status": "disabled", "article_count": 0, "error": None})
            continue
        name, url = feed.get("name", "?"), feed.get("url", "")
        feed_ua = feed.get("user_agent", ua)  # per-feed UA override (some sites 403 the default)
        try:
            log(f"[fetch] {name} <- {url}", args.quiet)
            raw = http_get(url, timeout, retries, feed_ua)
            arts = parse_feed(raw, name)[:max_per_feed]
            status = "ok"
            err = None
            if not arts:
                raise ValueError("feed parsed but contained no items")
        except Exception as e:  # noqa: BLE001 — resilience: never abort the whole run
            err = f"{type(e).__name__}: {e}"
            log(f"[warn] {name} feed failed ({err})", args.quiet)
            arts = []
            status = "feed_error"
            fb = feed.get("html_fallback")
            if fb:
                try:
                    log(f"[fetch] {name} HTML fallback <- {fb}", args.quiet)
                    fraw = http_get(fb, timeout, retries, feed_ua)
                    arts = html_fallback_articles(fb, name, max_per_feed, fraw)
                    if arts:
                        status = "html_fallback"
                        err = f"rss failed, used html fallback ({err})"
                except Exception as e2:  # noqa: BLE001
                    err = f"rss + html fallback failed: {err} | {type(e2).__name__}: {e2}"
                    status = "failed"

        feed_status.append({"name": name, "url": url, "status": status,
                            "article_count": len(arts), "error": err})
        all_articles.extend(arts)

    before = len(all_articles)
    deduped = dedupe(all_articles, threshold)
    log(f"[dedupe] {before} articles -> {len(deduped)} unique intelligence items", args.quiet)

    # aggregate candidate indicators for convenience
    agg = {"cves": set(), "ips": set(), "domains": set(), "urls": set(),
           "registry_keys": set(), "filenames": set()}
    for a in deduped:
        ci = a["candidate_indicators"]
        for k in agg:
            agg[k].update(ci.get(k, []))
    agg = {k: sorted(v) for k, v in agg.items()}

    doc = {
        "generated_at": now,
        "last_refresh": now,
        "sources": feed_status,
        "article_count": len(deduped),
        "raw_article_count": before,
        "articles": deduped,
        "aggregate_candidate_indicators": agg,
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)

    ok = sum(1 for fs in feed_status if fs["status"] in ("ok", "html_fallback"))
    log(f"[done] {len(deduped)} items from {ok}/{len(feed_status)} sources -> {args.output}", args.quiet)
    # Non-zero exit only if EVERY feed failed (analysis layer can decide what to do)
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
