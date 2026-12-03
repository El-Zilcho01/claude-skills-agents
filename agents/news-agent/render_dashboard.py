#!/usr/bin/env python3
"""
render_dashboard.py — Render the SOC-style Cybersecurity News Dashboard to HTML.

Consumes the analysis JSON produced by the analysis layer (see SKILL.md and
ANALYSIS_SCHEMA.md) and emits a single self-contained HTML file (inline CSS/JS,
no external requests) that opens in any browser.

Resilience: every section uses .get() with defaults and is skipped/placeholdered
when empty, so a partial analysis still renders. If given a raw_articles.json
(no analysis fields), it degrades gracefully to a Breaking-News-only view.

Usage:
    python3 render_dashboard.py [--input data/analysis.json]
                                [--output data/dashboard.html] [--open]
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import sys
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
SEV_META = {
    "Critical": ("critical", "🔴"),
    "High": ("high", "🟠"),
    "Medium": ("medium", "🟡"),
    "Low": ("low", "🔵"),
}

CATEGORY_ICONS = {
    "Ransomware": "🔒", "Zero-days": "💥", "Zero-day": "💥", "APT groups": "🎯",
    "APT": "🎯", "Nation-state activity": "🏴", "Nation-state": "🏴",
    "Supply-chain attacks": "🔗", "Supply chain": "🔗", "Malware campaigns": "🦠",
    "Malware": "🦠", "Credential theft": "🔑", "Phishing": "🎣",
    "Cloud attacks": "☁️", "Cloud": "☁️", "AI security": "🤖", "AI": "🤖",
    "Critical infrastructure": "🏭",
}
INDUSTRY_ICONS = {
    "Education": "🎓", "Healthcare": "🏥", "Government": "🏛️", "Finance": "🏦",
    "Manufacturing": "🏭", "Retail": "🛒", "Energy": "⚡", "Technology": "💻",
}


def e(x) -> str:
    """HTML-escape any scalar."""
    if x is None:
        return ""
    return html.escape(str(x))


def sev_badge(sev: str) -> str:
    cls, icon = SEV_META.get(sev, ("unknown", "⚪"))
    return f'<span class="badge sev-{cls}">{icon} {e(sev or "N/A")}</span>'


def status_badge(text: str, kind: str = "neutral") -> str:
    return f'<span class="badge status-{kind}">{e(text)}</span>'


def fmt_dt(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        d = dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return d.strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, AttributeError):
        return e(iso)


def linkify(url: str, label: str | None = None) -> str:
    if not url:
        return e(label or "")
    return f'<a href="{e(url)}" target="_blank" rel="noopener">{e(label or url)}</a>'


def source_pills(sources: list[str]) -> str:
    return " ".join(f'<span class="pill">{e(s)}</span>' for s in (sources or []))


# ---------------------------------------------------------------------------
# Section renderers — each returns an HTML string ("" if it should be hidden)
# ---------------------------------------------------------------------------
def render_overview(ov: dict, meta: dict) -> str:
    total = ov.get("total", 0)
    cards = [
        ("Total Articles", total, "total"),
        ("Critical", ov.get("critical", 0), "critical"),
        ("High", ov.get("high", 0), "high"),
        ("Medium", ov.get("medium", 0), "medium"),
        ("Low", ov.get("low", 0), "low"),
    ]
    tiles = "".join(
        f'<div class="stat stat-{cls}"><div class="stat-num">{e(val)}</div>'
        f'<div class="stat-label">{e(label)}</div></div>'
        for label, val, cls in cards
    )
    return f'<div class="stat-row">{tiles}</div>'


def render_breaking(items: list[dict]) -> str:
    if not items:
        return placeholder("No breaking stories identified in this cycle.")
    cards = []
    for i, a in enumerate(items[:5], 1):
        links = a.get("links") or ([a["link"]] if a.get("link") else [])
        link_html = " · ".join(linkify(l, f"link {j+1}" if len(links) > 1 else "Read article")
                                 for j, l in enumerate(links))
        cards.append(f"""
        <article class="card breaking-card">
          <div class="card-head">
            <span class="rank">#{i}</span>
            {sev_badge(a.get("severity"))}
            <div class="pill-row">{source_pills(a.get("sources") or [a.get("source", "")])}</div>
            <span class="ts">{fmt_dt(a.get("published"))}</span>
          </div>
          <h3 class="headline">{e(a.get("headline") or a.get("title"))}</h3>
          <p class="summary">{e(a.get("summary"))}</p>
          <div class="why"><span class="why-label">Why it matters</span> {e(a.get("why_it_matters"))}</div>
          <div class="card-foot">{link_html}</div>
        </article>""")
    return f'<div class="breaking-grid">{"".join(cards)}</div>'


def render_grouped(groups: list[dict], icons: dict, key_label: str) -> str:
    """Active Threats / Industry Impact — list of {category|industry, items:[...]}"""
    if not groups:
        return placeholder("No items detected.")
    blocks = []
    for g in groups:
        name = g.get("category") or g.get("industry") or "Other"
        items = g.get("items") or []
        if not items:
            continue
        icon = icons.get(name, "•")
        rows = "".join(
            f'<li>{sev_badge(it["severity"]) if it.get("severity") else ""} '
            f'{linkify(it.get("link"), it.get("headline") or it.get("title"))}'
            f'{(" — " + e(it["summary"])) if it.get("summary") else ""}</li>'
            for it in items
        )
        blocks.append(f"""
        <details class="group" open>
          <summary><span class="group-icon">{icon}</span> {e(name)}
            <span class="count">{len(items)}</span></summary>
          <ul class="group-list">{rows}</ul>
        </details>""")
    return f'<div class="group-grid">{"".join(blocks)}</div>' if blocks else placeholder("No items detected.")


def render_table(rows: list[dict], columns: list[tuple[str, str]], empty: str,
                 cell_renderers: dict | None = None) -> str:
    if not rows:
        return placeholder(empty)
    cr = cell_renderers or {}
    head = "".join(f"<th>{e(label)}</th>" for _, label in columns)
    body = []
    for r in rows:
        tds = []
        for key, _ in columns:
            if key in cr:
                tds.append(f"<td>{cr[key](r)}</td>")
            else:
                val = r.get(key)
                if isinstance(val, list):
                    val = ", ".join(str(x) for x in val)
                tds.append(f"<td>{e(val)}</td>")
        body.append(f"<tr>{''.join(tds)}</tr>")
    return f"""<div class="table-wrap"><table>
      <thead><tr>{head}</tr></thead>
      <tbody>{''.join(body)}</tbody></table></div>"""


def render_vuln_intel(vulns: list[dict]) -> str:
    cols = [("cve", "CVE"), ("severity", "Severity"), ("vendor", "Vendor"),
            ("exploitation_status", "Exploitation"), ("patch_available", "Patch"),
            ("link", "Source")]
    cr = {
        "severity": lambda r: sev_badge(r.get("severity")),
        "link": lambda r: linkify(r.get("link"), "article"),
        "patch_available": lambda r: patch_pill(r.get("patch_available")),
        "cve": lambda r: cve_link(r.get("cve")),
    }
    return render_table(vulns, cols, "No new CVEs or patches in this cycle.", cr)


def render_exploited(vulns: list[dict]) -> str:
    cols = [("cve", "CVE"), ("vendor", "Vendor"), ("cvss", "CVSS"),
            ("known_exploitation", "Known Exploitation"), ("cisa_kev", "CISA KEV"),
            ("patch_status", "Patch"), ("link", "Source")]
    cr = {
        "cve": lambda r: cve_link(r.get("cve")),
        "cisa_kev": lambda r: (status_badge("KEV", "danger") if truthy(r.get("cisa_kev"))
                               else status_badge("no", "neutral")),
        "known_exploitation": lambda r: status_badge("Active", "danger") if truthy(r.get("known_exploitation")) else e(r.get("known_exploitation")),
        "patch_status": lambda r: patch_pill(r.get("patch_status")),
        "link": lambda r: linkify(r.get("link"), "article"),
        "cvss": lambda r: cvss_pill(r.get("cvss")),
    }
    return render_table(vulns, cols, "No in-the-wild exploited vulnerabilities identified.", cr)


# ---------------------------------------------------------------------------
# Authoritative structured vuln feeds (rendered VERBATIM from raw_vulns.json —
# no analyst paraphrasing of KEV due-dates / CVSS scores).
# ---------------------------------------------------------------------------
def ransomware_badge(v) -> str:
    s = str(v or "").strip().lower()
    if s == "known":
        return status_badge("⚠ Known", "danger")
    if s == "unknown":
        return status_badge("Unknown", "neutral")
    return e(v)


def kev_due_cell(due: str) -> str:
    """Colour a KEV remediation due-date: past-due → red, ≤7 days → amber."""
    if not due:
        return "—"
    try:
        d = dt.datetime.strptime(due[:10], "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return e(due)
    days = (d - dt.datetime.now(dt.timezone.utc)).days
    if days < 0:
        return status_badge(f"{due} (overdue)", "danger")
    if days <= 7:
        return status_badge(due, "warn")
    return e(due)


def render_kev(kev: dict) -> str:
    rows = (kev or {}).get("recent_additions", [])
    if not rows:
        return placeholder("CISA KEV feed unavailable or no additions in the configured window.")
    cols = [("cve", "CVE"), ("vendor_product", "Vendor / Product"),
            ("name", "Vulnerability"), ("date_added", "Added"),
            ("due_date", "Remediate By"), ("ransomware", "Ransomware")]
    cr = {
        "cve": lambda r: cve_link(r.get("cve")),
        "vendor_product": lambda r: f'{e(r.get("vendor"))} / <strong>{e(r.get("product"))}</strong>',
        "name": lambda r: e(r.get("name")),
        "due_date": lambda r: kev_due_cell(r.get("due_date")),
        "ransomware": lambda r: ransomware_badge(r.get("ransomware")),
    }
    return render_table(rows, cols, "No recent KEV additions.", cr)


def render_nvd(nvd: dict, cap: int = 40) -> str:
    items = (nvd or {}).get("items", [])
    if not items:
        return placeholder("NVD feed unavailable or no High/Critical CVEs in the window.")
    shown = items[:cap]
    cols = [("cve", "CVE"), ("cvss", "CVSS"), ("cvss_severity", "Severity"),
            ("in_kev", "KEV"), ("cwe", "CWE"), ("published", "Published"),
            ("description", "Description")]
    cr = {
        "cve": lambda r: cve_link(r.get("cve")),
        "cvss": lambda r: cvss_pill(r.get("cvss_score")),
        "cvss_severity": lambda r: sev_badge((r.get("cvss_severity") or "").title() or None),
        "in_kev": lambda r: (status_badge("KEV", "danger") if truthy(r.get("in_kev"))
                             else status_badge("—", "neutral")),
        "published": lambda r: e((r.get("published") or "")[:10]),
        "description": lambda r: e((r.get("description") or "")[:220]),
    }
    table = render_table(shown, cols, "No High/Critical CVEs.", cr)
    if len(items) > cap:
        table += (f'<p class="sec-sub" style="margin-top:10px">Showing top {cap} of '
                  f'{len(items)} High/Critical CVEs (KEV-listed first, then by CVSS). '
                  f'Full set in <code>data/raw_vulns.json</code>.</p>')
    return table


def render_msrc(msrc: dict) -> str:
    items = (msrc or {}).get("items", [])
    if not items:
        return placeholder("MSRC Security Update Guide unavailable.")
    cols = [("cve", "CVE"), ("title", "Title"), ("category", "Type"),
            ("in_kev", "KEV"), ("published", "Updated")]
    cr = {
        "cve": lambda r: cve_link(r.get("cve")) if r.get("cve") else "—",
        "title": lambda r: linkify(r.get("link"), r.get("title")),
        "in_kev": lambda r: (status_badge("KEV", "danger") if truthy(r.get("in_kev"))
                             else status_badge("—", "neutral")),
        "published": lambda r: e((r.get("published") or "")[:10]),
    }
    return render_table(items, cols, "No recent Microsoft CVEs.", cr)


def render_actors(actors: list[dict]) -> str:
    cols = [("actor", "Threat Actor"), ("activity", "New Activity"),
            ("malware", "Malware Used"), ("victim_industries", "Victim Industries"),
            ("countries", "Countries Targeted"), ("link", "Article")]
    cr = {"link": lambda r: linkify(r.get("link"), "article"),
          "actor": lambda r: f'<strong>{e(r.get("actor"))}</strong>'}
    return render_table(actors, cols, "No named threat-actor activity in this cycle.", cr)


def render_malware(mal: list[dict]) -> str:
    cols = [("name", "Malware"), ("type", "Type"), ("delivery", "Delivery"),
            ("targets", "Targets"), ("detection", "Detection Recommendations")]
    cr = {"name": lambda r: f'<strong>{e(r.get("name"))}</strong>'}
    return render_table(mal, cols, "No malware families identified.", cr)


def render_iocs(iocs: dict) -> str:
    if not iocs or not any(iocs.get(k) for k in
                           ("ips", "domains", "urls", "hashes", "registry_keys", "filenames")):
        return placeholder("No indicators of compromise extracted from this cycle.")
    blocks = []
    labels = [("ips", "IP Addresses"), ("domains", "Domains"), ("urls", "URLs"),
              ("registry_keys", "Registry Keys"), ("filenames", "Malware Filenames")]
    for key, label in labels:
        vals = iocs.get(key) or []
        if not vals:
            continue
        items = "".join(f'<li><code>{e(v.get("value") if isinstance(v, dict) else v)}</code>'
                        f'{(" <span class=ioc-ctx>" + e(v["context"]) + "</span>") if isinstance(v, dict) and v.get("context") else ""}</li>'
                        for v in vals)
        blocks.append(f'<div class="ioc-block"><h4>{e(label)} <span class="count">{len(vals)}</span></h4><ul class="ioc-list">{items}</ul></div>')
    # hashes may be a dict of algo->list, or a flat list
    hashes = iocs.get("hashes")
    hitems = []
    if isinstance(hashes, dict):
        for algo, vals in hashes.items():
            for v in vals:
                hitems.append(f'<li><span class="algo">{e(algo)}</span> <code>{e(v)}</code></li>')
    elif isinstance(hashes, list):
        for v in hashes:
            hitems.append(f'<li><code>{e(v.get("value") if isinstance(v, dict) else v)}</code></li>')
    if hitems:
        blocks.append(f'<div class="ioc-block"><h4>File Hashes <span class="count">{len(hitems)}</span></h4><ul class="ioc-list">{"".join(hitems)}</ul></div>')
    return f'<div class="ioc-grid">{"".join(blocks)}</div>'


def render_mitre(mappings: list[dict]) -> str:
    if not mappings:
        return placeholder("No ATT&CK techniques mapped this cycle.")
    tactics = ["Initial Access", "Execution", "Persistence", "Privilege Escalation",
               "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
               "Collection", "Exfiltration", "Impact"]
    by_tactic: dict[str, list[dict]] = {t: [] for t in tactics}
    for m in mappings:
        by_tactic.setdefault(m.get("tactic", "Other"), []).append(m)
    cols = []
    for t in tactics:
        entries = by_tactic.get(t, [])
        if not entries:
            continue
        chips = "".join(
            f'<div class="mitre-chip">{linkify(m.get("link"), m.get("technique") or "technique")}'
            f'<span class="mitre-story">{e(m.get("story"))}</span></div>'
            for m in entries
        )
        cols.append(f'<div class="mitre-col"><h4>{e(t)}</h4>{chips}</div>')
    return f'<div class="mitre-board">{"".join(cols)}</div>' if cols else placeholder("No ATT&CK techniques mapped this cycle.")


def render_trends(trends: list[dict]) -> str:
    if not trends:
        return placeholder("Not enough signal for trend analysis this cycle.")
    arrows = {"up": ("↑", "trend-up"), "down": ("↓", "trend-down"), "flat": ("→", "trend-flat")}
    cards = []
    for t in trends:
        arrow, cls = arrows.get((t.get("direction") or "flat").lower(), ("→", "trend-flat"))
        cards.append(f"""
        <div class="card trend-card">
          <div class="trend-head"><span class="trend-arrow {cls}">{arrow}</span>
            <h4>{e(t.get("theme"))}</h4></div>
          <p>{e(t.get("analysis"))}</p>
        </div>""")
    return f'<div class="trend-grid">{"".join(cards)}</div>'


def render_recs(recs: dict) -> str:
    if not recs:
        return placeholder("No recommendations generated.")
    groups = [
        ("soc_analysts", "SOC Analysts", "🛡️"),
        ("vulnerability_management", "Vulnerability Management", "🩹"),
        ("incident_response", "Incident Response", "🚨"),
        ("threat_hunting", "Threat Hunting", "🔎"),
        ("system_administrators", "System Administrators", "🖥️"),
    ]
    blocks = []
    for key, label, icon in groups:
        items = recs.get(key) or []
        if not items:
            continue
        lis = "".join(f"<li>{e(x)}</li>" for x in items)
        blocks.append(f'<div class="card rec-card"><h4>{icon} {e(label)}</h4><ol>{lis}</ol></div>')
    return f'<div class="rec-grid">{"".join(blocks)}</div>' if blocks else placeholder("No recommendations generated.")


def render_sources(sources: list[dict]) -> str:
    if not sources:
        return ""
    pills = []
    for s in sources:
        st = s.get("status", "?")
        kind = {"ok": "ok", "html_fallback": "warn", "disabled": "neutral"}.get(st, "danger")
        cnt = s.get("article_count", s.get("count", 0))  # news feeds vs structured vuln feeds
        label = "{}: {} ({})".format(s.get("name"), st, cnt)
        pills.append(status_badge(label, kind))
    return '<div class="source-status">' + " ".join(pills) + "</div>"


# ---- small helpers -------------------------------------------------------
def placeholder(msg: str) -> str:
    return f'<div class="empty">{e(msg)}</div>'


def truthy(v) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("yes", "true", "active", "y", "1", "kev", "exploited")


def patch_pill(v) -> str:
    s = str(v).strip().lower()
    if s in ("yes", "true", "available", "patched"):
        return status_badge("Available", "ok")
    if s in ("no", "false", "none", "unpatched"):
        return status_badge("None", "danger")
    return e(v)


def cvss_pill(v) -> str:
    try:
        score = float(v)
        cls = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
        return f'<span class="badge sev-{cls}">{v}</span>'
    except (ValueError, TypeError):
        return e(v)


def cve_link(cve: str) -> str:
    if not cve:
        return "—"
    return linkify(f"https://nvd.nist.gov/vuln/detail/{e(cve)}", cve)


# ---------------------------------------------------------------------------
# Page assembly
# ---------------------------------------------------------------------------
def section(sid: str, title: str, icon: str, body: str, subtitle: str = "") -> str:
    sub = f'<p class="sec-sub">{e(subtitle)}</p>' if subtitle else ""
    return f"""
    <section id="{sid}" class="section">
      <div class="sec-head"><h2>{icon} {e(title)}</h2>{sub}</div>
      {body}
    </section>"""


def build_html(a: dict) -> str:
    ov = a.get("overview", {})
    if not ov and a.get("articles"):  # raw fallback
        ov = {"total": a.get("article_count", len(a.get("articles", [])))}
    refresh = fmt_dt(a.get("last_refresh") or a.get("generated_at"))

    nav_items = [
        ("overview", "Overview"), ("breaking", "Breaking"), ("threats", "Active Threats"),
        ("vulns", "Vuln Intel"), ("kev", "CISA KEV"), ("nvd", "NVD"), ("msrc", "MSRC"),
        ("actors", "Threat Actors"), ("industry", "Industry"),
        ("malware", "Malware"), ("exploited", "Exploited"), ("iocs", "IOCs"),
        ("mitre", "ATT&CK"), ("trends", "Trends"), ("recs", "Actions"),
    ]
    nav = "".join(f'<a href="#{i}">{e(l)}</a>' for i, l in nav_items)

    # Structured authoritative vuln feeds (from fetch_vulns.py -> raw_vulns.json).
    vulns_doc = a.get("_vulns", {}) or {}
    kev, nvd, msrc = vulns_doc.get("kev", {}), vulns_doc.get("nvd", {}), vulns_doc.get("msrc", {})

    # breaking fallback from raw articles
    breaking = a.get("breaking_news")
    if not breaking and a.get("articles"):
        breaking = [{"headline": x.get("title"), "source": x.get("source"),
                     "sources": x.get("sources"), "published": x.get("published"),
                     "summary": x.get("summary"), "why_it_matters": "(analysis pending)",
                     "severity": None, "links": x.get("links")}
                    for x in a["articles"][:5]]

    sections = []
    sections.append(section("overview", "Executive Overview", "📊",
                            render_overview(ov, a)))
    sections.append(section("breaking", "Breaking News", "🚨",
                            render_breaking(breaking or []),
                            "The five most important stories this cycle"))
    sections.append(section("threats", "Active Threats", "⚔️",
                            render_grouped(a.get("active_threats", []), CATEGORY_ICONS, "category")))
    sections.append(section("vulns", "Vulnerability Intelligence", "🩹",
                            render_vuln_intel(a.get("vulnerabilities", [])),
                            "Analyst-curated CVEs & patches from this cycle's reporting"))

    kev_sub = ""
    if kev:
        kev_sub = (f'Catalog {kev.get("catalog_version", "?")} · {kev.get("total_count", "?")} total · '
                   f'{kev.get("recent_count", 0)} added in last {kev.get("window_days", "?")} days · '
                   f'source: CISA (rendered verbatim)')
    sections.append(section("kev", "CISA Known Exploited Vulnerabilities (KEV)", "🎯🔥",
                            render_kev(kev), kev_sub))

    nvd_sub = ""
    if nvd:
        nvd_sub = (f'{nvd.get("kept_count", 0)} High/Critical (CVSS ≥ {nvd.get("min_cvss", "?")}) '
                   f'of {nvd.get("total_in_window", "?")} published in last {nvd.get("window_days", "?")} days · '
                   f'source: NIST NVD')
    sections.append(section("nvd", "NVD — Latest High/Critical CVEs", "🗄️",
                            render_nvd(nvd), nvd_sub))

    msrc_sub = ""
    if msrc:
        msrc_sub = (f'{msrc.get("kept_count", 0)} most-recently added/revised Microsoft CVEs · '
                    f'source: MSRC Security Update Guide')
    sections.append(section("msrc", "Microsoft Security Response Center (MSRC)", "🪟",
                            render_msrc(msrc), msrc_sub))

    sections.append(section("actors", "Threat Actor Activity", "🎯",
                            render_actors(a.get("threat_actors", []))))
    sections.append(section("industry", "Industry Impact", "🏢",
                            render_grouped(a.get("industry_impact", []), INDUSTRY_ICONS, "industry")))
    sections.append(section("malware", "Malware Tracker", "🦠",
                            render_malware(a.get("malware", []))))
    sections.append(section("exploited", "Exploited Vulnerabilities", "💥",
                            render_exploited(a.get("exploited_vulns", [])),
                            "Confirmed exploited in the wild"))
    sections.append(section("iocs", "IOC Extraction", "🧬",
                            render_iocs(a.get("iocs", {})),
                            "Indicators are auto-extracted candidates — validate before blocking"))
    sections.append(section("mitre", "MITRE ATT&CK Mapping", "🗺️",
                            render_mitre(a.get("mitre", []))))
    sections.append(section("trends", "Trend Analysis", "📈",
                            render_trends(a.get("trends", []))))
    sections.append(section("recs", "Recommended Actions", "✅",
                            render_recs(a.get("recommendations", {}))))

    all_sources = list(a.get("sources", [])) + list(vulns_doc.get("sources", []))
    return PAGE.format(
        refresh=refresh,
        nav=nav,
        source_status=render_sources(all_sources),
        sections="".join(sections),
        year=refresh[:4] if refresh and refresh[0].isdigit() else "",
    )


# ---------------------------------------------------------------------------
# Template (self-contained; dark SOC theme, responsive, light-mode aware)
# ---------------------------------------------------------------------------
PAGE = r"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cyber Threat Intelligence Dashboard</title>
<style>
  :root {{
    --bg:#0a0e17; --bg2:#111725; --card:#151c2c; --card2:#1b2436;
    --line:#243049; --text:#e6ecf5; --muted:#8b98b0; --accent:#38bdf8;
    --crit:#ef4444; --high:#f97316; --med:#eab308; --low:#3b82f6; --ok:#22c55e;
    --shadow:0 1px 3px rgba(0,0,0,.4),0 8px 24px rgba(0,0,0,.25);
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:radial-gradient(1200px 600px at 80% -10%,#16233b 0,var(--bg) 60%);
    color:var(--text); font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
  a {{ color:var(--accent); text-decoration:none; }}
  a:hover {{ text-decoration:underline; }}
  code {{ font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-size:.86em;
    background:#0d1420; border:1px solid var(--line); padding:1px 6px; border-radius:5px; color:#a5d8ff; word-break:break-all; }}
  header.top {{ position:sticky; top:0; z-index:20; backdrop-filter:blur(10px);
    background:rgba(10,14,23,.82); border-bottom:1px solid var(--line); }}
  .top-inner {{ max-width:1400px; margin:0 auto; padding:14px 24px; display:flex;
    align-items:center; gap:16px; flex-wrap:wrap; }}
  .brand {{ font-weight:700; font-size:18px; letter-spacing:.3px; display:flex; align-items:center; gap:10px; }}
  .brand .dot {{ width:9px; height:9px; border-radius:50%; background:var(--ok);
    box-shadow:0 0 0 4px rgba(34,197,94,.15); animation:pulse 2.4s infinite; }}
  @keyframes pulse {{ 0%,100%{{opacity:1}} 50%{{opacity:.45}} }}
  .refresh {{ color:var(--muted); font-size:13px; margin-left:auto; }}
  .refresh b {{ color:var(--text); }}
  nav {{ max-width:1400px; margin:0 auto; padding:8px 24px; display:flex; gap:6px;
    overflow-x:auto; border-top:1px solid var(--line); }}
  nav a {{ white-space:nowrap; padding:6px 12px; border-radius:999px; font-size:13px;
    color:var(--muted); border:1px solid transparent; }}
  nav a:hover {{ color:var(--text); background:var(--card); text-decoration:none; border-color:var(--line); }}
  main {{ max-width:1400px; margin:0 auto; padding:8px 24px 80px; }}
  .source-status {{ padding:12px 0 0; display:flex; gap:8px; flex-wrap:wrap; }}
  .section {{ margin:34px 0; scroll-margin-top:120px; }}
  .sec-head {{ display:flex; align-items:baseline; gap:14px; margin:0 0 16px;
    padding-bottom:10px; border-bottom:1px solid var(--line); flex-wrap:wrap; }}
  .sec-head h2 {{ margin:0; font-size:20px; }}
  .sec-sub {{ margin:0; color:var(--muted); font-size:13px; }}
  /* stat tiles */
  .stat-row {{ display:grid; grid-template-columns:repeat(5,1fr); gap:14px; }}
  .stat {{ background:var(--card); border:1px solid var(--line); border-radius:14px;
    padding:20px; box-shadow:var(--shadow); position:relative; overflow:hidden; }}
  .stat::before {{ content:""; position:absolute; left:0; top:0; bottom:0; width:4px; background:var(--muted); }}
  .stat-total::before{{background:var(--accent)}} .stat-critical::before{{background:var(--crit)}}
  .stat-high::before{{background:var(--high)}} .stat-medium::before{{background:var(--med)}}
  .stat-low::before{{background:var(--low)}}
  .stat-num {{ font-size:34px; font-weight:800; line-height:1; }}
  .stat-critical .stat-num{{color:var(--crit)}} .stat-high .stat-num{{color:var(--high)}}
  .stat-medium .stat-num{{color:var(--med)}} .stat-low .stat-num{{color:var(--low)}}
  .stat-label {{ color:var(--muted); font-size:13px; margin-top:8px; text-transform:uppercase; letter-spacing:.5px; }}
  /* generic card */
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:14px;
    padding:18px; box-shadow:var(--shadow); }}
  /* breaking */
  .breaking-grid {{ display:grid; gap:14px; }}
  .breaking-card .card-head {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:8px; }}
  .rank {{ font-weight:800; color:var(--accent); font-size:15px; }}
  .ts {{ color:var(--muted); font-size:12px; margin-left:auto; }}
  .headline {{ margin:4px 0 8px; font-size:18px; line-height:1.35; }}
  .summary {{ margin:0 0 10px; color:#cfd8e8; }}
  .why {{ background:var(--card2); border-left:3px solid var(--accent); border-radius:0 8px 8px 0;
    padding:10px 12px; font-size:14px; color:#dbe4f2; }}
  .why-label {{ display:inline-block; font-weight:700; color:var(--accent); text-transform:uppercase;
    font-size:11px; letter-spacing:.6px; margin-right:6px; }}
  .card-foot {{ margin-top:10px; font-size:13px; }}
  .pill-row {{ display:flex; gap:6px; flex-wrap:wrap; }}
  .pill {{ background:#0d1626; border:1px solid var(--line); color:var(--muted);
    font-size:11px; padding:2px 9px; border-radius:999px; }}
  /* badges */
  .badge {{ display:inline-flex; align-items:center; gap:5px; font-size:12px; font-weight:600;
    padding:2px 9px; border-radius:6px; border:1px solid transparent; white-space:nowrap; }}
  .sev-critical {{ background:rgba(239,68,68,.14); color:#fca5a5; border-color:rgba(239,68,68,.4); }}
  .sev-high {{ background:rgba(249,115,22,.14); color:#fdba74; border-color:rgba(249,115,22,.4); }}
  .sev-medium {{ background:rgba(234,179,8,.14); color:#fde047; border-color:rgba(234,179,8,.4); }}
  .sev-low {{ background:rgba(59,130,246,.14); color:#93c5fd; border-color:rgba(59,130,246,.4); }}
  .sev-unknown {{ background:var(--card2); color:var(--muted); border-color:var(--line); }}
  .status-ok {{ background:rgba(34,197,94,.14); color:#86efac; border-color:rgba(34,197,94,.4); }}
  .status-danger {{ background:rgba(239,68,68,.14); color:#fca5a5; border-color:rgba(239,68,68,.4); }}
  .status-warn {{ background:rgba(234,179,8,.14); color:#fde047; border-color:rgba(234,179,8,.4); }}
  .status-neutral {{ background:var(--card2); color:var(--muted); border-color:var(--line); }}
  /* groups (details) */
  .group-grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(340px,1fr)); gap:14px; }}
  .group {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:6px 14px; }}
  .group summary {{ cursor:pointer; font-weight:700; padding:10px 0; list-style:none;
    display:flex; align-items:center; gap:8px; }}
  .group summary::-webkit-details-marker {{ display:none; }}
  .group-icon {{ font-size:16px; }}
  .count {{ margin-left:auto; background:var(--card2); color:var(--muted); font-size:12px;
    padding:1px 9px; border-radius:999px; border:1px solid var(--line); }}
  .group-list {{ margin:4px 0 12px; padding-left:2px; list-style:none; display:grid; gap:8px; }}
  .group-list li {{ font-size:14px; color:#cfd8e8; line-height:1.45; }}
  /* tables */
  .table-wrap {{ overflow-x:auto; border:1px solid var(--line); border-radius:12px; }}
  table {{ width:100%; border-collapse:collapse; min-width:640px; }}
  th,td {{ text-align:left; padding:11px 14px; border-bottom:1px solid var(--line); vertical-align:top; font-size:14px; }}
  thead th {{ background:var(--bg2); color:var(--muted); font-size:11px; text-transform:uppercase;
    letter-spacing:.6px; position:sticky; top:0; }}
  tbody tr:hover {{ background:var(--card2); }}
  tbody tr:last-child td {{ border-bottom:none; }}
  /* iocs */
  .ioc-grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(300px,1fr)); gap:14px; }}
  .ioc-block {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; }}
  .ioc-block h4 {{ margin:0 0 10px; font-size:14px; display:flex; align-items:center; gap:8px; }}
  .ioc-list {{ margin:0; padding:0; list-style:none; display:grid; gap:6px; max-height:280px; overflow:auto; }}
  .ioc-list li {{ font-size:13px; }}
  .ioc-ctx {{ color:var(--muted); font-size:12px; }}
  .algo {{ color:var(--muted); font-size:11px; text-transform:uppercase; margin-right:6px; }}
  /* mitre */
  .mitre-board {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(220px,1fr)); gap:12px; }}
  .mitre-col {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:12px; }}
  .mitre-col h4 {{ margin:0 0 10px; font-size:12px; text-transform:uppercase; letter-spacing:.5px; color:var(--accent); }}
  .mitre-chip {{ background:var(--card2); border:1px solid var(--line); border-radius:8px; padding:8px 10px; margin-bottom:8px; }}
  .mitre-story {{ display:block; color:var(--muted); font-size:12px; margin-top:4px; }}
  /* trends */
  .trend-grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(300px,1fr)); gap:14px; }}
  .trend-head {{ display:flex; align-items:center; gap:10px; margin-bottom:6px; }}
  .trend-head h4 {{ margin:0; font-size:15px; }}
  .trend-arrow {{ font-size:20px; font-weight:800; }}
  .trend-up {{ color:var(--crit); }} .trend-down {{ color:var(--ok); }} .trend-flat {{ color:var(--muted); }}
  .trend-card p {{ margin:0; color:#cfd8e8; font-size:14px; }}
  /* recs */
  .rec-grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:14px; }}
  .rec-card h4 {{ margin:0 0 10px; font-size:15px; }}
  .rec-card ol {{ margin:0; padding-left:20px; display:grid; gap:8px; }}
  .rec-card li {{ font-size:14px; color:#cfd8e8; }}
  .empty {{ color:var(--muted); font-style:italic; padding:16px; background:var(--card);
    border:1px dashed var(--line); border-radius:12px; }}
  footer {{ max-width:1400px; margin:0 auto; padding:24px; color:var(--muted); font-size:12px;
    border-top:1px solid var(--line); }}
  @media (max-width:820px) {{ .stat-row{{grid-template-columns:repeat(2,1fr)}} }}
  @media (prefers-color-scheme:light) {{
    html[data-theme="dark"] {{}} /* dashboard is dark-first by design */
  }}
</style>
</head>
<body>
<header class="top">
  <div class="top-inner">
    <div class="brand"><span class="dot"></span>THREAT INTELLIGENCE DASHBOARD</div>
    <div class="refresh">Last refresh: <b>{refresh}</b></div>
  </div>
  <nav>{nav}</nav>
</header>
<main>
  {source_status}
  {sections}
</main>
<footer>
  Generated by the Threat Intelligence Dashboard skill · Narrative feeds: BleepingComputer,
  The Hacker News, Krebs, CISA Advisories, CERT/CC, Project Zero, Google TAG, Cisco Talos, Unit 42,
  Rapid7, SANS ISC (+ any configured feeds) · Authoritative structured feeds: CISA KEV, NIST NVD,
  MSRC (rendered verbatim) · Indicators are auto-extracted candidates and must be validated before
  operational use. · &copy; {year}
</footer>
</body>
</html>"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Render analysis JSON -> SOC dashboard HTML")
    ap.add_argument("--input", default=os.path.join(HERE, "data", "analysis.json"))
    ap.add_argument("--vulns", default=os.path.join(HERE, "data", "raw_vulns.json"),
                    help="structured vuln feeds (KEV/NVD/MSRC) from fetch_vulns.py")
    ap.add_argument("--output", default=os.path.join(HERE, "data", "dashboard.html"))
    ap.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    args = ap.parse_args()

    try:
        with open(args.input, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as ex:
        print(f"[error] cannot read analysis input {args.input}: {ex}", file=sys.stderr)
        return 1

    # Structured vuln feeds are optional — the dashboard still renders without them.
    try:
        with open(args.vulns, "r", encoding="utf-8") as f:
            data["_vulns"] = json.load(f)
    except (OSError, json.JSONDecodeError) as ex:
        print(f"[warn] no structured vuln feed ({args.vulns}): {ex}; KEV/NVD/MSRC sections will be empty",
              file=sys.stderr)
        data["_vulns"] = {}

    htmlout = build_html(data)
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(htmlout)
    print(f"[done] dashboard -> {args.output}", file=sys.stderr)
    if args.open:
        webbrowser.open(f"file://{os.path.abspath(args.output)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
