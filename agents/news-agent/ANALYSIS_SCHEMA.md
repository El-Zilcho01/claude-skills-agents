# `analysis.json` schema

The contract between the analysis layer and `render_dashboard.py`. Every field is
optional and defaults to empty — the renderer skips/placeholders missing sections —
but field **names** must match exactly. Keep values concise; this feeds a UI.

> **Structured vuln feeds are NOT in this file.** The CISA KEV, NVD, and MSRC
> sections are rendered **verbatim** from `data/raw_vulns.json` (produced by
> `fetch_vulns.py`) and loaded automatically by the renderer. Do **not** transcribe
> KEV/NVD/MSRC rows into `analysis.json`. Instead, *cross-reference* them: if a news
> CVE is in `kev.all_cve_ids`, escalate that story's severity and populate the
> analyst tables below (`vulnerabilities`, `exploited_vulns`) with the ones that
> matter to this cycle's narrative. Set `exploited_vulns[].cisa_kev = "Yes"` for any
> CVE you confirmed against the KEV list.

```jsonc
{
  "generated_at": "2026-07-30T12:00:00+00:00",   // ISO-8601; copy from raw_articles.json
  "last_refresh": "2026-07-30T12:00:00+00:00",   // shown in the header
  "sources": [                                    // copy the health block from raw_articles.json
    { "name": "BleepingComputer", "url": "...", "status": "ok", "article_count": 15, "error": null }
  ],

  "overview": { "total": 49, "critical": 3, "high": 8, "medium": 20, "low": 18 },

  "breaking_news": [            // exactly the 5 most important; highest severity first
    {
      "headline": "…",
      "sources": ["BleepingComputer", "The Hacker News"],  // all pubs covering it
      "published": "2026-07-30T09:12:00+00:00",
      "summary": "2–3 sentence neutral summary.",
      "why_it_matters": "One sharp line on operational impact.",
      "severity": "Critical",                              // Critical|High|Medium|Low
      "links": ["https://…", "https://…"]                  // all relevant article links
    }
  ],

  "active_threats": [           // group key must be one of the categories below
    { "category": "Ransomware",
      "items": [ { "headline": "…", "summary": "…", "link": "https://…", "severity": "High" } ] }
    // categories: Ransomware, Zero-days, APT groups, Nation-state activity,
    //   Supply-chain attacks, Malware campaigns, Credential theft, Phishing,
    //   Cloud attacks, AI security, Critical infrastructure
  ],

  "vulnerabilities": [          // Vulnerability Intelligence table
    { "cve": "CVE-2026-12345", "severity": "Critical", "vendor": "Cisco",
      "exploitation_status": "Actively exploited", "patch_available": "Yes",
      "link": "https://…" }
  ],

  "threat_actors": [
    { "actor": "Volt Typhoon", "activity": "…", "malware": "…",
      "victim_industries": "Energy, Telecom", "countries": "US, UK",
      "link": "https://…" }
  ],

  "industry_impact": [          // group key = industry
    { "industry": "Healthcare",
      "items": [ { "headline": "…", "summary": "…", "link": "https://…" } ] }
    // industries: Education, Healthcare, Government, Finance, Manufacturing,
    //   Retail, Energy, Technology
  ],

  "malware": [
    { "name": "LockBit", "type": "Ransomware", "delivery": "Phishing / RDP",
      "targets": "Enterprise Windows", "detection": "Watch for … ; YARA/Sigma …" }
  ],

  "exploited_vulns": [          // confirmed exploited in the wild ONLY
    { "cve": "CVE-2026-12345", "vendor": "Ivanti", "cvss": 9.8,
      "known_exploitation": "Yes", "cisa_kev": "Yes", "patch_status": "Available",
      "link": "https://…" }
  ],

  "iocs": {                     // curated from candidate_indicators (drop publisher/CDN noise)
    "ips":       [ { "value": "203.0.113.4", "context": "C2 for X", "link": "https://…" } ],
    "domains":   [ { "value": "evil.example", "context": "phishing" } ],
    "urls":      [ { "value": "http://…" } ],
    "hashes":    { "sha256": ["…"], "sha1": ["…"], "md5": ["…"] },
    "registry_keys": [ "HKCU\\…" ],
    "filenames": [ "payload.dll" ]
  },

  "mitre": [                    // one entry per mapped technique
    { "tactic": "Initial Access", "technique": "T1566 Phishing",
      "story": "short story ref", "link": "https://attack.mitre.org/techniques/T1566/" }
    // tactics: Initial Access, Execution, Persistence, Privilege Escalation,
    //   Defense Evasion, Credential Access, Discovery, Lateral Movement,
    //   Collection, Exfiltration, Impact
  ],

  "trends": [
    { "theme": "Ransomware increase", "direction": "up",   // up|down|flat
      "analysis": "1–2 sentences with evidence from this cycle." }
  ],

  "recommendations": {          // 2–5 prioritized bullets each; omit empty roles
    "soc_analysts": ["…"],
    "vulnerability_management": ["…"],
    "incident_response": ["…"],
    "threat_hunting": ["…"],
    "system_administrators": ["…"]
  }
}
```

## Rendering conventions the renderer applies for you
- `severity` / `cvss` are auto color-coded (Critical→red … Low→blue; CVSS ≥9 red, ≥7 orange, ≥4 amber).
- `cisa_kev` / `known_exploitation` / `patch_*` accept `Yes/No/true/false/Available/None` and
  render as colored status badges.
- `cve` values auto-link to the NVD detail page.
- `direction` renders ↑ (red, worsening) / ↓ (green) / → (neutral).
- Any list left empty renders a tidy "nothing this cycle" placeholder — safe to omit.
