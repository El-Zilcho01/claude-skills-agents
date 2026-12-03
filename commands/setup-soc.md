# setup-soc

First-time setup wizard for the SOC workspace. Creates the directory structure, initializes the engagement database, installs dependencies, configures Shodan MCP, and writes operator config. Safe to re-run — all steps are idempotent.

## Usage
```
/setup-soc
```

No arguments required. Run once after installing the skill files.

---

## Step 1 — Collect operator info

Ask the user for the following using AskUserQuestion:
- **Full name** — appears on report cover pages
- **Email address** — appears in report footer
- **Organization / SOC name** — e.g. "SOC", "IT Security Team", "InfoSec"

Store these as variables for use throughout setup:
- `OPERATOR_NAME`
- `OPERATOR_EMAIL`
- `OPERATOR_ORG`

---

## Step 2 — Detect OS and home directory

```bash
echo "HOME=$HOME"
uname -s
cat /etc/os-release 2>/dev/null | grep -E "^(NAME|ID)=" | head -3
```

Determine:
- `HOME_DIR` — the resolved home directory path (never use `~`, always the absolute path)
- OS family: Debian/Ubuntu (`apt`), Arch (`pacman`), RHEL/Fedora (`dnf`), macOS (`brew`), WSL (treat as Debian)

Set `SOC_DIR=$HOME_DIR/OSINT` and `SOC_DB=$HOME_DIR/OSINT/osint-data.db`.

---

## Step 3 — Check and install nmap

```bash
which nmap 2>/dev/null && nmap --version 2>/dev/null | head -1
```

**If found:** note the version and proceed.

**If missing:** tell the user the correct install command for their OS:
- Debian/Ubuntu/WSL: `! sudo apt install -y nmap`
- Arch: `! sudo pacman -S --noconfirm nmap`
- RHEL/Fedora: `! sudo dnf install -y nmap`
- macOS: `! brew install nmap`

After the user runs the install, re-verify with `which nmap`.

Then check passwordless sudo for internal scans:
```bash
sudo -n nmap --version 2>/dev/null && echo "SUDO_OK" || echo "SUDO_NEEDS_PASSWORD"
```

If `SUDO_NEEDS_PASSWORD`: tell the user — "Internal scans use `sudo nmap`. Run `! sudo nmap --version` once to confirm your sudo access works when needed."

Record nmap status as `NMAP_OK=true/false`.

---

## Step 4 — Check and install weasyprint

```bash
which weasyprint 2>/dev/null || python3 -c "import weasyprint; print('weasyprint', weasyprint.__version__)" 2>/dev/null || echo "MISSING"
```

**If found:** note the version and proceed.

**If missing:** tell the user to run:
```
! pip3 install weasyprint
```
On macOS if that fails, suggest: `! brew install pango && pip3 install weasyprint`

After install, re-verify. Record `WEASYPRINT_OK=true/false`.

---

## Step 5 — Check the recon-mcp Shodan API key

Shodan enrichment is provided by the **`recon-mcp`** server (`shodan_host_lookup`,
`shodan_search`, `internetdb_lookup`) — there is **no** standalone `shodan` MCP server on this
setup. `recon-mcp` reads the Shodan key from the env var `$SHODAN_API_KEY` **or** the file
`~/.config/shodan/api_key`. Just verify the key is present:

```bash
if [ -n "$SHODAN_API_KEY" ]; then echo "KEY_SET (env)";
elif [ -s "$HOME/.config/shodan/api_key" ]; then echo "KEY_SET (file)";
else echo "KEY_MISSING"; fi
```

**If `KEY_SET`:** confirm `recon-mcp` is reachable by calling `mcp__recon-mcp__internetdb_lookup`
on IP `1.1.1.1` (keyless — proves the server is up), then `mcp__recon-mcp__shodan_host_lookup` on
`1.1.1.1` (proves the key works).
- Both succeed → mark `SHODAN_OK=true`, tell the user "recon-mcp Shodan lookups are working."
- InternetDB works but the keyed lookup errors → the key is missing/invalid; fall through to the
  `KEY_MISSING` guidance below.

**If `KEY_MISSING`:** tell the user:
> "Shodan enrichment needs a free Shodan API key. Sign up at https://account.shodan.io, then save
> the key so `recon-mcp` can read it:
> `mkdir -p ~/.config/shodan && printf '%s' '<YOUR_KEY>' > ~/.config/shodan/api_key && chmod 600 ~/.config/shodan/api_key`
> (No Claude Code restart needed — `recon-mcp` reads the file per call. InternetDB triage works
> keyless in the meantime.)"

Mark `SHODAN_OK=false` if no key is set, and note it in the final summary. Do **not** edit
`~/.claude.json` or add any `mcpServers` entry — the two configured servers (`mcpwn`, `recon-mcp`)
are all this workflow uses.

---

## Step 6 — Create directory structure

```bash
mkdir -p $SOC_DIR/scans $SOC_DIR/reports $SOC_DIR/report-templates
echo "Directories ready."
```

---

## Step 7 — Initialize SQLite database

Check whether the schema already exists:
```bash
python3 -c "
import sqlite3
conn = sqlite3.connect('$SOC_DB')
tables = [r[0] for r in conn.execute(\"SELECT name FROM sqlite_master WHERE type='table'\").fetchall()]
print('SCHEMA_EXISTS' if 'engagements' in tables else 'SCHEMA_MISSING')
print(tables)
conn.close()
"
```

If `SCHEMA_MISSING`, create all tables and views by running the DDL below against `$SOC_DB` with
the **`sqlite3` CLI** (or Python `sqlite3`, as used in Steps 7/7b) — there is no sqlite MCP server
on this setup. The whole schema can go in one `sqlite3 "$SOC_DB" <<'SQL' … SQL` heredoc; the
individual statements are:

**Table: engagements**
```sql
CREATE TABLE IF NOT EXISTS engagements (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT, client TEXT, sow_ref TEXT,
  start_date DATE, end_date DATE,
  type TEXT CHECK(type IN ('pentest','red-team','osint','vuln-scan','bug-bounty')),
  status TEXT DEFAULT 'active',
  poc_name TEXT,            -- client point of contact (name / role)
  poc_contact TEXT,         -- emergency contact: phone + email for mid-engagement escalation
  testing_window TEXT,      -- authorized window, e.g. "2026-05-20→27, weekdays 18:00-06:00 PT"
  stop_conditions TEXT,     -- agreed stop / deconfliction conditions (ROE)
  notes TEXT
)
```

**Table: scope**
```sql
CREATE TABLE IF NOT EXISTS scope (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id INTEGER REFERENCES engagements(id),
  target TEXT, type TEXT, ports TEXT,
  authorized_by TEXT,
  added_date DATE DEFAULT (date('now')),
  notes TEXT
)
```

**Table: exclusions**
```sql
CREATE TABLE IF NOT EXISTS exclusions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id INTEGER REFERENCES engagements(id),
  target TEXT, reason TEXT,
  added_date DATE DEFAULT (date('now'))
)
```

**Table: findings**
```sql
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id INTEGER REFERENCES engagements(id),
  scope_id INTEGER REFERENCES scope(id),
  title TEXT,
  severity TEXT CHECK(severity IN ('critical','high','medium','low','info')),
  cvss REAL, cvss_vector TEXT, cvss4_vector TEXT, cve TEXT, cwe TEXT,
  attack_id TEXT,           -- MITRE ATT&CK technique IDs, comma-separated (e.g. 'T1190,T1046')
  kev INTEGER DEFAULT 0, epss REAL,
  host TEXT, port INTEGER,
  description TEXT, evidence TEXT,
  impact TEXT, reproduction TEXT, root_cause TEXT, remediation TEXT,
  detection_status TEXT DEFAULT 'not-checked'
    CHECK(detection_status IN ('alerted','logged','not-logged','not-checked')),
  detection_evidence TEXT,
  status TEXT DEFAULT 'open',
  found_date DATE DEFAULT (date('now'))
)
```

**Table: hosts**
```sql
CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id INTEGER REFERENCES engagements(id),
  ip TEXT, hostname TEXT, type TEXT,
  status TEXT DEFAULT 'up',
  discovered_at DATETIME DEFAULT (datetime('now')),
  notes TEXT
)
```

**View: active_scope**
```sql
CREATE VIEW IF NOT EXISTS active_scope AS
  SELECT e.name AS engagement, e.client, e.end_date,
         s.target, s.type, s.ports, s.notes
  FROM scope s JOIN engagements e ON s.engagement_id = e.id
  WHERE e.status = 'active'
```

**View: open_findings**
```sql
CREATE VIEW IF NOT EXISTS open_findings AS
  SELECT e.client, e.name AS engagement, f.severity,
         f.title, f.host, f.port, f.cve, f.found_date
  FROM findings f JOIN engagements e ON f.engagement_id = e.id
  WHERE f.status = 'open'
  ORDER BY CASE f.severity
    WHEN 'critical' THEN 1 WHEN 'high' THEN 2
    WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END
```

Note: all DB access in this workflow is via the `sqlite3` CLI / Python `sqlite3` against
`$SOC_DB` directly — do not assume any sqlite MCP server.

---

## Step 7b — Migrate existing databases (idempotent)

If `SCHEMA_EXISTS`, the DB may predate the current schema — the enriched `findings` columns
(impact, reproduction, root cause, CVSS 3.1/4.0 vectors, CWE, ATT&CK technique IDs, KEV, EPSS,
detection status/evidence) and the `engagements` ROE columns (POC name/contact, testing window,
stop conditions). SQLite has no `ADD COLUMN IF NOT EXISTS`, so add each missing column only when
absent, across both tables. Run:

```bash
python3 -c "
import sqlite3
conn = sqlite3.connect('$SOC_DB'); cur = conn.cursor()
migrations = {
  'findings': {
    'cvss_vector':'TEXT', 'cvss4_vector':'TEXT', 'cwe':'TEXT', 'attack_id':'TEXT',
    'kev':'INTEGER DEFAULT 0', 'epss':'REAL',
    'impact':'TEXT', 'reproduction':'TEXT', 'root_cause':'TEXT',
    'detection_status':\"TEXT DEFAULT 'not-checked'\", 'detection_evidence':'TEXT',
  },
  'engagements': {
    'poc_name':'TEXT', 'poc_contact':'TEXT', 'testing_window':'TEXT', 'stop_conditions':'TEXT',
  },
}
added = []
for table, cols in migrations.items():
    existing = {r[1] for r in cur.execute(f'PRAGMA table_info({table})').fetchall()}
    for col, decl in cols.items():
        if col not in existing:
            cur.execute(f'ALTER TABLE {table} ADD COLUMN {col} {decl}'); added.append(f'{table}.{col}')
conn.commit(); conn.close()
print('MIGRATED:', added if added else 'nothing to add — schema current')
"
```

Adding a column is non-destructive: existing rows get NULL for the new fields, and `/generate-report` renders graceful fallbacks for any that are empty.

---

## Step 8 — Write operator config

Write the file `$SOC_DIR/.soc-config` with these exact contents (use the Write tool, resolved absolute paths — no `~`):

```
SOC_OPERATOR_NAME=<OPERATOR_NAME>
SOC_OPERATOR_EMAIL=<OPERATOR_EMAIL>
SOC_OPERATOR_ORG=<OPERATOR_ORG>
SOC_DIR=<HOME_DIR>/OSINT
SOC_DB=<HOME_DIR>/OSINT/osint-data.db
```

---

## Step 9 — Create report template

Check:
```bash
test -f $SOC_DIR/report-templates/executive-clean-full.html && echo "EXISTS" || echo "MISSING"
```

If MISSING, write the following HTML verbatim to `$SOC_DIR/report-templates/executive-clean-full.html`:

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Audit Report</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --navy:#1a2744; --navy-dark:#111b33; --blue:#2563eb; --blue-light:#bfdbfe;
    --red:#dc2626; --orange:#ea580c; --yellow:#ca8a04; --green:#16a34a;
    --slate:#64748b; --border:#e5e7eb; --bg:#f8fafc; --text:#1f2937;
    --text-muted:#6b7280; --mono:'Courier New',monospace;
  }
  body { font-family:'Segoe UI',system-ui,-apple-system,sans-serif; background:#e8ecf0; color:var(--text); font-size:14px; line-height:1.6; }
  .page { max-width:960px; margin:32px auto; background:#fff; border-radius:4px; overflow:hidden; }
  .cover { background:var(--navy); padding:0; position:relative; overflow:hidden; }
  .cover-accent { position:absolute; top:0; right:0; width:320px; height:320px; background:radial-gradient(circle at top right,rgba(37,99,235,0.25),transparent 70%); pointer-events:none; }
  .cover-topbar { background:var(--blue); height:5px; }
  .cover-inner { padding:56px 72px 48px; position:relative; }
  .cover-org { display:flex; align-items:center; gap:14px; margin-bottom:48px; }
  .cover-org-icon { width:40px; height:40px; border-radius:8px; background:rgba(255,255,255,0.1); display:flex; align-items:center; justify-content:center; font-size:18px; color:#fff; }
  .cover-org-name { font-size:15px; font-weight:700; color:#fff; }
  .cover-org-sub { font-size:12px; color:var(--blue-light); margin-top:1px; }
  .cover-classification { position:absolute; top:56px; right:72px; background:var(--red); color:#fff; font-size:10px; font-weight:800; letter-spacing:0.15em; padding:5px 16px; border-radius:3px; text-transform:uppercase; }
  .cover-title { font-size:34px; font-weight:300; color:#fff; line-height:1.25; margin-bottom:10px; }
  .cover-title strong { font-weight:800; display:block; }
  .cover-subtitle { font-size:15px; color:var(--blue-light); margin-bottom:48px; }
  .cover-divider { height:1px; background:rgba(255,255,255,0.1); margin-bottom:36px; }
  .cover-meta { display:grid; grid-template-columns:1fr 1fr 1fr; gap:28px; }
  .cover-meta-item .key { font-size:10px; text-transform:uppercase; letter-spacing:0.14em; color:rgba(255,255,255,0.4); margin-bottom:5px; }
  .cover-meta-item .val { font-size:13px; color:#fff; font-weight:500; }
  .cover-meta-item .val.mono { font-family:var(--mono); font-size:12px; color:var(--blue-light); }
  .cover-bottom { background:#111b33; padding:16px 72px; display:flex; justify-content:space-between; align-items:center; border-top:1px solid rgba(255,255,255,0.08); }
  .cover-bottom span { font-size:11px; color:rgba(255,255,255,0.35); }
  .cover-bottom .doc-id { color:var(--blue-light); font-family:var(--mono); font-size:11px; }
  .section { padding:56px 72px; border-bottom:1px solid var(--border); }
  .section:last-child { border-bottom:none; }
  .section-header { display:flex; align-items:flex-start; gap:16px; margin-bottom:32px; }
  .section-num { background:var(--navy); color:#fff; font-size:12px; font-weight:700; padding:4px 10px; border-radius:4px; min-width:36px; text-align:center; margin-top:2px; }
  .section-title { font-size:20px; font-weight:700; color:var(--navy); }
  .section-subtitle { font-size:13px; color:var(--slate); margin-top:3px; }
  p { margin-bottom:16px; font-size:14px; line-height:1.75; color:#374151; }
  p:last-child { margin-bottom:0; }
  .sev-cards { display:flex; gap:12px; margin:28px 0; }
  .sev-card { flex:1; border-radius:10px; padding:20px 16px; text-align:center; border:1px solid var(--border); }
  .sev-card .num { font-size:36px; font-weight:800; line-height:1; }
  .sev-card .lbl { font-size:10px; text-transform:uppercase; letter-spacing:0.12em; font-weight:700; margin-top:6px; }
  .sc{background:#fef2f2;} .sc .num,.sc .lbl{color:var(--red);}
  .sh{background:#fff7ed;} .sh .num,.sh .lbl{color:var(--orange);}
  .sm{background:#fefce8;} .sm .num,.sm .lbl{color:var(--yellow);}
  .sl{background:#f0fdf4;} .sl .num,.sl .lbl{color:var(--green);}
  .si{background:#f8fafc;} .si .num,.si .lbl{color:var(--slate);}
  .posture-box { background:var(--bg); border:1px solid var(--border); border-left:4px solid var(--blue); border-radius:0 8px 8px 0; padding:20px 24px; margin-bottom:24px; }
  .posture-box p { margin:0; font-size:14px; }
  .data-table { width:100%; border-collapse:collapse; font-size:13px; margin:16px 0 24px; }
  .data-table th { background:var(--navy); color:#fff; padding:11px 16px; text-align:left; font-size:11px; font-weight:600; letter-spacing:0.04em; }
  .data-table td { padding:11px 16px; border-bottom:1px solid var(--border); vertical-align:top; }
  .data-table tr:last-child td { border-bottom:none; }
  .data-table tr:nth-child(even) td { background:var(--bg); }
  .data-table tr:hover td { background:#eff6ff; }
  .info-grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin:16px 0 24px; }
  .info-card { background:var(--bg); border:1px solid var(--border); border-radius:8px; padding:20px 22px; }
  .info-card .ic-title { font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:0.12em; color:var(--navy); margin-bottom:10px; }
  .info-card ul { list-style:none; padding:0; }
  .info-card ul li { font-size:13px; color:#374151; padding:4px 0; border-bottom:1px solid var(--border); display:flex; align-items:baseline; gap:8px; }
  .info-card ul li:last-child { border-bottom:none; }
  .info-card ul li::before { content:'›'; color:var(--blue); font-weight:700; }
  .stat-row { display:flex; gap:16px; margin:20px 0 28px; }
  .stat-box { flex:1; background:var(--bg); border:1px solid var(--border); border-radius:8px; padding:18px 20px; text-align:center; }
  .stat-box .s-num { font-size:28px; font-weight:800; color:var(--navy); }
  .stat-box .s-lbl { font-size:11px; color:var(--slate); text-transform:uppercase; letter-spacing:0.1em; margin-top:4px; }
  .finding { border:1px solid var(--border); border-radius:8px; overflow:hidden; margin-bottom:14px; }
  .finding-header { padding:10px 16px; display:flex; align-items:center; justify-content:space-between; gap:12px; }
  .fh-c{background:#fef2f2;border-bottom:1px solid #fecaca;}
  .fh-h{background:#fff7ed;border-bottom:1px solid #fed7aa;}
  .fh-m{background:#fefce8;border-bottom:1px solid #fef08a;}
  .fh-l{background:#f0fdf4;border-bottom:1px solid #bbf7d0;}
  .fh-i{background:#f8fafc;border-bottom:1px solid var(--border);}
  .finding-header-left { display:flex; align-items:center; gap:10px; flex:1; min-width:0; }
  .finding-id { font-size:10px; font-weight:700; color:var(--slate); letter-spacing:0.1em; white-space:nowrap; }
  .finding-title { font-size:14px; font-weight:700; color:#111827; }
  .finding-header-right { display:flex; align-items:center; gap:10px; flex-shrink:0; }
  .sev-badge { padding:3px 12px; border-radius:20px; font-size:10px; font-weight:800; text-transform:uppercase; letter-spacing:0.08em; color:#fff; white-space:nowrap; }
  .sb-c{background:var(--red);} .sb-h{background:var(--orange);} .sb-m{background:var(--yellow);}
  .sb-l{background:var(--green);} .sb-i{background:var(--slate);}
  .cvss-tag { font-size:11px; color:var(--slate); font-family:var(--mono); white-space:nowrap; }
  .finding-body { padding:10px 16px; }
  .finding-field { margin-bottom:8px; }
  .finding-field:last-child { margin-bottom:0; }
  .finding-mid { display:flex; gap:12px; margin-bottom:8px; }
  .finding-mid .finding-field { flex:1; min-width:0; margin-bottom:0; }
  .field-label { font-size:9px; font-weight:700; text-transform:uppercase; letter-spacing:0.14em; color:var(--slate); margin-bottom:3px; }
  .field-host { font-family:var(--mono); font-size:12px; color:var(--blue); }
  .field-text { font-size:12px; color:#374151; line-height:1.55; }
  .evidence-block { background:#1e293b; border-radius:5px; padding:8px 12px; font-family:var(--mono); font-size:11px; color:#94a3b8; line-height:1.5; white-space:pre-wrap; word-break:break-word; height:100%; }
  .remediation-block { background:#f0fdf4; border:1px solid #bbf7d0; border-radius:5px; padding:7px 12px; font-size:11px; color:#14532d; line-height:1.5; }
  .cve-tag { display:inline-block; background:#eff6ff; border:1px solid #bfdbfe; color:var(--blue); font-size:10px; font-family:var(--mono); padding:1px 6px; border-radius:4px; margin-left:6px; }
  .control-item { display:flex; gap:14px; padding:14px 18px; border-bottom:1px solid var(--border); align-items:flex-start; }
  .control-item:last-child { border-bottom:none; background:none; }
  .control-item:nth-child(odd) { background:var(--bg); }
  .control-check { width:22px; height:22px; background:#dcfce7; border-radius:50%; display:flex; align-items:center; justify-content:center; flex-shrink:0; margin-top:1px; }
  .control-check::after { content:'✓'; font-size:12px; font-weight:700; color:var(--green); }
  .control-title { font-size:13px; font-weight:600; color:#111827; margin-bottom:2px; }
  .control-desc { font-size:12px; color:var(--text-muted); line-height:1.5; }
  .rec-table { width:100%; border-collapse:collapse; font-size:13px; margin:16px 0; }
  .rec-table th { background:var(--navy); color:#fff; padding:12px 16px; text-align:left; font-size:11px; font-weight:600; letter-spacing:0.04em; }
  .rec-table td { padding:13px 16px; border-bottom:1px solid var(--border); vertical-align:top; line-height:1.5; }
  .rec-table tr:nth-child(even) td { background:var(--bg); }
  .rec-table tr:hover td { background:#eff6ff; }
  .pri-badge { display:inline-block; padding:3px 10px; border-radius:4px; font-size:11px; font-weight:700; }
  .pri-1{background:#fef2f2;color:var(--red);} .pri-2{background:#fff7ed;color:var(--orange);}
  .pri-3{background:#fefce8;color:var(--yellow);} .pri-4{background:#f0fdf4;color:var(--green);}
  .pri-5{background:#f8fafc;color:var(--slate);}
  .appendix { background:var(--bg); }
  .port-grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin:16px 0 24px; }
  .port-card { background:#fff; border:1px solid var(--border); border-radius:8px; padding:18px 20px; }
  .port-card .pc-title { font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:0.12em; color:var(--navy); margin-bottom:12px; }
  .port-list { font-family:var(--mono); font-size:12px; color:#374151; line-height:1.8; }
  .port-open { color:var(--orange); font-weight:700; }
  .cmd-block { background:#1e293b; border-radius:6px; padding:14px 18px; margin:12px 0 20px; font-family:var(--mono); font-size:12px; color:#7dd3fc; line-height:1.7; }
  .cmd-comment { color:#475569; }
  .tool-table { width:100%; border-collapse:collapse; font-size:13px; margin:16px 0; }
  .tool-table th { background:var(--navy); color:#fff; padding:10px 16px; text-align:left; font-size:11px; font-weight:600; }
  .tool-table td { padding:10px 16px; border-bottom:1px solid var(--border); }
  .tool-table tr:nth-child(even) td { background:#fff; }
  .report-footer { background:#111b33; color:rgba(255,255,255,0.35); padding:20px 72px; display:flex; justify-content:space-between; align-items:center; font-size:11px; }
  .report-footer .footer-center { color:rgba(255,255,255,0.5); font-family:var(--mono); }
  .report-footer a { color:var(--blue-light); text-decoration:none; }
  @page { size:letter; margin:0.25in 0.55in; }
  @media print {
    body { background:#fff; }
    .page { max-width:100%; margin:0; border-radius:0; }
    .cover-inner { padding:36px 32px 32px; }
    .cover-bottom { padding:12px 32px; }
    .section { padding:28px 32px; }
    .report-footer { padding:14px 32px; }
    .cover { page-break-after:always; break-after:always; }
    .section-start { page-break-inside:avoid; break-inside:avoid; }
    .finding { page-break-inside:avoid; break-inside:avoid; }
    .posture-box { page-break-inside:avoid; break-inside:avoid; }
    .sev-cards { page-break-inside:avoid; break-inside:avoid; }
    .control-item { page-break-inside:avoid; break-inside:avoid; }
    tr { page-break-inside:avoid; break-inside:avoid; }
  }
  code { font-family:var(--mono); font-size:12px; background:#f1f5f9; padding:1px 6px; border-radius:3px; color:#0f172a; }
  .tag { display:inline-block; background:#eff6ff; border:1px solid #bfdbfe; color:var(--blue); font-size:11px; padding:2px 8px; border-radius:4px; margin:2px; font-family:var(--mono); }
  .note { background:#fffbeb; border:1px solid #fde68a; border-radius:6px; padding:12px 16px; font-size:12px; color:#92400e; margin:16px 0; }
</style>
</head>
<body>
<!-- Template used by /generate-report — body is generated dynamically -->
</body>
</html>
```

---

## Step 9b — Seed the report style linter

`/generate-report` Step 3.5 runs this linter as a blocking style gate, so it must exist in the
report-templates directory. Check:

```bash
test -f $SOC_DIR/report-templates/ste_lint.py && echo "EXISTS" || echo "MISSING"
```

If MISSING, write the following verbatim to `$SOC_DIR/report-templates/ste_lint.py` (then `chmod +x` it):

```python
#!/usr/bin/env python3
"""STE / plain-language linter for security reports (generate-report Step 3.5 gate).

Checks a report (Markdown or the generated HTML) against the 'Writing style — controlled
language' rules:
  - sentence length (descriptive <= 25 words)
  - banned synonyms (one-term-per-concept vocabulary)
  - hybrid severity ratings (e.g. Low-Medium)
  - ad-hoc hedging instead of the calibrated evidence vocabulary
  - acronyms whose first use is not expanded at or before that point ("Full Name (ACR)")
  - Gunning Fog readability estimate for the document body

Skips fenced code blocks; table rows (| ... |) are treated as verbatim data and
exempted from vocab/sentence/hedge checks (the rating check still runs). HYBRID-RATING
and VOCAB flags are blocking; ACRONYM/HEDGE/LENGTH/PLAIN are warnings; Gunning Fog is advisory
(HTML markup inflates it).

Profiles (--profile):
  security (default) - the full report gate above: security vocabulary + hybrid-rating checks
                       (blocking) and the fixed security acronym list.
  general            - for non-security writing (memos, emails, cover letters, docs): drops the
                       security vocabulary and hybrid-rating checks, auto-detects acronyms instead
                       of using the fixed list, and never exits non-zero (all flags are warnings).

Run:  python3 ste_lint.py [--profile security|general] <report.md|report.html> [...]
"""
import argparse, re, sys

BANNED = {
    # exempt the 'Cert Spotter' proper noun (the certspotter CT service)
    r"\bcert\b(?!ificate)(?! Spotter)": "certificate",
    r"\bvuln\b(?!-)": "vulnerability",          # keep the 'vuln-scan' engagement-type token
    r"\bvulns\b": "vulnerability(-ies)",
    r"\bcreds\b": "credential(s)",
    r"\brecon\b(?!-)": "reconnaissance / enumerate",   # keep the 'recon-mcp' tool name
    r"\bbox\b": "host",
    r"\bmachine\b": "host",
    r"\binternet-routable\b": "internet-facing",
    r"\bpublicly routable\b": "internet-facing",
}
# 'dev' handled separately so a hostname like dev.example.edu is exempt.
DEV = re.compile(r"\bdev\b(?!\.)", re.I)

HEDGES = [r"almost certainly", r"\bprobably\b", r"\blikely\b", r"\bmay indicate\b",
          r"\btypically\b", r"\bpresumably\b", r"\bshould be\b(?= )"]

# hyphenated single-finding hybrids only (Low-Medium); slashed enumerations
# like "Critical/High: 0 new" are legitimate compound labels and are NOT flagged.
HYBRID = re.compile(r"\b(low|medium|high|critical)-(low|medium|high|critical)\b", re.I)

# plain-word substitutions (Federal Plain Language Guidelines / ASD-STE100 simple words) — warnings.
PLAIN = {
    r"\butiliz(e|es|ed|ing|ation)\b": "use",
    r"\bcommenc(e|es|ed|ing)\b": "start / begin",
    r"\bfacilitat(e|es|ed|ing)\b": "help / make easier",
    r"\bin order to\b": "to",
    r"\bprior to\b": "before",
    r"\bsubsequent to\b": "after",
    r"\bin the event that\b": "if",
    r"\bat this point in time\b": "now",
    r"\bdue to the fact that\b": "because",
    r"\bin excess of\b": "more than",
    r"\bendeavou?r\b": "try",
    r"\bleverag(e|es|ed|ing)\b": "use",
    r"\bperform an analysis\b": "analyze",
    r"\bmake a determination\b": "decide",
}

# security profile: acronyms we expect expanded at first body use.
ACRONYMS = ["XST", "SBC", "SCCP", "SAN", "KEV", "OWA", "MFA", "HSTS", "CSP", "XSS", "SIP"]
# general profile: auto-detected acronyms (2-6 capitals) minus ones every reader knows.
AUTO_ACR = re.compile(r"\b[A-Z][A-Z0-9]{1,5}\b")
COMMON_ACR = {"OK", "AM", "PM", "US", "UK", "EU", "UN", "USA", "ID", "IT", "TV", "PC", "CEO",
              "CFO", "CTO", "CISO", "HR", "FAQ", "PDF", "URL", "HTML", "CSS", "USB", "GPS",
              "PS", "TBD", "ASAP", "UTC", "API", "DNS", "IP", "TCP", "UDP", "HTTP", "HTTPS",
              "SQL", "VPN", "OS", "CPU", "RAM", "AI", "IO", "CSV", "JSON", "XML", "MB", "GB",
              "TB", "KB", "NOTE", "WARNING", "CAUTION", "TODO", "I", "A"}

VOWELS = "aeiouy"
def syllables(word):
    word = word.lower().strip(".,;:!?()")
    if not word: return 1
    count, prev = 0, False
    for ch in word:
        v = ch in VOWELS
        if v and not prev: count += 1
        prev = v
    if word.endswith("e") and count > 1: count -= 1
    return max(count, 1)

def strip_md(text):
    text = re.sub(r"`[^`]*`", " ", text)
    text = re.sub(r"\*\*|\*|__|_|#+|>", " ", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    return text

def clean_html(text):
    """Strip <style>/<script>/comments (preserving line count) and tags/entities so the
    linter checks visible prose only — CSS/JS/markup tokens (box-sizing, class names,
    border-box, …) never reach the matchers and can't false-positive as VOCAB."""
    blanks = lambda m: "\n" * m.group(0).count("\n")
    text = re.sub(r"<!--.*?-->", blanks, text, flags=re.S)
    text = re.sub(r"<style\b[^>]*>.*?</style>", blanks, text, flags=re.S | re.I)
    text = re.sub(r"<script\b[^>]*>.*?</script>", blanks, text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)              # remaining tags -> space
    for a, b in (("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&nbsp;", " "),
                 ("&quot;", '"'), ("&#39;", "'"), ("&mdash;", "—"), ("&middot;", "·")):
        text = text.replace(a, b)
    return re.sub(r"&[a-zA-Z#0-9]+;", " ", text)      # any other entity -> space

def read_text(path):
    """Read a report as prose. HTML is de-tagged first so the checks see only what a
    reader sees; Markdown is returned as-is (its own fence/table logic runs in load())."""
    raw = open(path, encoding="utf-8", errors="replace").read()
    if path.lower().endswith((".html", ".htm")) or re.search(r"<html|<style|<body", raw, re.I):
        return clean_html(raw)
    return raw

def load(path):
    """Return list of (lineno, is_table, clean_text, raw) for non-fenced lines."""
    rows, in_fence = [], False
    for i, raw in enumerate(read_text(path).splitlines(), 1):
        if raw.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        rows.append((i, raw.lstrip().startswith("|"), strip_md(raw), raw))
    return rows

def acronym_flags(rows, profile="security"):
    """Flag an acronym whose first prose use has no expansion at or before it.
    Plural-aware: 'SANs' counts as a use/expansion of 'SAN'."""
    flags = []
    if profile == "general":
        seen = []
        for _, tbl, clean, _ in rows:
            if tbl:
                continue
            for a in AUTO_ACR.findall(clean):
                if a not in COMMON_ACR and not a.isdigit() and a not in seen:
                    seen.append(a)
        acronyms = seen
    else:
        acronyms = ACRONYMS
    for acr in acronyms:
        use_re = re.compile(rf"\b{acr}s?\b")
        # expansion = 'ACR (Full Name)' or 'Full Name (ACR)' (either plural form)
        exp_re = re.compile(rf"\b{acr}s?\s*\(|\([^)]*\b{acr}s?\b[^)]*\)")
        first_use = next((ln for ln, tbl, clean, _ in rows if not tbl and use_re.search(clean)), None)
        first_exp = next((ln for ln, tbl, clean, _ in rows if not tbl and exp_re.search(clean)), None)
        if first_use is not None and (first_exp is None or first_exp > first_use):
            flags.append((first_use, "ACRONYM", f"'{acr}' first use without 'Full Name ({acr})' expansion at/before this point"))
    return flags

def main(path, profile="security"):
    rows = load(path)
    flags = list(acronym_flags(rows, profile))
    body_words = body_sents = body_complex = 0
    security = profile == "security"

    # rating check must run on ALL lines (even tables), so re-scan for HYBRID.
    if security:
        for i, raw in enumerate(read_text(path).splitlines(), 1):
            for m in HYBRID.finditer(raw):
                flags.append((i, "HYBRID-RATING", f"'{m.group(0)}' — use one severity level"))

    for i, is_table, clean, raw in rows:
        if is_table:
            continue
        if security:
            for pat, sug in BANNED.items():
                m = re.search(pat, clean, re.I)
                if m:
                    flags.append((i, "VOCAB", f"{m.group(0)!r} -> use '{sug}'"))
            if DEV.search(clean):
                flags.append((i, "VOCAB", "'dev' -> use 'development' (hostnames exempt)"))
        for pat, sug in PLAIN.items():
            m = re.search(pat, clean, re.I)
            if m:
                flags.append((i, "PLAIN", f"{m.group(0)!r} -> use '{sug}'"))
        for h in HEDGES:
            m = re.search(h, clean, re.I)
            if m:
                flags.append((i, "HEDGE", f"{m.group(0)!r} — use calibrated evidence term"))
        for sent in re.split(r"(?<=[.!?])\s+", clean.strip()):
            words = re.findall(r"[A-Za-z][A-Za-z'-]*", sent)
            if len(words) < 3:
                continue
            body_sents += 1
            body_words += len(words)
            body_complex += sum(1 for w in words if syllables(w) >= 3)
            if len(words) > 25:
                flags.append((i, "LENGTH", f"{len(words)}-word sentence (>25) — split it"))

    flags.sort(key=lambda f: (f[0], f[1]))
    print(f"== {path} (profile: {profile}) ==")
    if body_sents:
        fog = 0.4 * (body_words / body_sents + 100 * body_complex / body_words)
        print(f"Body: {body_sents} sentences, avg {body_words/body_sents:.1f} words/sentence, "
              f"Gunning Fog ~{fog:.1f}")
    counts = {}
    for _, cat, _ in flags:
        counts[cat] = counts.get(cat, 0) + 1
    print("Flags:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none")
    print("-" * 70)
    for ln, cat, msg in flags:
        print(f"  L{ln:<4} [{cat}] {msg}")
    print()
    # exit non-zero if any BLOCKING flag present (for CI / gate use); general has none.
    return 1 if any(c in ("HYBRID-RATING", "VOCAB") for _, c, _ in flags) else 0

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="STE / plain-language linter")
    ap.add_argument("--profile", choices=("security", "general"), default="security",
                    help="security (default): full report gate; general: non-security writing")
    ap.add_argument("paths", nargs="+", metavar="FILE")
    args = ap.parse_args()
    rc = 0
    for p in args.paths:
        rc |= main(p, args.profile)
    sys.exit(rc)
```

---

## Step 10 — Generate CLAUDE.md

**Guard — never clobber an existing `CLAUDE.md`.** This file is often hand-maintained after setup (extra phases, resource lists, operator preferences), so a re-run of `/setup-soc` must not silently overwrite it. Check first:
```bash
if [ -f "$SOC_DIR/CLAUDE.md" ]; then echo "EXISTS"; else echo "ABSENT"; fi
```
- If **ABSENT** — write the template below.
- If **EXISTS** — **do not overwrite.** Tell the user:
  > "`$SOC_DIR/CLAUDE.md` already exists and may contain hand-maintained edits — leaving it untouched. Diff it against the current template and merge manually if you want the latest defaults; I can write the fresh template to `$SOC_DIR/CLAUDE.md.new` for side-by-side comparison if you'd like."
  Only write `$SOC_DIR/CLAUDE.md.new` (never the live file) if the user asks. Do not proceed to overwrite under any circumstances without explicit user confirmation.

When writing (ABSENT case, or a user-confirmed refresh), write `$SOC_DIR/CLAUDE.md`. Substitute `<OPERATOR_NAME>`, `<OPERATOR_EMAIL>`, `<OPERATOR_ORG>`, `<SOC_DIR>`, and `<SOC_DB>` with the values collected in Steps 1–2:

````markdown
# <OPERATOR_ORG> — Claude Code Workspace

## Team Context

- **Operator:** <OPERATOR_NAME>
- **Email:** <OPERATOR_EMAIL>
- **Organization:** <OPERATOR_ORG>

All scanning must be authorized in writing before starting.

---

## MCP Tool Stack

Two MCP servers are configured — nothing else. Verify with
`jq -r '.mcpServers|keys[]' ~/.claude.json`. There is **no** `fetch`/`filesystem`/`sqlite`/
`playwright`/`nmap`/`shodan` MCP server; use the built-in Read/Write/Edit/Bash tools, and the
`sqlite3` CLI for the engagement DB.

| Server | Agent | Purpose |
|---|---|---|
| `recon-mcp` | blue (passive) | WHOIS/ASN, DoH DNS, passive DNS, CT-log subdomains, Shodan/InternetDB exposure, CVE lookup/search, wayback, urlscan, VirusTotal, reverse-WHOIS — all third-party reads |
| `mcpwn` | red (active) | Containerized offensive tools: nmap, gobuster, ffuf, httpx, sqlmap, nuclei, subfinder, katana, gowitness, msfconsole, msfvenom |

**API keys:** `recon-mcp` reads each key from `$<SVC>_API_KEY` **or** `~/.config/<svc>/api_key`.
Shodan needs a key (`~/.config/shodan/api_key`); `virustotal_lookup` and `reverse_whois`
error until their keys are added (`~/.config/{virustotal,whoxy}/api_key`, `chmod 600` — no restart
needed). `urlscan` works keyless.

**Shodan note:** Some institutional networks block Shodan. If you get a connection error, switch
to a mobile hotspot and retry — or fall back to keyless `internetdb_lookup` / the `censys` CLI.

**Engagement DB:** SQLite at `<SOC_DB>` — query via the `sqlite3` CLI (`Bash`), not an MCP server.

---

## Engagement Database

**Path:** `<SOC_DB>`

### Schema

```sql
-- 5 tables: engagements, scope, exclusions, findings, hosts
-- 2 views:  active_scope, open_findings
-- Run /setup-soc to initialize
```

### Common Queries

```sql
SELECT id, name, client, status FROM engagements WHERE status = 'active';
SELECT * FROM open_findings;
SELECT ip, hostname, type, status FROM hosts WHERE engagement_id = ?;
```

---

## Scanning Procedure

### Phase 1 — Authorization Check
Confirm written authorization. Verify IP ownership:
```bash
curl -s "https://rdap.arin.net/registry/ip/<IP>" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('name'), d.get('handle'))"
```

### Phase 2 — Scope DB Setup
Capture the rules of engagement up front (PTES pre-engagement): who to call, the authorized
testing window, and the agreed stop conditions — the report and the mid-engagement escalation
path depend on these being recorded, not improvised.
```sql
INSERT INTO engagements (name, client, sow_ref, start_date, end_date, type,
                         poc_name, poc_contact, testing_window, stop_conditions)
VALUES ('Engagement Name', 'Client', 'SOW-REF', date('now'), date('now','+7 day'), 'vuln-scan',
        'Jane Doe, IT Director', '+1-555-0100 / soc@client.example',
        'weekdays 18:00-06:00 PT, 2026-05-20 to 2026-05-27',
        'Stop and call POC on: evidence of prior compromise, any outage/instability, or a host that appears out of scope.');

INSERT INTO scope (engagement_id, target, type, ports, authorized_by, notes)
VALUES (last_insert_rowid(), '10.0.0.0/24', 'cidr', 'all', 'Name, Title', 'notes');
```

### Phase 3 — Passive OSINT Recon
Run BEFORE any active packets. Prefer the `recon-mcp` MCP tools — all passive, no direct target contact.
```
whois_lookup                        # registrar, org, ASN ownership (RDAP)
dns_lookup                          # LIVE current A/AAAA/MX/TXT/NS via DoH
ct_log_subdomains                   # subdomain discovery via Certificate Transparency
shodan_search / shodan_host_lookup  # exposed services, tech stack, open ports
cve_lookup / cve_search             # pre-map known CVEs to observed tech
```
Also check manually:
- **Passive DNS history** — SecurityTrails / DNSDB (historical records; `dns_lookup` returns *current* DoH results only)
- **Passive subdomain enum** — `subfinder`, `amass enum -passive` (public datasets only — no resolution against target)
- **Google dorking** — `site:` / `filetype:` / `inurl:` queries; use `cache:` or Wayback so you never fetch a target-hosted page
- **CT logs** — crt.sh
- **Breach data** — HIBP / dehashed
- **Public repos** — GitHub / GitLab (leaked keys, config, internal hostnames)
- **Employee footprint** — LinkedIn, job postings

**⚠ Passivity boundary:** this phase stays passive only while you read *third-party* data. It becomes ACTIVE the moment you resolve enumerated subdomains against the target's NS, trigger a Shodan On-Demand Scan, or fetch a target-hosted URL. Do not cross that line until Phase 4.

**Capture:** tech stack, exposed services, credential leaks, forgotten subdomains, cloud misconfigs → log to `hosts` / `findings`.

### Phase 4 — Host Discovery
- **Internal:** `sudo nmap -sn <range>`
- **External:** `nmap -sn -Pn --max-retries 1 <range>`

### Phase 5 — Service Enumeration
**Use the stealth template — never aggressive timing.** Engagement environments have IPS/IDS. The **slow timing (`-T2`), scan-delay, and rate cap** are the real stealth levers — they keep the sweep under volume/rate-based detection and avoid getting blocked mid-scan. Fragmentation (`-f --mtu 24`) is a minor supplement (it splits the initial SYN; modern IDS reassemble fragments, and it doesn't apply to the `-sV` probes), not the primary control. This matches the stealth template in the Resource Master List (Phase 2 — Live Probing) below and the `/scan-subnet` skill.
```bash
sudo nmap -sS -Pn -T2 -f --mtu 24 --scan-delay 500ms --max-rate 50 \
  --version-intensity 2 -sV --open \
  -p 22,23,25,80,110,135,139,143,389,443,445,465,500,587,993,995,1194,1443,1723,\
2083,2087,2096,3306,3389,4443,4500,5060,5061,5900,8080,8443,8888,9090,9443,10443 \
  <target>
```
(This is the canonical **external** 35-port set — see "Standard Port Lists" below. For internal
targets add the FTP/DNS/AD/DB additions; `/scan-subnet` Step 3 carries both templates.)
`-sV` performs active version/banner detection during the scan. Keep the `-sS -T2 -f --mtu 24 --scan-delay 500ms --max-rate 50` flags intact; do not swap in `-T4`/`--min-rate` "fast" timing.

### Phase 6 — Banner Grabbing
Confirm service/version banners on all live hosts before CVE mapping. Feeds directly into vuln research.
```bash
# HTTP/HTTPS — run on every host with 80/443/8080/8443 open
curl -skI -L http://<host>        # response headers, Server: banner
curl -skI -L https://<host>

# TLS cert + SAN inspection (also surfaces vhosts/subdomains)
openssl s_client -connect <host>:443 -servername <host> </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -ext subjectAltName

# Generic TCP banner (SSH, SMTP, FTP, etc.) — read the greeting the service sends
nc -nv -w3 <host> <port>
```
**Passive alternative** (no packets to target): pull existing banners from Shodan/Censys via the recon-mcp `shodan_host_lookup` / `internetdb_lookup` tools, the `censys` CLI, or https://www.shodan.io/.

### Phase 7 — Fingerprinting & CVE Correlation
Turn banners/versions into ranked, evidence-backed findings.
```bash
nmap -O -Pn <host>          # OS detection
```
- Map each service `product/version` → CVEs via the `cve_search` / `cve_lookup` MCP tools; cross-check https://nvd.nist.gov/ and the CISA KEV catalog.
- Correlate: subdomains → open ports, cloud vs on-prem, exposed dev/staging environments.
- Record on each finding, so `/generate-report` can render a defensible card: `cve`, `cwe`, `cvss` (base score), `cvss_vector` (full CVSS 3.1 string) **and** `cvss4_vector` (CVSS 4.0 vector where the source provides one — 4.0 was published Nov 2023 and many sources still emit 3.1 only, so leave it empty rather than guessing), `kev` (1 if in the CISA KEV catalog), and `epss` (0–1 exploitation probability from https://www.first.org/epss/).
- Also capture the three narrative fields every quality finding needs: `impact` (what an attacker achieves against *this* asset/org, not a generic definition), `reproduction` (numbered steps another tester can follow), and `root_cause` (the underlying control failure — systemic vs symptomatic).

### Phase 8 — Validation
Reduce false positives before reporting.
- Re-run key scans with different flags/timing; cross-check with a second tool (e.g. `nuclei` vs `nikto`).
- Confirm the service is genuinely reachable/vulnerable — rule out load-balancer or WAF masking.
- Where the target is internal, corroborate findings against logs.
- Tag each finding: **confirmed / false-positive / needs-review**.

### Phase 9 — Report
```
/generate-report <engagement_id>
```

---

## Authorization Rules

1. **Never scan without written authorization**
2. **Exclude personal devices** by default
3. **Sudo nmap** is available for internal scans

---

## Standard Port Lists

**Canonical set — single source of truth. Keep `/scan-subnet` Step 3 and the Phase 5 template above in sync with this.**

### External Scan (35 ports)
Web: 80, 443, 8080, 8443, 8888, 9090, 9443
Mail: 25, 110, 143, 465, 587, 993, 995
Remote Access: 22, 23, 3389, 5900
Windows / Directory / File: 135, 139, 389, 445
VoIP (SIP): 5060, 5061
Database: 3306
VPN / Mgmt: 500, 4500, 1194, 1723, 4443, 10443, 1443, 2083, 2087, 2096

### Internal Additions (48 ports total)
FTP / DNS: 21, 53
Active Directory: 88 (Kerberos), 464 (kpasswd), 636 (LDAPS), 3268 (GC), 5985 / 5986 (WinRM)
Other services: 161 (SNMP), 5432 (PostgreSQL), 6379 (Redis), 9100 (print), 27017 (MongoDB)

---

## Report Convention

**Skill:** `/generate-report <engagement_id>`
**Output:** `<SOC_DIR>/reports/`
**Template:** `<SOC_DIR>/report-templates/executive-clean-full.html`
**PDF renderer:** weasyprint

---

## Resource Master List

Full reference: `<SOC_DIR>/resources.md`

### Phase 1 — OSINT (Passive)

#### IP / Network Intel
| Resource | Purpose |
|---|---|
| https://www.arin.net/ | WHOIS / IP ownership / ASN lookups |
| https://www.abuseipdb.com/ | IP reputation, abuse reports |
| https://ipchicken.com/ | Quick external IP check |
| https://brax.me/geo/ | IP geolocation |
| https://mxtoolbox.com/ | MX, DNS, blacklist checks |
| https://www.nslookup.io/ | DNS record lookups |
| https://dnsdumpster.com/ | DNS recon, subdomain discovery |
| https://censys.com/ | Internet-wide host/cert scanning *(API key needed)* |
| https://www.shodan.io/ | Internet-wide banner/service/port search *(API key needed)* |
| `https://api.hackertarget.com/reversedns/?q=<ip>` | Reverse DNS on live hosts |

#### Domain / WHOIS
| Resource | Purpose |
|---|---|
| https://lookup.icann.org/en | Authoritative WHOIS via ICANN |
| https://www.whois.com/whois/ | General WHOIS lookups |

#### Passive Recon / OSINT
| Resource | Purpose |
|---|---|
| https://urlscan.io/ | Scan/screenshot URLs, passive history |
| https://web.archive.org/ | Wayback Machine, historical snapshots |
| https://epieos.com/ | Email/username OSINT |
| https://whatsmyname.app/ | Username enumeration across platforms |
| https://www.osint.industries/ | Social/contact OSINT aggregator |
| https://www.maltego.com/ | Link-analysis OSINT platform |
| https://pentester.com/ | Recon/enumeration toolset |
| https://haveibeenpwned.com/ | Credential exposure in known data breaches |

#### Threat Intel / Reputation
| Resource | Purpose |
|---|---|
| https://www.virustotal.com/ | File/URL/IP/domain malware scanning |
| https://www.abuseipdb.com/ | IP abuse history |
| https://www.crowdstrike.com/adversaries/ | Threat actor profiles and TTPs |
| https://unit42.paloaltonetworks.com/ | Threat intelligence research |
| https://microsoft.com/en-us/corporate-responsibility/customer-security-trust/microsoft-threatanalysis-center | Nation-state threat actor tracking (MTAC) |

---

### Phase 2 — Live Probing (Active Scanning)

| Tool | Usage |
|---|---|
| **nmap** | Stealth template: `-sS -T2 -f --mtu 24 --scan-delay 500ms --max-rate 50 -sV` |
| **curl** | Header grabs: `curl -skI -L <target>` — run on all hosts with ports 80/443 |
| **openssl** | Cert inspection: `openssl s_client -connect <host>:443` |
| **dig / nslookup** | DNS queries, zone transfer attempts |

---

### Phase 3 — Google Dorking

| Resource | Purpose |
|---|---|
| https://www.exploit-db.com/google-hacking-database | GHDB — dork syntax reference |

**Operators:** `site:` `filetype:` `inurl:` `intitle:` `intext:` `cache:`

---

### Phase 4 — Vulnerability Scanning

#### CLI Tools
| Tool | Usage |
|---|---|
| **nuclei** | Template-based vuln scanner — CVEs, misconfigs, exposed panels |
| **nikto** | Web server vulnerability and misconfiguration scanner |
| **enum4linux-ng** | SMB/NetBIOS/Windows enumeration |
| **ffuf** | Web fuzzer for directory and parameter discovery |
| **gobuster** | Directory and DNS subdomain bruteforce |

#### CVE / Vuln Research
| Resource | Purpose |
|---|---|
| https://www.cve.org/ | Official CVE list |
| https://nvd.nist.gov/ | NVD, CVSS scores, patch info |
| https://www.nist.gov/ | NIST standards and frameworks |
| https://cwe.mitre.org/ | CWE weakness classifications |
| https://vuldb.com/ | Vulnerability database with exploit context |
| https://www.exploit-db.com/ | Public exploits database (Offensive Security) |
| https://www.cisa.gov/known-exploited-vulnerabilities-catalog | CISA KEV — CVEs confirmed exploited in the wild; prioritize for patching |

---

### Phase 5 — Exploitation

| Tool | Usage |
|---|---|
| **Metasploit** (`msfconsole`) | Exploit framework, payload generation and delivery |
| **impacket** | Protocol attack scripts: `psexec.py`, `secretsdump.py`, `wmiexec.py`, `GetUserSPNs.py` |
| **evil-winrm** | WinRM shell for Windows remote exploitation |
| **responder** | LLMNR/NBT-NS poisoning, NTLMv2 hash capture |

---

### Phase 6 — Post-Exploitation

| Tool | Usage |
|---|---|
| **hashcat** | GPU-accelerated password cracking — NTLM, NTLMv2, Kerberos, bcrypt |
| **John the Ripper** | CPU-based password cracking and hash identification |
| **PEASS-ng** (`linpeas.sh` / `winpeas.exe`) | Local privilege escalation enumeration |

---

### Phase 7 — Reporting / Security News

| Resource | Purpose |
|---|---|
| https://www.bleepingcomputer.com/ | Vuln disclosures, malware analysis, breach news |
| https://thehackernews.com/ | Cybersecurity news and CVE coverage |
| https://krebsonsecurity.com/ | Investigative breach reporting |
| https://www.darkreading.com/ | Security industry news and analysis |
| https://www.securityweek.com/ | Security news, vulnerability coverage |
````

---

## Step 11 — Print setup summary

```
╔══════════════════════════════════════════════════════════╗
║              SOC Workspace Setup Complete                ║
╠══════════════════════════════════════════════════════════╣

  Directory:   <SOC_DIR>/
  Database:    <SOC_DB>         ✓ schema initialized
  Template:    <SOC_DIR>/report-templates/executive-clean-full.html
  Config:      <SOC_DIR>/.soc-config
  CLAUDE.md:   <SOC_DIR>/CLAUDE.md

  Operator:    <OPERATOR_NAME>
  Email:       <OPERATOR_EMAIL>
  Org:         <OPERATOR_ORG>

  nmap:        ✓ <version>   /  ✗ install required
  weasyprint:  ✓ <version>   /  ✗ install required
  Shodan key:  ✓ working (recon-mcp)  /  ✗ no key (~/.config/shodan/api_key)

╚══════════════════════════════════════════════════════════╝

Next steps:
  1. Create an engagement and add authorized scope to the DB
  2. /osint-recon <id> <domain_or_ip>          (passive first)
  3. /scan-subnet <id> <subnet> <internal|external>   (auto-offered at the end of step 2 — see below)
  4. /validate-logs <id> <evtx_or_pcap>        (if defender telemetry was captured — purple-team)
  5. /generate-report <id>

If any tool showed ✗, fix it before running scans.
If the Shodan key was just added at `~/.config/shodan/api_key`, no restart is needed — recon-mcp reads it per call.
```
