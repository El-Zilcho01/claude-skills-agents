# generate-report

Generate a fully populated HTML + PDF security audit report for an engagement, pulling all data from the engagement database.

## Usage
```
/generate-report <engagement_id>
```

If no engagement_id is provided, query the DB for active engagements and ask the user to choose one.

---

## Writing style — controlled language (applies to ALL prose in every section)

**Read `~/.claude/skills/controlled-language/SKILL.md` before Step 3 and apply it.** That file is
the single source of truth for the rules (adapted from ASD-STE100 and plainlanguage.gov): global
prose rules, STRICT and NARRATIVE rule sets, the calibrated evidence vocabulary, and the
one-term-per-concept vocabulary table. Do not restate those rules here — edit them there.

Report-specific application:
- Apply the **STRICT** rules to procedural/action fields: Remediation, Steps to Reproduce, Next
  Action, tactical Recommendations.
- Apply the **NARRATIVE** rules to the Executive Summary, Impact, and Root Cause.
- Passive (`osint`) engagements MUST NOT use "confirmed" (calibrated evidence vocabulary).
- These rules govern every section below; where a later section repeats a rule (e.g. Display
  normalization in the Findings section), the stricter statement wins.
- If the shared file is missing, stop and tell the operator — Step 3.5's linter still enforces
  the blocking subset, but the drafting rules must not be guessed.

---

## Step 0 — Prerequisites check

Read the operator config (use `$HOME` explicitly, not a bare `~` — `~` does not expand when quoted
or inside some non-interactive contexts, and `setup-soc` writes an absolute path; a `$SOC_CONFIG`
env override wins if set for non-default layouts):
```bash
cat "${SOC_CONFIG:-$HOME/SOC/.soc-config}" 2>/dev/null || echo "MISSING"
```

If the file does not exist:
> "SOC workspace is not set up. Please run `/setup-soc` first."

Stop immediately if config is missing.

If the file exists, parse it and set these variables for use in all subsequent steps:
- `SOC_DIR` — base workspace directory (e.g. `$SOC_DIR`)
- `SOC_DB` — full path to the SQLite database
- `SOC_OPERATOR_NAME` — operator's full name (for report cover)
- `SOC_OPERATOR_EMAIL` — operator's email (for report footer)
- `SOC_OPERATOR_ORG` — organization / SOC name (for report cover and footer)

Quick dependency check (weasyprint ships either as a CLI or an importable module — either counts):
```bash
if which weasyprint >/dev/null 2>&1 || python3 -c "import weasyprint" 2>/dev/null; then
  echo "weasyprint OK"
else
  echo "weasyprint MISSING"
fi
```

If weasyprint is missing:
> "weasyprint is not installed. Run `! pip3 install weasyprint` to install it, then retry."

---

## Step 1 — Load engagement data

Run all of these queries against `$SOC_DB`:

```sql
-- Engagement metadata (incl. rules of engagement)
SELECT id, name, client, sow_ref, start_date, end_date, type,
       poc_name, poc_contact, testing_window, stop_conditions, notes
FROM engagements WHERE id = <engagement_id>;

-- Scope entries
SELECT target, type, ports, authorized_by, notes
FROM scope WHERE engagement_id = <engagement_id>;

-- Exclusions
SELECT target, reason FROM exclusions WHERE engagement_id = <engagement_id>;

-- All findings ordered by severity
SELECT id, title, severity, cvss, cvss_vector, cvss4_vector, cve, cwe, attack_id, kev, epss,
       host, port, description, evidence, impact, reproduction, root_cause,
       remediation, detection_status, detection_evidence, status, found_date
FROM findings
WHERE engagement_id = <engagement_id>
ORDER BY CASE severity
  WHEN 'critical' THEN 1 WHEN 'high' THEN 2
  WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, found_date;

-- Hosts
SELECT ip, hostname, type, status, notes, discovered_at
FROM hosts WHERE engagement_id = <engagement_id>;
```

Severity counts needed for executive summary:
```sql
SELECT severity, COUNT(*) as count
FROM findings
WHERE engagement_id = <engagement_id> AND status = 'open'
GROUP BY severity;
```

Remediation status and retest data (drives the Retest & Remediation Status section):
```sql
-- Status breakdown across ALL findings (not just open)
SELECT status, COUNT(*) as count
FROM findings WHERE engagement_id = <engagement_id>
GROUP BY status;

-- Prior engagements for the same client (retest delta)
SELECT id, name, start_date, end_date
FROM engagements
WHERE client = (SELECT client FROM engagements WHERE id = <engagement_id>)
  AND id <> <engagement_id>
ORDER BY start_date DESC;
```

If the findings/engagements query errors with `no such column: impact` (or cvss_vector/cvss4_vector/cwe/attack_id/kev/epss/reproduction/root_cause/detection_status/detection_evidence/poc_name/poc_contact/testing_window/stop_conditions), the database predates the current schema. Tell the operator: "Run `/setup-soc` to migrate the findings table (non-destructive), then retry `/generate-report`." Do not silently drop the columns.

Detection-coverage counts (drives the Detection & Logging Coverage section — purple-team loop):
```sql
SELECT COALESCE(detection_status,'not-checked') AS detection_status, COUNT(*) AS count
FROM findings WHERE engagement_id = <engagement_id>
GROUP BY COALESCE(detection_status,'not-checked');
```

---

## Step 2 — Derive file name and paths

- Take the engagement `name` field (e.g. `"ACME Guest Network Audit — May 2026"`)
- Sanitize: replace spaces with `-`, remove `—` and special characters, collapse multiple hyphens
- Result example: `ACME-Guest-Network-Audit-May2026`
- HTML output: `$SOC_DIR/reports/<ClientShortName>/<sanitized-name>.html`
- PDF output:  `$SOC_DIR/reports/<ClientShortName>/<sanitized-name>.pdf`

---

## Step 3 — Build the HTML report

Write the full HTML file to the output path. Use the structure and CSS from `$SOC_DIR/report-templates/executive-clean-full.html` as the canonical template — copy the full `<style>` block verbatim, then populate the body sections with real data.

### Cover page
- Client/org name: use the `client` field from the engagements table
- Report title: derived from engagement `name`
- Authorized By: from the `authorized_by` field of the first scope entry
- Operator: `$SOC_OPERATOR_NAME`
- Organization: `$SOC_OPERATOR_ORG`
- Operator Email: `$SOC_OPERATOR_EMAIL`
- Engagement Type: from `type` field (capitalize it: `vuln-scan` → `Vulnerability Scan`)
- Scope: comma-separated list of `target` values from scope table
- SOW Reference: from `sow_ref` field
- Scan Date: from `start_date` field
- Report Date: today's date
- DOC-ID: `<ClientShortName>-<YYYYMM>` (e.g. `ACME-202605`)

### Document Control & Legal Notice
Render a compact block immediately after the cover, before the Executive Summary. Reuse `.data-table` for the revision history and `.posture-box` / `.note` for the notices — no new CSS. This mirrors the OWASP report introduction (version control + disclaimer).
- **Revision history** (`.data-table`, columns: Version, Date, Author, Description). Seed one row: `1.0 | <report date> | $SOC_OPERATOR_NAME | Initial release`. If the engagement `notes` field records prior revisions, add a row per revision.
- **Classification / distribution** — one line: "CONFIDENTIAL · TLP:AMBER — distribution limited to the authorizing party and named client personnel." (matches the cover classification banner). TLP:AMBER is the standard handling marker for reports shared on a need-to-know basis within the recipient organization; use TLP:RED only if the operator flags the engagement as highly sensitive.
- **Authorization & limitations disclaimer** (static) — this assessment was performed under the client's written authorization (cite `sow_ref` and `authorized_by`); activity was time-boxed to the engagement window and reflects posture only as of the scan date; findings are point-in-time and the absence of a finding is not a guarantee of security; no exploitation or active compromise was performed unless explicitly stated in scope.

### Table of Contents
Render a `.data-table` (columns: Section, Page — leave Page blank if page numbers aren't computed)
or a simple ordered list listing every top-level section and appendix that this report will actually
contain, in render order. Include only sections that are present for this engagement (e.g. omit
"Detection & Logging Coverage" and "Retest & Remediation Status" when those sections are suppressed).
A one-page-plus deliverable is expected to open with a contents list (OWASP report introduction).

### Executive Summary
Written for a non-technical leadership audience — plain business language, no tool names or jargon.
- Posture statement: write one sentence summarising the overall risk level based on the finding severity distribution. If there are critical findings, state "critical risk". If only high, "elevated risk". If only medium/low, "moderate risk". If info only, "low risk".
- **Key findings narrative** (2–4 sentences, `.field-text` or a `.posture-box`): summarise the most
  significant risks in business terms — what a real attacker could achieve and the consequence to the
  organization (data loss, service disruption, regulatory/compliance exposure) — naming the top
  finding refs. Do not restate every finding; lead with the highest-severity, highest-likelihood
  items (KEV/EPSS-flagged first). If there are no critical/high findings, say so plainly.
- Severity cards: populate counts from the severity COUNT query. Show 0 for any severity not present.
- Findings index table: one row per finding — ref (F-001, F-002...), title, severity badge, host, status.

### Retest & Remediation Status
Render this section **only if** at least one finding has a status other than `open` (e.g. `remediated`, `closed`, `accepted`, `retest-pending`) **or** a prior engagement exists for the same client (from the retest queries in Step 1). Otherwise omit it entirely. This satisfies the OWASP retest/remediation-tracking requirement.
- **Status summary**: a `.stat-row` (or `.data-table`) showing counts by status — open, remediated, accepted-risk, retest-pending, etc. — from the status-breakdown query.
- **Prior-engagement delta**: if prior engagements exist, name the most recent one and its dates, then a `.data-table` with columns: Finding ref, Title, Prior severity, Current status (Resolved / Still open / New this engagement / Risk accepted). Correlate recurring issues by title/host. If prior findings cannot be linked from the DB, state: "Prior-engagement findings not linked in the database — manual cross-reference required."
- Close with one sentence on the trend: whether posture improved, held, or regressed since the last assessment.

### Detection & Logging Coverage (purple-team)
Render this section **only if** at least one finding has `detection_status` other than
`not-checked` (i.e. `/validate-logs` was run for this engagement). Otherwise omit it entirely —
do not fabricate detection results. This closes the SOC feedback loop: for each active action
that produced a finding, was the activity **logged**, and did **detection fire**? (Operating
principle: "validate against logs — confirm activity was recorded / detection fired.") Reuse
`.stat-row` / `.data-table` / `.posture-box` — no new CSS.
- **Coverage summary** — a `.stat-row` (or `.data-table`) with counts from the
  detection-coverage query, using these labels:
  - **Alerted** — activity logged *and* a detection rule fired (best case).
  - **Logged, not alerted** — the event was recorded but no rule matched → a **detection-engineering gap**.
  - **Not logged** — no telemetry captured the activity → a **logging/visibility gap** (the more serious gap).
  - **Not checked** — not validated this engagement (exclude from the coverage percentage).
- **Coverage rate** — one line: `Alerted / (Alerted + Logged-not-alerted + Not-logged)` as a
  percentage, so the client sees what fraction of confirmed activity their stack would have caught.
- **Gap table** (`.data-table`, columns: Finding ref, Action / Technique, Detection status,
  Evidence / rule) — one row per finding whose `detection_status` is `logged` or `not-logged`
  (the gaps). Pull the rule name / event IDs / tool from `detection_evidence`. These gaps are
  themselves reportable observations — a `not-logged` critical action is a visibility finding the
  client should remediate alongside the technical findings.
- Close with one sentence framing detection posture (e.g. "The stack alerted on N of M validated
  actions; the un-alerted remainder are detection-engineering opportunities listed above.").

### Scope and Methodology
- **Standards alignment** (lead line): state that the assessment and this report follow recognised
  industry methodology — NIST SP 800-115 (technical testing), the OWASP Web Security Testing Guide,
  and PTES (Penetration Testing Execution Standard), with severity rated per CVSS (see Appendix C).
  Reference only the standards actually applicable to the engagement `type` (a passive `osint`
  engagement follows OSINT/recon methodology and NIST 800-115, not the full OWASP WSTG test set).
- Authorization note: pull `authorized_by` from scope table. If multiple entries, list all unique values.
- **Rules of engagement** (render each row only if the field is set; omit the line if empty):
  authorized testing window (`testing_window`), client point of contact (`poc_name`), emergency
  contact (`poc_contact`), and agreed stop conditions (`stop_conditions`). Present as a compact
  `.data-table` or `.info-card`. If none are set, write "Rules of engagement not recorded in the
  engagement record — confirm the SOW governs testing window and escalation."
- Scope targets: list each scope entry (target, type, ports, notes)
- Exclusions: list from exclusions table. If none, write "No exclusions recorded."
- Assessment phases: list the phases this engagement actually ran, drawn from the standard chain —
  Authorization, Passive OSINT Recon, Host Discovery, Service Enumeration, Web-layer Recon,
  Vulnerability Scanning, DNS Recon, Detection Validation (if `/validate-logs` ran), Reporting.
  Include only the phases the data supports; for a passive-only (`osint`) engagement, list just
  Authorization, Passive OSINT Recon, and Reporting.
- Constraints: state whether exploitation/active compromise was performed (from engagement `type`
  and finding evidence); Shodan may require hotspot on some networks; engagement window from
  `testing_window` (fall back to start_date/end_date if unset).

### Network Overview
- Stat row: total hosts from hosts table, count of distinct open ports across all findings, count of distinct hostnames, count of high-value assets (hosts with type = 'web-server', 'mail-gateway', 'vpn', 'directory', 'dns', 'admin-panel', 'firewall')
- Hosts table: one row per host from hosts table — ip, hostname(s), open ports (from findings for that host), classification (type field), last seen (discovered_at)
- DNS records: if any hosts have notes containing DNS record data, include them. Otherwise include a note: "DNS records not logged for this engagement — run dig recon and add to host notes."

### Findings section
Generate one finding card per row from the findings query. Number them F-001, F-002, etc. in order.

For each finding card use this structure:

```html
<div class="finding">
  <div class="finding-header fh-[c|h|m|l|i]">
    <div class="finding-header-left">
      <span class="finding-id">F-00N</span>
      <span class="finding-title">[title][<span class="cve-tag">CVE-XXXX-XXXXX</span> per cve][<span class="cve-tag">CWE-XXX</span> per cwe][<span class="tag">ATT&amp;CK TXXXX</span> per attack_id]</span>
    </div>
    <div class="finding-header-right">
      [<span class="sev-badge sb-c">KEV</span> ONLY if kev = 1]
      <span class="cvss-tag">CVSS [cvss value or "N/A"][ · EPSS [round(epss×100)]% if epss set]</span>
      <span class="sev-badge sb-[c|h|m|l|i]">[Severity]</span>
    </div>
  </div>
  <div class="finding-body">
    <div class="finding-mid">
      <div class="finding-field">
        <div class="field-label">Affected Host</div>
        <div class="field-host">[host]:[port] · [hostname if known]</div>
      </div>
      <div class="finding-field">
        <div class="field-label">CVSS 3.1 Vector</div>
        <div class="field-host">[cvss_vector or "—"]</div>
      </div>
    </div>
    [Render this full-width field ONLY if cvss4_vector is set; omit the whole block when empty:]
    <div class="finding-field">
      <div class="field-label">CVSS 4.0 Vector</div>
      <div class="field-host">[cvss4_vector]</div>
    </div>
    <div class="finding-mid">
      <div class="finding-field">
        <div class="field-label">Description</div>
        <div class="field-text">[description]</div>
      </div>
      <div class="finding-field">
        <div class="field-label">Evidence</div>
        <div class="evidence-block">[evidence — defanged & masked per hygiene rule]</div>
      </div>
    </div>
    <div class="finding-field">
      <div class="field-label">Business &amp; Technical Impact</div>
      <div class="field-text">[impact]</div>
    </div>
    <div class="finding-field">
      <div class="field-label">Steps to Reproduce</div>
      <div class="evidence-block">[reproduction — numbered, one step per line]</div>
    </div>
    <div class="finding-field">
      <div class="field-label">Root Cause</div>
      <div class="field-text">[root_cause]</div>
    </div>
    <div class="finding-field">
      <div class="field-label">Remediation</div>
      <div class="remediation-block">[remediation]</div>
    </div>
    [Render this field ONLY if detection_status is set and not 'not-checked'; omit the whole block otherwise:]
    <div class="finding-field">
      <div class="field-label">Detection</div>
      <div class="field-text">[Alerted | Logged, not alerted | Not logged] — [detection_evidence: rule name / event IDs / tool]</div>
    </div>
  </div>
</div>
```

Field sourcing and graceful fallbacks (findings created before the schema upgrade will have these columns empty — never leave a raw `NULL` or blank field in the report):
- **CWE tag** — render only if `cwe` is set. Same pill style as the CVE tag.
- **ATT&CK tag** — render only if `attack_id` is set. `attack_id` is a comma-separated list of MITRE ATT&CK technique IDs (e.g. `T1190,T1046`); render one `.tag` pill per ID as `ATT&CK T1190`. These let the client map findings to their detection coverage and pair naturally with the Detection & Logging Coverage section (Sigma rules carry ATT&CK tags).
- **KEV badge** — render the red `KEV` pill only if `kev = 1` (CISA Known Exploited). This is a prioritisation signal — mention it in the walkthrough for any finding that carries it.
- **EPSS** — if `epss` is set, append `· EPSS NN%` to the CVSS tag (exploitation probability). Omit the suffix if null.
- **CVSS 3.1 Vector** — print the stored `cvss_vector` string; if empty, show `—`.
- **CVSS 4.0 Vector** — render this full-width field **only if** `cvss4_vector` is set (CVSS 4.0 was published Nov 2023; many sources still emit 3.1 only). When empty, **omit the field entirely** — do not render a `—` placeholder for it. The `cvss` base-score number and severity badge already cover findings that have only a 3.1 or no vector.
- **Impact** — the single most important field. State what an attacker actually achieves against *this* asset/org (confidentiality/integrity/availability + business consequence), not a generic definition. If `impact` is empty, infer a one-line impact from the finding type and affected asset and prefix it with *"(inferred)"* so the operator knows to confirm it.
- **Steps to Reproduce** — reproducibility is the quality bar (PTES/OWASP): another tester should reproduce it from this alone. Render `reproduction` as numbered steps, one per line, defanging any hostile indicators. If empty, write "Not separately recorded — see Evidence."
- **Root Cause** — the underlying control failure (systemic vs symptomatic per NIST 800-115), not the symptom. If empty, infer briefly from the finding type and prefix with *"(inferred)"*.
- **Detection** — render only if `detection_status` is set and not `not-checked` (i.e. `/validate-logs` covered this finding). Map the value to a label — `alerted` → "Alerted", `logged` → "Logged, not alerted", `not-logged` → "Not logged" — and append `detection_evidence` (the rule name / event IDs / tool). Omit the field entirely when the finding was not detection-validated, so undetected-vs-not-checked is never conflated.

Severity CSS class mapping:
- critical → `fh-c`, `sb-c`
- high     → `fh-h`, `sb-h`
- medium   → `fh-m`, `sb-m`
- low      → `fh-l`, `sb-l`
- info     → `fh-i`, `sb-i`

#### Display normalization — never print raw DB tokens (apply everywhere severity/status is shown)
The database stores severity and status as lowercase machine tokens. In *all* human-facing text
(severity badges, findings index, executive summary, retest table, recommendations) render the
presentation label, never the raw token:
- **Severity:** `critical` → **Critical**, `high` → **High**, `medium` → **Medium**, `low` → **Low**,
  `info` → **Informational** (spell it out — never "Info"). Never emit a hybrid rating such as
  "Low-Medium"; every finding carries exactly one level from this scale.
- **Status:** `open` → **Open**, `remediated` → **Remediated**, `closed` → **Closed**,
  `accepted` → **Risk Accepted**, `retest-pending` → **Retest Pending**.
- **Dates:** render as `DD Mon YYYY` (e.g. `29 May 2026`) or ISO `YYYY-MM-DD` — pick one and use it
  consistently throughout the report; never a locale-ambiguous `05/29/26`.

#### Evidence hygiene — defang & mask (apply to every finding)
Sanitise all `description` and `evidence` text before writing it into the report so the deliverable can be handled and shared safely (OWASP: mask sensitive data; standard SOC practice: defang indicators):
- **Defang hostile / third-party indicators** so they are not clickable or resolvable: bracket the dots in malicious IPs and domains (`185[.]220[.]101[.]5`, `evil[.]example[.]com`) and neutralise URL schemes (`hxxps://…`). Do **not** defang the client's own in-scope hosts in the Affected Host field, host tables, or Appendix A — those must stay readable for remediation.
- **Mask secrets & PII**: redact passwords, API keys, tokens, session cookies, full PANs, and SSNs to a partial form (`AKIA****************`, `password: ****`, last 4 digits only). Keep just enough to be evidentially useful, never enough to reuse. Never reproduce a live credential in the deliverable.
- The first time you apply masking/defanging, emit one `.note` block under the Findings section header: "Hostile indicators are defanged and secrets/PII masked per handling policy; client in-scope hosts are shown unmodified for remediation."

### Positive Security Controls
Write 3–5 bullet points based on what was NOT found during the engagement — things that suggest good security hygiene. Use the hosts, findings, and scope data to infer these. Examples:
- If no RDP/SSH/Telnet found externally → minimal remote access exposure
- If HTTP redirects to HTTPS → TLS enforced
- If no database ports exposed → databases not publicly reachable
- If MX points to Google/Microsoft → enterprise mail filtering in place
- If no admin panels found → management interfaces not publicly exposed

### Recommendations
Present two tiers, tactical first, then strategic — this mirrors the standard OWASP/PTES split
between fixing individual findings and fixing the systemic causes.

**Tactical remediation** — one row per open finding, ordered by severity. Columns: Priority (P1 for critical, P2 for high, P3 for medium, P4 for low, P5 for info), Finding ref, Action (concise version of remediation — one sentence), Owner (infer from finding type: OS/infra → "Campus IT", web config → "Webmaster", app code → "Dev Team", DNS → "DNS Admin"), Timeline (critical: 24h, high: 1 week, medium: 30 days, low: 60 days, info: as needed).

**Strategic recommendations** — 3–6 bullet points (`.field-text` / existing list styling) addressing
the *root-cause patterns* behind the findings, not individual items. Derive them from the `root_cause`
values and recurring themes actually present in the data — e.g. clustered version-disclosure or
missing security headers → "establish a hardened web-server baseline and enforce it via configuration
management"; several unpatched services → "formalize a vulnerability-management and patch-SLA program";
exposed test/admin surfaces → "segment non-production and management interfaces off the public
internet"; missing MFA on external auth → "enforce phishing-resistant MFA on all internet-facing
authentication". Only raise a systemic recommendation the findings support; do not pad. Omit this
block entirely if there are no findings.

### Communication Triggers
A short block describing the conditions under which the operator must contact the client mid-engagement, rendered as a simple bulleted list (reuse the existing list styling from the template — no new CSS). If `poc_name`/`poc_contact` are set on the engagement, lead with a line naming the escalation contact (e.g. "Escalation contact: Jane Doe, IT Director — +1-555-0100 / soc@client.example"); otherwise write "Escalation contact: per SOW." If `stop_conditions` is set, fold those agreed conditions into the relevant triggers below. Always include these triggers, and make the first one engagement-aware:
- **Critical/High finding discovered:** notify the named point of contact immediately so it can be contained before the report is delivered. If the engagement produced any critical or high findings, append a parenthetical listing their refs (e.g. "(F-002)"); if none, state "none triggered this engagement."
- **Evidence of prior compromise:** stop testing and escalate to client security leadership to begin incident response — do not alter or clean up the affected system.
- **Testing causes instability or an outage:** pause activity and inform client IT operations before continuing.
- **Scope deviation:** if a live host, service, or data store appears to fall outside the authorized scope, halt and confirm with the authorizing party before proceeding.

### Secure Handling & Cleanup
A short static policy block, rendered as a bulleted list (reuse existing list styling). Always include:
- This report and all supporting evidence are stored encrypted at rest and shared only over an encrypted channel.
- Access is limited to the authorizing party and named client personnel on a need-to-know basis.
- Raw scan output and any collected credentials/data are retained for the retention window, then securely deleted. State the window as start_date to end_date + 90 days where the engagement dates are known; otherwise "90 days from report delivery."
- Any accounts, uploads, or test artifacts created during the engagement have been removed, and their removal verified.
- The operator retains no client data outside the SOC workspace after the retention window closes.

### Appendix A — Scan Coverage
- Port grid: use the standard 4-category port grid (Web, Remote Access, Mail, Directory/DB). Mark any port that appears in the findings as open in orange.
- DNS records: if available in host notes, list them. Otherwise note they were not recorded.

### Appendix B — Tools and Commands Used
- **Evidence-collection method (always include, lead line):** open the appendix with a one-paragraph attestation of *how* evidence was gathered, so the reader knows the confidence level. Classify the engagement:
  - **Passive-only** (no packets to target — e.g. OSINT engagements): state that all evidence was collected passively from third-party sources (RDAP, Certificate Transparency, Shodan's existing index, public DNS-over-HTTPS), that no active scanning/probing/exploitation was performed, and therefore host/service identities, versions, ports, and exposures are observations from public data and are **not actively confirmed**.
  - **Active/mixed** (packets sent to target — e.g. vuln-scan/pentest): state which phases were active (host discovery, service enumeration, banner grabbing) and that findings were confirmed by direct interrogation; note any that remain unconfirmed.
  Decide from the engagement `type` and the ports/methods recorded in scope and host/finding notes; if in doubt, describe exactly what the evidence shows rather than overclaiming.
- **Tool table:** columns Tool / Source, Purpose, and **Method** (mark each row Passive / Active / Local). Always include the standard tools appropriate to the engagement (e.g. Nmap, curl, OpenSSL — Active; Shodan, dig/DoH, crt.sh, RDAP — Passive; SOC DB — Local). Add any additional tools mentioned in host or finding notes. For a passive-only engagement, do not list active tools as if used — either omit them or note they were "not invoked."

### Appendix C — Risk Rating Methodology
Always include this appendix so severity ratings are defensible and reproducible (OWASP/NIST SP 800-115). Reuse `.data-table`; no new CSS.
- **Severity scale** — a table defining each level. Columns: Severity, CVSS range, Meaning.
  - Critical — 9.0–10.0 — Trivially exploitable; direct path to full compromise or sensitive-data loss. Fix immediately.
  - High — 7.0–8.9 — Exploitable under limited conditions; significant impact to confidentiality, integrity, or availability.
  - Medium — 4.0–6.9 — Exploitable under specific conditions or with meaningful mitigations; moderate impact.
  - Low — 0.1–3.9 — Limited impact or difficult to exploit; defence-in-depth.
  - Informational — N/A — No direct risk; hygiene, hardening, or observation.
- **Risk = Likelihood × Impact** — state that the assigned severity is the CVSS base adjusted for environmental context, and list the factors:
  - *Likelihood*: skill required, availability of public exploit code, network accessibility (internet-facing vs internal), authentication required, and KEV/EPSS signal.
  - *Impact*: confidentiality, integrity, availability, and business/regulatory consequence, weighted by asset value.
- Add one line: "CVSS base scores are technical only; where environmental context raises or lowers real-world risk, the assigned severity reflects that and the rationale is noted on the finding."

### Appendix D — Glossary & Acronyms
Always include a short glossary so a non-technical reader can follow the report (`.data-table`,
columns: Term, Definition; no new CSS). Include only terms and acronyms that actually appear in
*this* report — do not dump a generic list. Draw from the finding data and sections rendered. Define
each in one plain sentence. Common candidates: CVSS, CVE, CWE, KEV (CISA Known Exploited
Vulnerabilities), EPSS (Exploit Prediction Scoring System), MITRE ATT&CK, MFA, TLS/HTTPS, HSTS, CSP,
RFC 1918 (private addressing), SBC (Session Border Controller), and any protocol/product named in the
findings (e.g. OWA, SIP, F5 BIG-IP). Keep it to the terms in play.

---

## Step 3.5 — Pre-finalize style lint gate

Before rendering the PDF, lint the generated HTML against the controlled-language rules in
`~/.claude/skills/controlled-language/SKILL.md` (see "Writing style" above). This is the enforcement step for those rules — a report is not
finalized until it passes (or the operator explicitly waives a flag).

```bash
python3 "$SOC_DIR/report-templates/ste_lint.py" "$SOC_DIR/reports/<ClientShortName>/<sanitized-name>.html"
```

Interpret the output:
- **HYBRID-RATING and VOCAB are blocking.** A hybrid rating ("Low-Medium") or a banned synonym
  ("cert", "vuln", "recon" in prose, "publicly routable", etc.) must be fixed in the HTML, then
  re-lint, before continuing to Step 4. These are deterministic and never false-positive on prose.
- **ACRONYM, HEDGE, LENGTH, and PLAIN are warnings.** Review each: expand the acronym at first body
  use, replace ad-hoc hedges with the calibrated evidence vocabulary, split over-long sentences, and
  swap wordy phrases ("utilize", "in order to") for the suggested plain word.
  A warning may be waived when the flagged text is verbatim tool output (a banner, hostname, or
  certificate field) — those are exempt by the style rules. Note any waiver in the read-out.
- The **Gunning Fog** line is advisory (HTML markup inflates it): sanity-check that the Executive
  Summary reads at roughly grade 12, not that the whole document hits a number.
- **Optional — Vale (advisory, never blocking).** If `vale` is on PATH, also run
  `vale --config "$SOC_DIR/report-templates/vale/.vale.ini" "$SOC_DIR/reports/<ClientShortName>/<sanitized-name>.html"`
  and fix any clear wins it reports (wordiness, passive voice, inconsistent terms). Skip silently
  if Vale or its config is absent. Use the default `security` profile for `ste_lint.py` here —
  `--profile general` is for non-security writing and must not be used to pass this gate.

Do not skip this step. If `ste_lint.py` is missing, tell the operator to re-run `/setup-soc`
(which seeds the report-templates directory) and continue only after they confirm.

---

## Step 3.6 — Privacy-vault sanitize & audit (shareable copy only)

Applies **only** when the report (or text from it) will go beyond the authorizing party and named
client personnel — e.g. pasted to a model or third-party service, published as an Artifact, or sent
outside the engagement. Skip for the primary deliverable: it deliberately shows the client's
in-scope hosts unmodified for remediation (see "Evidence hygiene"), and tokenizing it would defeat
that. Never overwrite the primary HTML; write a separate `.shareable.html`. Confirm with the
operator before running if it is unclear who will receive the report.

Rules and caveats: `~/.claude/skills/soc-tooling-notes/SKILL.md` → "Privacy vault". Tool:
`~/tools/privacy-vault/privacy_vault.py` (pinned commit; do not update without re-vetting).

```bash
PV=~/tools/privacy-vault/privacy_vault.py
SESS="<engagement_id>"                       # must match ^[A-Za-z0-9_-]+$ — abort otherwise
IN="$SOC_DIR/reports/<ClientShortName>/<sanitized-name>.html"
OUT="$SOC_DIR/reports/<ClientShortName>/<sanitized-name>.shareable.html"

# 1. Encoding guard — sanitize-file reads UTF-8 and silently passes UTF-16 untouched.
file "$IN"                                   # if UTF-16: iconv -f UTF-16 -t UTF-8 to a temp copy first

# 2. One-time per engagement: scope + credentials. Redirect output — init prints real targets.
python3 "$PV" --session "$SESS" init $(targets from the scope table as --target flags) >/dev/null
python3 "$PV" --session "$SESS" register CRED - < <creds file, one per line>   # only if creds exist

# 3. Sanitize the copy (never `sanitize < file > out`).
python3 "$PV" --session "$SESS" sanitize-file "$IN" "$OUT"
echo "sanitize-file exit=$?"
python3 "$PV" audit "$OUT"                   # counts + line numbers only
```

Interpret the exit code:
- **0** — no leftover candidates found. This is not proof the file is clean (see below).
- **2** — leftover candidates (e.g. uppercase server names). Review them by line number, register
  the real ones with `register HOST_INTERNAL -`, re-run Step 3.
- **3** — refused (empty input/output, or output equals input); nothing was written. Fix the input.

Before the copy leaves: (a) confirm the pass actually worked — count placeholders in the output,
e.g. `grep -cE '\b[A-Z][A-Z_]+_[0-9]{3}\b' "$OUT"` must be > 0 on any report that names hosts. Do
**not** rely on `new_tokens` being non-empty: placeholders are stable per session, so a correct
re-run also reports `new_tokens: {}`. A UTF-16 input (tested 2026-10-24) exits 0 with
`new_tokens: {}` and leaves the file fully unsanitized, so the step 1 `file` check is mandatory;
(a2) encoded copies of a registered credential are masked only at the matching core, so partial
base64 can remain (an `Authorization: Basic …` value kept `c3ZjOlN1` = `svc:Su`). Remove or
hand-redact auth headers and encoded blobs from evidence before sanitizing, and grep the output for
`Basic `/`Bearer ` and long base64 runs; (b) search the shareable copy for the
engagement's known identifiers (client name, hosts, users, first names, ticket IDs) — personal
names in prose are not detected; (c) run a secret scanner for unregistered keys/tokens. Report the
result (exit code, leftovers reviewed, waivers) in the Step 6 read-out. Never run `status`, `init`
or `rehydrate` where a model reads the output. If the shareable copy is needed as PDF, render it
in Step 4 from the `.shareable.html` and name the file accordingly.

---

## Step 4 — Render PDF

```bash
mkdir -p $SOC_DIR/reports/<ClientShortName>   # one folder per client
weasyprint $SOC_DIR/reports/<ClientShortName>/<sanitized-name>.html \
           $SOC_DIR/reports/<ClientShortName>/<sanitized-name>.pdf
```

---

## Step 5 — Confirm output

Print a summary:
```
Report generated:
  HTML: $SOC_DIR/reports/<ClientShortName>/<sanitized-name>.html
  PDF:  $SOC_DIR/reports/<ClientShortName>/<sanitized-name>.pdf
  Findings: N (X critical, X high, X medium, X low, X info)
  Pages: [check PDF page count if possible]
```

Open the PDF automatically:
```bash
DISPLAY=:0 xdg-open $SOC_DIR/reports/<ClientShortName>/<sanitized-name>.pdf 2>/dev/null &
# macOS fallback:
open $SOC_DIR/reports/<ClientShortName>/<sanitized-name>.pdf 2>/dev/null &
```

---

## Step 6 — Findings debrief (operator read-out)

After generating the report, present a **numbered, finding-by-finding debrief** (a verbal read-out for
the operator — this is not a report heading; the report itself uses "Detailed Findings"). Don't just
point at the PDF. Go finding by finding (highest severity first): what it is, why it matters, and the
recommended action, defining any jargon and explaining the reasoning briefly (the operator is building
SOC skills). Close with the overall next actions (e.g. which findings to remediate first, what needs an
authorized active follow-up). Keep it scoped to what the engagement data actually contains.
