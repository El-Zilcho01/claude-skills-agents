# validate-logs

Purple-team detection-validation pass for a SOC engagement. Given the active findings recorded
by `/scan-subnet` and a set of defender telemetry (Windows EVTX and/or a network pcap) captured
during the engagement window, determine — for each action that produced a finding — whether the
activity was **logged** and whether **detection fired**, then record the result on each finding so
`/generate-report` can render the Detection & Logging Coverage section.

This closes the SOC feedback loop: red performs an action → blue confirms the stack saw it. A
confirmed action that was **not logged** (visibility gap) or **logged but not alerted**
(detection-engineering gap) is itself a reportable observation.

## Usage
```
/validate-logs <engagement_id> <evidence_path> [finding_id]
```
- `<evidence_path>` — a directory of `.evtx` files, a single `.evtx`, or a `.pcap`/`.pcapng`.
- `[finding_id]` — optional; validate just one finding instead of all active findings.

**Examples:**
```
/validate-logs 2 ~/scans/coc_20260726/evtx/
/validate-logs 3 ~/scans/coc_20260726/capture.pcap
/validate-logs 2 ~/scans/coc_20260726/evtx/ 47
```

If any argument is missing, query the DB for active engagements / their findings and ask the user
to supply the missing values before proceeding.

---

## Step 0 — Prerequisites & rule refresh

Read the operator config:
```bash
cat ~/SOC/.soc-config 2>/dev/null || echo "MISSING"
```
If missing: "SOC workspace is not set up. Run `/setup-soc` first." — then stop. Otherwise parse
`SOC_DIR`, `SOC_DB`, and operator identity as in the other skills.

Detect the evidence type and confirm the triage tools are present (skip gracefully what's absent):
```bash
for t in chainsaw hayabusa zeek suricata jq; do which "$t" >/dev/null 2>&1 && echo "$t OK" || echo "$t MISSING"; done
```
Full inventory + exact invocations live in `~/scans/TOOLING.md`.

**Standing rule — update detection content before triage** (rules go stale fast):
```bash
git -C ~/sigma pull                 # SigmaHQ rules for chainsaw
hayabusa --version 2>&1 | head -2   # hayabusa version: report only; do NOT run `hayabusa update-rules` (network, hard-resets /opt/hayabusa/rules); updates are operator-run
stat -c 'hayabusa rules last modified: %y' /opt/hayabusa/rules   # rule date: if stale, tell the operator
sudo suricata-update                # ET Open network rules (only if a pcap is in scope)
```
Only refresh what this run needs (EVTX vs pcap).

---

## Step 1 — Load the actions to validate

```sql
SELECT id, title, severity, host, port, description, reproduction, detection_status
FROM findings
WHERE engagement_id = <engagement_id>
  AND severity <> 'info'          -- info assets aren't "actions"; validate real findings
  [AND id = <finding_id>]          -- only if a finding_id was given
ORDER BY found_date;
```
Each finding's `reproduction` / `description` / `host` / `port` tells you **what action to look
for** in the telemetry (e.g. "SMB null-session enum against 10.0.0.10", "nuclei probe of
/actuator", "responder poisoning on the segment"). Build a short list: *(finding id → observable
signature to search for — source IP, target host/port, URI, account, technique)*.

> **Scope note:** you are reading defender-side logs the client provided for their own hosts —
> passive w.r.t. the target. No active probing here; this is a blue-team skill.

---

## Step 1b — (optional) controlled detection-test stimulus — `~/portscanner.py`

Use this **only** when you need to validate a **port/host-scan detection** and don't have organic
telemetry of one in the evidence set — e.g. confirming that a Sigma/Suricata scan rule fires and
tuning its threshold. The stdlib-only `~/portscanner.py` is ideal here precisely because it is
**small, controllable, and non-signatured**: you can dial `--rate` / `--threads` and pick the
canonical `-p external` preset (or any port spec) to produce a *known* scan profile from a *known*
source IP at a *known* time, and — unlike a COTS
scanner such as Advanced Port Scanner (which trips its own named Sigma rule) — it tests whether the
stack catches the **generic, unbranded** case.

**Boundaries (keep the blue lane passive — do not skip):**
- This is an **operator / red-side** action, fired against the **org's own sensor or a lab host**
  in an **authorized sensor-validation** context — it is **not** recon against the engagement
  target, and the **blue agent does not run it**. Blue receives only the *artifact* (source IP +
  timestamp) and analyzes the resulting telemetry through Steps 2a/2b. That separation is what
  keeps `/validate-logs` passive.
- If firing it is not authorized as a sensor-validation exercise, skip this step and validate only
  the organic engagement telemetry.
- **Always pass `--rate`** — the controlled, capped profile is the whole point; an uncapped burst
  tells you nothing useful about threshold tuning.

```bash
mkdir -p $SOC_DIR/scans/<Client>   # per-client output folder
# operator runs this against the OWN monitored host/sensor; note the source IP + start time,
# then feed the captured EVTX/pcap into this skill as <evidence_path>.
python3 ~/portscanner.py <own_sensor_host> -p external --rate 50 --json \
  -o $SOC_DIR/scans/<Client>/<Client>-detticket-stimulus-<YYYYMMDD>.jsonl
# → record: STIMULUS src=<scanner_ip> dst=<own_sensor_host> start=<HH:MM:SSZ> rate=50 ports=external
```

Carry that `STIMULUS src/dst/start` line into Step 1's observable-signature list as a synthetic
"finding" to hunt for, then classify it in Step 3 like any other action (`alerted` = the scan rule
fired, `logged` = flows recorded but no rule, `not-logged` = sensor blind). A `logged`/`not-logged`
result here is a **detection-engineering finding about your own stack**, not about the client target.

---

## Step 2a — Windows EVTX (chainsaw + hayabusa cross-check)

Run **two independent Sigma engines** and cross-check — a hit in either is detection; a hit in
neither with the raw event present is "logged, not alerted"; no event at all is "not logged".

```bash
# chainsaw — Sigma hunt over the EVTX
chainsaw hunt <evidence_path> \
  --sigma ~/sigma/rules/windows/ \
  --mapping /usr/local/share/chainsaw/mappings/sigma-event-logs-all.yml \
  --skip-errors -o $SOC_DIR/scans/<Client>/<Client>-chainsaw-<YYYYMMDD>.jsonl --json

# hayabusa — second engine + timeline (wrapper injects -r /opt/hayabusa/rules)
hayabusa dfir-timeline -d <evidence_path> -o $SOC_DIR/scans/<Client>/<Client>-hayabusa-<YYYYMMDD>.csv
```
- ~80 Sigma rules use the `windash` modifier chainsaw can't parse — skipped, not fatal.
- To answer "was the activity **logged at all**" (even when no rule fired), parse the raw EVTX for
  the relevant Event IDs (4624/4625/4672 logons, 5140/5145 share access, 4688 process creation,
  etc.) with `evtx_dump.py` and match on the finding's source IP / account / host.

---

## Step 2b — Network pcap (zeek + suricata)

```bash
# suricata — did a network rule alert? (ET Open)
suricata -r <evidence_path> -l $SOC_DIR/scans/<Client>/sur-<YYYYMMDD>/
jq -c 'select(.event_type=="alert")' $SOC_DIR/scans/<Client>/sur-<YYYYMMDD>/eve.json

# zeek — was the connection/flow even recorded? (logged-but-not-alerted evidence)
cd $SOC_DIR/scans/<Client> && zeek -r <evidence_path>   # → conn.log, http.log, dns.log, ssl.log, …
```
- A suricata `alert` matching the finding's src/dst/URI → **alerted**.
- No alert but a matching `conn.log`/`http.log` entry in zeek → **logged, not alerted**.
- Neither → **not logged**.

> **Source-IP noise triage (optional, passive).** When the logs contain many external source IPs
> and you're separating engagement traffic from real-world background noise, pipe them through
> GreyNoise (key in `~/.config/greynoise/api_key`, sourced via env var):
> `GN=$(cat ~/.config/greynoise/api_key); [ -n "$GN" ] && GREYNOISE_API_KEY="$GN" greynoise analyze <iplist>`
> (also `greynoise filter <log>`). Known mass-scanners can be set aside so you focus on the
> engagement's own src IPs. This queries GreyNoise, not the target — passive. Skip if the file is empty.

---

## Step 3 — Correlate each finding → detection status

For each finding from Step 1, match its observable signature against the Step 2 outputs and
classify:

| detection_status | Meaning | Evidence to capture in `detection_evidence` |
|---|---|---|
| `alerted` | activity logged **and** a rule fired | firing rule name/ID (Sigma title or Suricata SID), engine, timestamp |
| `logged` | recorded but no rule matched (**detection-engineering gap**) | raw Event ID / zeek log + line, timestamp |
| `not-logged` | no telemetry captured it (**visibility gap**) | which sources were searched and came up empty |
| `not-checked` | leave as-is if this evidence set couldn't cover the finding | — |

Prefer the stronger of the two EVTX engines' verdicts (if either chainsaw **or** hayabusa fired,
it's `alerted`). Keep the raw hit (rule + timestamp + matched event) — it's the proof the client
needs, and it's what `/generate-report` renders.

---

## Step 4 — Update the DB

For each validated finding:
```sql
UPDATE findings
SET detection_status = '<alerted|logged|not-logged>',
    detection_evidence = '<engine: rule/SID/EventID + timestamp; or sources searched if not-logged>'
WHERE id = <finding_id> AND engagement_id = <engagement_id>;
```
Do **not** overwrite an existing `alerted`/`logged` result with `not-checked`. Only downgrade a
prior verdict if this evidence set genuinely supersedes it.

**Backfill ATT&CK where the rule provides it.** Sigma rules (and many Suricata signatures) carry
ATT&CK technique tags. When a rule fires for a finding that has no `attack_id` yet, set it from the
rule's tag so the report's ATT&CK mapping and Detection & Logging Coverage line up. **Verify the
tag against https://attack.mitre.org/ before writing it** — a rule's embedded tag can lag the
current framework (retired/split/renumbered techniques), so confirm the ID still resolves rather
than trusting the rule metadata blindly:
```sql
UPDATE findings SET attack_id = '<Txxxx[,Txxxx]>'
WHERE id = <finding_id> AND engagement_id = <engagement_id> AND (attack_id IS NULL OR attack_id = '');
```

**Optionally raise a visibility finding.** If a **high/critical** action came back `not-logged`,
that blind spot is worth its own `medium` finding (title like "No telemetry for <technique> on
<host>", root_cause "insufficient logging / audit policy", remediation "enable <the relevant
audit subcategory / sensor>") — apply the standard severity guard.

---

## Step 5 — Summary

```
Detection validation complete — <engagement name>
Evidence: <evtx dir | pcap>   |   Date: <YYYYMMDD>

ACTIONS VALIDATED:        N
  Alerted (rule fired):   N
  Logged, not alerted:    N   ← detection-engineering gaps
  Not logged:             N   ← visibility gaps
  Not checked (uncovered):N

Coverage rate:            N%   (alerted / validated)
Engines: chainsaw <hits> · hayabusa <hits> · suricata <alerts> · zeek <flows>
New visibility findings:  N
```

### Numbered walkthrough (always include)
Present a plain-language, per-finding walkthrough (the operator is building SOC skills): for each
validated action — what the action was, whether it was logged, whether a rule fired and which one,
and if it was a gap, the concrete detection/logging change that would close it. Then the handoff:

> "Detection results are recorded on the findings. Run `/generate-report <engagement_id>` to
> produce the report — it will now include the Detection & Logging Coverage section."
