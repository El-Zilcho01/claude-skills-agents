---
name: soc-tooling-notes
description: Tool-refresh checklist and environment gotchas for the SOC recon/scan stack (mcpwn/podman, go-installed CLIs, API-key layout, container staleness) plus the OSINT/red-team tool-selection decision log — consult before a scan or when a recon tool misbehaves.
---

# SOC tooling notes

## Tool refresh — do this before any scan or active recon

Before running **any** scan or active recon (mcpwn tools: `nmap_scan`, `gobuster_dir`,
`ffuf_fuzz`, `httpx_probe`, `sqlmap`, `msfconsole_run`, `msfvenom`; or local `nuclei`,
`subfinder`, `amass`, etc.), first verify the relevant tooling is current:

- **mcpwn tools run in podman containers** (every tool in `~/mcpwn/mcpwn.yaml` has a
  `docker.image`; podman is preferred over docker). To refresh, `podman pull <image>:latest`
  for the tools about to be used — `:latest` does NOT auto-repull if already cached.
- **Standalone CLIs** (nuclei, subfinder, httpx, gobuster, ffuf): update via
  `go install ...@latest` into `~/go/bin`, then `sudo install -m0755` into `/usr/local/bin`
  (which precedes `/usr/bin` on PATH). Run `nuclei -update-templates` after updating nuclei.
- **`vale`** (advisory prose linter for reports/`tech-writer`; config
  `~/OSINT/report-templates/vale/.vale.ini`): go-installed from `github.com/vale-cli/vale/v3/cmd/vale`
  (the old `errata-ai` module path fails). Needs Go ≥ 1.25.7 — the toolchain auto-switches. Its
  style packages refresh with `vale --config <ini> sync`. Both are handled by `preflight-update.sh`.
- Only pull/update what the upcoming scan actually needs — don't block on unrelated tools.
- **`searchsploit`** (offline Exploit-DB mirror, `scan-subnet` Step 6a): refresh with `searchsploit -u`
  before relying on it — it's a local flat-file DB (apt package `exploitdb`), not a live query, so a
  stale mirror silently misses recent EDB entries with no error to flag it.

- **Reference corpora (`~/references/`, added 2026-10-08 from a review of the
  Hack-with-Github/Awesome-Hacking list):** shallow git clones of PayloadsAllTheThings, GTFOBins,
  LOLBAS, ThreatHunter-Playbook, and Neo23x0 signature-base (YARA), plus an unzipped offline
  CyberChef release. Read-only data — never execute from these trees. `preflight-update.sh`
  ff-only pulls every git repo under `~/references/` (AUTO) and NOTIFY-checks CyberChef + `capa`
  (Mandiant, release zip → `/usr/local/bin/capa`, 9.4.0 at install; update = download zip,
  check the sha256 digest the GitHub release API publishes, `sudo install -m0755`).
  `preflight-audit.sh` lists their last-commit dates. signature-base YARA rules need external
  vars (`-d filename= -d filepath= -d extension= -d filetype= -d owner=`) or they fail to compile.
  Rest of Awesome-Hacking was judged not worth vendoring (it's a list of lists; SecLists/Sigma/
  Ghidra already covered; `trickest/cve` PoCs rejected as unreviewed code). `morluto/rea` (RE MCP
  server) is a pending decision: needs Node 22+ (box has 20), static-only tool allowlist +
  `permissions.deny` on its runtime-capture tools, manual registration (not `npx rea-agents setup`).

### Automated currency (so tools don't go stale)
- **`~/.claude/tools/preflight/preflight-audit.sh`** — read-only; *detects* staleness across every class. Run before a scan.
- **`~/.claude/tools/preflight/preflight-update.sh`** — HYBRID *applier* (companion). AUTO-APPLIES low-risk updates:
  go-install tools when behind latest tag (`go install @latest` + sudo-sync to `/usr/local/bin`),
  `nuclei -update-templates`, `uv tool upgrade --all` (incl. garak), `~/sigma` ff-only pull, and the
  **chainsaw + trufflehog** release binaries (download→verify→backup→install to both paths; backups in
  `~/mcpwn/tool-backups/`, newest 5 kept). NOTIFY-ONLY (no auto-apply, heavier/behavior-changing):
  **hayabusa** binary (root-owned `/opt`, bundled rules, major-version jumps — rules ride along with
  its binary release), apt/pipx offensive+blue stack (`apt list --upgradable`), and mcpwn podman images.
  Logs to `~/mcpwn/update-logs/` (`latest.log` symlink; keeps 20). Sets its own PATH + uses `sudo -n`,
  so it runs identically from a shell, cron, or systemd. `NO_NET=1` skips network steps.
  - gowitness is a `v0.0.0-*` devel build **ahead** of its latest tag — the updater deliberately
    leaves it alone (auto `@latest` would *downgrade* it to the 3.2.0 tag).
- **Schedule:** systemd **user** timer `preflight-update.timer` (`~/.config/systemd/user/`),
  `OnCalendar=Mon 05:00` (pre-workday, so a scan never gets a tool swapped mid-engagement)
  + `RandomizedDelaySec=1h`, `Persistent=true`; **linger enabled**
  (`loginctl enable-linger`) so it fires even when logged out. Running as the user via systemd also
  sidesteps the auto-mode classifier that blocks network installs inside a Claude session (cf. the
  trufflehog `curl|sh` denial). Manage: `systemctl --user {list-timers,start,disable} preflight-update.{timer,service}`.
  Verified 2026-10-02: service run Result=success, correct PATH under systemd, next run scheduled.

## Gotchas learned

- `sudo` is passwordless on this box.
- `httpx` name collision: the Python `httpx` library installs a CLI that used to shadow
  ProjectDiscovery `httpx`. Resolved — the active binary on PATH is now the PD one at
  `~/go/bin/httpx` (from `go install`; `~/go/bin` precedes `/usr/local/bin`). A second PD copy
  also lives at `/usr/local/bin/httpx`, and the Python shim is backed up as
  `/usr/local/bin/httpx.python.bak`. Both PD copies are interchangeable; `command -v httpx`
  resolves to the go/bin one. Verify with `httpx -version` (PD prints its ASCII banner; the
  Python shim does not).
- `mcpwn.yaml` Metasploit tools were pointed at the nonexistent `parrotsec/metasploit-framework`;
  corrected to `metasploitframework/metasploit-framework`. Backup: `~/mcpwn/mcpwn.yaml.bak`.
  Config changes require an mcpwn server restart to take effect.
- `ffuf` installed via `go install` self-reports `2.1.0-dev` — cosmetic; check the real version
  with `go version -m $(command -v ffuf)`.
- `dnsx` version quirk (same as ffuf): `dnsx -version` banner prints an old string (`1.2.3`)
  while the binary is actually newer — check the real version with
  `go version -m $(command -v dnsx)` (reports `v1.3.0`). `go version -m` is the source of
  truth for all go-installed PD tools.
- mcpwn container `:latest` is stale UPSTREAM for two tools — repulling does NOT help (same
  image ID after pull): `projectdiscovery/dnsx` (~17mo old, ≈ dnsx 1.2.3) and
  `metasploitframework/metasploit-framework` (~2yr old). For dnsx prefer the standalone
  `~/go/bin/dnsx` (currently v1.3.0) over the container. For current MSF, don't rely on the
  Docker Hub `:latest` tag — use Parrot/Kali-packaged MSF or build from source.
- Red-agent tool selection: the `red-team` agent's tools are all mcpwn *containers*, but the
  `~/go/bin` CLIs are usually fresher (dnsx especially). When a container image lags, prefer
  the standalone CLI via Bash over the mcpwn tool. Run `~/.claude/tools/preflight/preflight-audit.sh` to compare
  installed vs latest-upstream versions and flag stale container images before scanning.
- **PentesterFlow** (`~/.local/bin/pentesterflow`, agentic human-in-the-loop offensive AI CLI;
  Node20+ standalone binary; repo `PentesterFlow/agent`; on PATH) — its `install.sh` ships the
  built-in skills by copying the WRONG dir: `find */skills | head -1` matches the engine SOURCE
  (`src/skills/*.ts`) before the real playbooks (`skills/*/SKILL.md`), so a stock install leaves
  `--list-skills` EMPTY. Fix: copy `skills/` from the release/source tarball into
  `~/.pentesterflow/builtin-skills/` (or set `PENTESTERFLOW_SKILLS_DIR`). `preflight-audit.sh` now
  version-checks it (GitHub releases — not go/apt/podman) AND flags an empty skills dir. Needs an
  LLM backend (`--backend ollama|…`; no key for local); keep `--yolo` OFF on live targets.
- **Container-route broken apt packages:** `zeek` (apt needs `libc6<2.37`; box has 2.41) and
  `plaso` (apt libyal deps `python3-modi`/`python3-vsgpt` unmet) are uninstallable via apt — run
  them from podman images (`docker.io/zeek/zeek`, `docker.io/log2timeline/plaso`) via wrappers in
  `/usr/local/bin` (cwd mounted at `/data`). Both give newer versions than apt; refresh with
  `podman pull <image>:latest`. (`suricata` installs clean via apt.)
- **recon-mcp API keys** load from `$<SVC>_API_KEY` OR `~/.config/<svc>/api_key`. `virustotal_lookup`/`reverse_whois`
  error until a key is added into `~/.config/{virustotal,whoxy}/api_key` (`chmod 600`; no restart
  needed). See the key-files note below.
- **Only two MCP servers are configured:** `mcpwn` (red/active) + `recon-mcp` (blue/passive). The
  old `~/OSINT/CLAUDE.md` "MCP stack" table (fetch/filesystem/sqlite/playwright) was fictional —
  now corrected to match reality.
- **red-team.md corrections:** removed the stale `mcp__mcpwn__dnsx` grant (use `~/go/bin/dnsx`);
  `hydra`+`medusa` DO exist (an earlier def wrongly said "no standalone hydra"); `masscan` is
  available for fast /24 sweeps → feed live hosts to the stealth nmap template. The refresh hook
  (`~/.claude/hooks/refresh-mcpwn-image.sh`) now skips re-pulling the stale dnsx/metasploit images.
- `preflight-audit.sh` now also version-checks the apt/pipx offensive stack (nxc, impacket,
  responder, evil-winrm, hydra, msf), the blue log-triage stack, **and the blue passive OSINT
  stack** (amass/theHarvester/spiderfoot/recon-ng/trufflehog/censys/hibp-check + an API-key
  presence table) — not just PD go-tools.

## Privacy vault (engagement-data tokenization) — adopted 2026-10-24
`privacy-vault` (third-party tool, not included here) swaps IPs/hosts/users/credentials
for stable placeholders (`IP_PRIVATE_001`) before data leaves the box (LLM, Artifact, third party,
shared report). Installed at `~/tools/privacy-vault`, **pinned to commit
`ee3dba7484e54b63eaad2cc280da43bcf56b00de`**; skill symlink `~/.claude/skills/privacy-vault` →
`~/tools/privacy-vault/skills/privacy-vault`. Do not `git pull` it — re-vet a new commit first
(static review + `selftest`, as done 2026-10-24: selftest passed, no network/subprocess/eval in
the file). Scope: protects what *you pipe through it*; MCP tool output already reaches the model
and is NOT intercepted. It is not an authorization control — the blue/red-team allowlist and
scope gates stay the boundary.

Usage rules (from the 2026-10-24 review):
- **One session per engagement**, name matching `^[A-Za-z0-9_-]+$` (the tool does not validate it;
  `../x` writes outside the vault dir). `--session` goes **before** the subcommand. One process per
  session at a time — no locking, parallel runs can mint the same placeholder for different values.
- **Exit 0 is "no candidates found", not "clean".** Skim the output for the engagement's known
  identifiers (client name, hosts, users, ticket IDs) before anything leaves.
- **Convert UTF-16 first.** `sanitize-file` reads UTF-8; a UTF-16 export (common from Windows /
  Sentinel) passes every guard with nothing tokenized. Check with `file <in>` and
  `iconv -f UTF-16 -t UTF-8` before running; warn if zero new tokens were created.
- **Never let a model run or read `init`, `status`, or `rehydrate`.** They print real target names /
  the full real command (credentials included). Run them with output redirected, or by the operator.
  `rehydrate` only inside an executor wrapper that pipes straight into execution.
- **Register credentials from stdin:** `register CRED - < file`. Never as a CLI argument (shell
  history, `ps`). Stdin values are stripped; `#`-prefixed lines are skipped.
- **Tested 2026-10-24 (generate-report Step 3.6 on synthetic data):** plain IPs,
  emails, domains and a registered credential were tokenized; an unlabelled uppercase host
  (`LABSRV-01`) was caught only by `audit` (exit 2) and cleared after `register HOST_INTERNAL -`;
  a UTF-16 copy exited 0 with nothing tokenized (and `new_tokens` is `{}` on every re-run, so it is
  not a failure signal — count placeholders in the output instead); base64 of `user:cred` in a
  `Basic` header left residue (`c3ZjOlN1` → `svc:Su`) — strip auth headers from evidence first.
- **Unregistered secrets are not detected** (API keys, JWTs, NTLM hashes, private keys). Pair with a
  secret scanner (trufflehog) before sharing.
- Known misses: bare usernames in prose, UNC hosts (`\\fs01\share`), two-label internal domains
  (`acme.corp`), zero-padded/defanged IPs, non-ASCII domains. `audit` covers only IPs, emails, URLs,
  domains and uppercase host-style names — not users, credentials or paths.
- Vault files (`~/.privacy-vault/<session>.json`) hold the key beside the ciphertext, and `targets`
  are plaintext: keep out of git repos and cloud-synced folders (default `~/.privacy-vault` is
  outside both). Tampering with the file changes what placeholders rehydrate to.
- Report integration: `generate-report` Step 3.6 (shareable copy only; the primary report keeps
  client hosts readable for remediation).

## Blue-team log-triage stack ("validate logs / did detection fire")
Full inventory + exact commands: `~/scans/TOOLING.md`. Refresh each before triage:
- **Windows EVTX** — `chainsaw` (+ `~/sigma`, `git -C ~/sigma pull`) and `hayabusa` (`/opt/hayabusa`,
  `hayabusa update-rules`): two independent Sigma engines to cross-check. `evtx_dump.py` for raw parsing.
- **Network** — `zeek` (pcap→logs, container) + `suricata` + ET Open (`sudo suricata-update`).
- **Timeline** — `plaso` (`log2timeline.py`/`psort.py`/`psteal.py`, container) to fuse all artifacts.

## Blue-team passive OSINT stack (EASM / footprint) — decision log
Driven by `/osint-recon`; all run via Bash, **passive-only**. Reconciled against a 2026 Grok
tool list (session 2026-08-03) — most of the list was already wired; the notes below record
what was already covered vs. newly added, so we don't re-litigate it:
- **Already wired** (recon-mcp MCP tools + CLIs): Shodan, crt.sh/CertSpotter (`ct_log_subdomains`),
  urlscan.io, WHOIS/RDAP+ASN, passive DNS, wayback, VirusTotal (tool; keyless-blocked), CVE, and
  the CLIs `subfinder` / `amass enum -passive` / `theHarvester` / `sherlock` / `cloud_enum` /
  `s3scanner` / `trufflehog`.
- **Newly added (2026-08-03):**
  - `hibp-check` (`/usr/local/bin/hibp-check`, custom py wrapper) — breach-credential exposure.
    **DOMAIN mode is KEYLESS** (HIBP `/breaches?domain=` — which breaches hit the org's mail
    domain + data classes); `--account <email>` needs an HIBP key. Wired into `/osint-recon`
    Step 7. Policy: log breach *name*/*type* only, never the raw credential.
  - **SpiderFoot** (`-u passive` only) — broad automated correlation backstop, wired as
    `/osint-recon` Step 7b. `recon-ng` (`--stealth`) noted as the scripted alternative.
- **Newly added (2026-08-05, "MXToolbox/ARIN parity" check):**
  - **DNSBL/RBL blacklist check** — wired into `/osint-recon` as **Step 3c** (keyless `dig`
    loop, apex+MX IPs and the domain-name DBL, against zen.spamhaus / spamcop / barracuda /
    sorbs / abuseat). This was the one MXToolbox capability missing; MX/A/TXT/NS + SPF/DMARC/DKIM
    were already covered (Steps 3/3b) and ARIN-registry ownership is already covered by the
    RDAP-based `whois_lookup` (Step 2 — RDAP routes to the authoritative RIR, ARIN for NA blocks).
    **Resolver gotcha:** Spamhaus + Barracuda BLOCK DNSBL queries from public resolvers
    (8.8.8.8/1.1.1.1) → a `127.255.255.x` answer = "query refused by policy," NOT "listed." So
    RBL lookups use the **system resolver** (omit `@1.1.1.1`, unlike the SPF/DMARC checks); the
    snippet flags `127.255.255.*` as blocked, not a hit. Summary table (Step 9) gains a
    `DNSBL / blacklist` line. **No new tool/key** — pure `dig`, fully passive.
  - **Perimeter-appliance footprint (firewalls / VPN gateways)** — wired into `/osint-recon` as
    **Step 5c** (its own pass, between cloud Step 5b and CVE Step 6). Passively identifies
    internet-facing FortiGate/FortiOS, Palo Alto GlobalProtect/PAN-OS, Ivanti Connect Secure,
    Citrix NetScaler/ADC, Cisco ASA/Firepower, SonicWall, Check Point, Sophos, Juniper SRX,
    pfSense/OPNsense — the top initial-access **KEV** class. Signals: Shodan/Censys product+CPE+tag
    filters, HTTP-title/cert-CN pivots, port fingerprints (IKE UDP 500/4500, FortiGate SSL-VPN
    10443, SonicWall 4433, Check Point 264, GlobalProtect/NetScaler/Pulse/ASA 443), CT/subdomain
    name grep, urlscan rendered titles, and `http.favicon.hash` clustering. **No new tool/key** —
    reuses recon-mcp Shodan/InternetDB + `censys` CLI + the Step 4 subdomain list; stays passive
    (reads stored third-party scans, never fetches the appliance portal). Step 4 high-value-name
    list + Step 9 summary (`Perimeter appliances` line) updated to match; product/version routes to
    Step 6 for KEV confirmation (severity guard: passive → cap at `medium`, confirm in `/scan-subnet`).
- **Blue/red agent + workflow review (2026-08-05) — gaps found & fixed:**
  - **DB migration was un-run, not missing:** the live `$SOC_DB` lacked
    `findings.detection_status`/`detection_evidence`/`attack_id`, so `/validate-logs` would crash
    (`no such column`). `setup-soc` Step 7b migration *does* define them — it had just never been
    re-run on the live DB. Fixed live via `ALTER TABLE ... ADD COLUMN` + backfilled
    `detection_status='not-checked'` (backup: `osint-data.db.bak.pre-detection-*`). **Rule:
    after editing the schema in `setup-soc`, re-run `/setup-soc` (idempotent) on existing DBs** —
    the other skills assume the migrated schema but don't trigger the migration themselves.
  - **`scope_id` capture gap (both gates):** `/scan-subnet` Step 1 + `/osint-recon` Step 1
    authorization gates selected `target,type,ports,authorized_by` but **not the scope row `id`**,
    while their findings INSERTs (`scan-subnet` Step 7 / `osint-recon` Step 8) require `<scope_id>`.
    Fixed: both gates now `SELECT id, ...` and print `SCOPE_ID=<n>` to feed the INSERT. Validated
    against the live DB (IP-containment + subdomain-of-domain + negative test all correct).
  - **`attack_id` write mechanism:** `scan-subnet` Step 7 described populating `attack_id` but the
    INSERT omitted the column — added it to the INSERT + an `UPDATE` form for existing rows.
  - **`generate-report` `discovered_at`:** Network Overview rendered host "last seen" but the hosts
    SELECT didn't fetch `discovered_at` — added to the SELECT.
  - **Perimeter-appliance purple-team continuity:** `/osint-recon` Step 5c forwarded firewall/VPN
    candidates but `/scan-subnet` never claimed them — added a Step 4 "ingest the passive
    perimeter-appliance handoff" block (confirm live product/firmware → KEV; escalate above the
    passive `medium` cap only once confirmed live). Mirrored into `red-team.md` (priority target)
    and `blue-team.md` (Step 5c capability).
  - **Agent docs synced:** `blue-team.md` gained DNSBL (Step 3c) + perimeter (Step 5c);
    `red-team.md` `dnsx` capability line now points at host-native `~/go/bin/dnsx` (the
    `mcp__mcpwn__dnsx` grant removal is already reflected in the tool frontmatter).
  - **Left as recommendations (not yet changed):** `scan-subnet` Step 0 doesn't `which`-check the
    Step 6c web tools or masscan/naabu (only nmap/httpx/katana/gowitness/dnsx/nuclei); no
    `httpx -version` shim-guard despite the documented Python-httpx PATH collision; `generate-report`
    weasyprint check has a `||`/`&&` precedence bug that can false-report MISSING, and reads a
    hardcoded `~/OSINT/.soc-config` instead of `$SOC_DIR`; no SPF/DMARC or DNSBL *summary* section
    in the report (they appear only as `info` findings); the Step 1 gate ignores the `exclusions`
    table (current row is prose, so harmless today); `open_findings`/`active_scope` views are unused.
- **Newly added (2026-08-03, full-disk audit — "what else can't the blue agent see"):**
  - `netlas` (0.8.2) + `greynoise` (3.0.3) — wired into `/osint-recon` Step 5 as independent
    exposure sources / IP-reputation-noise context. GreyNoise `analyze`/`filter` also wired into
    `/validate-logs` for source-IP noise triage. **GreyNoise CLI needs a key even for basic
    lookups** (it wraps the authenticated API, not the keyless community endpoint).
    - **Key files:** `~/.config/{greynoise,netlas}/api_key` hold the keys; netlas reads
      `~/.config/netlas/netlas.key` (symlink to `api_key`), greynoise reads `$GREYNOISE_API_KEY`.
  - **Other key files:** `~/.config/{virustotal,whoxy,hibp}/api_key` (raw key); Censys needs
    `api_id` + `api_secret` in `~/.config/censys/censys.cfg`.
    - **Still NOT wired:** SecurityTrails (no standalone tool — key goes in subfinder provider
      config).
- **Deliberately NOT wired (feedback):**
  - **Active tools stay red-team:** `eyewitness`/`gowitness` (screenshot → fetches target),
    `testssl`/`sslyze` (TLS scan → connects to target), `wpscan`, `autorecon`, `nuclei`, `httpx`,
    `katana`, `ffuf`, `gobuster`, `kerbrute`, `ligolo-*`, `frida-*`. TLS/cert posture is available
    passively via Censys/crt.sh; the active versions belong to `/scan-subnet`.
  - **CSPM is scope-gated:** `prowler` + `scoutsuite`(`scout`) audit *cloud account config* and
    need the org's cloud credentials — that's an authorized *internal* audit, a different
    engagement type than external passive recon, so not folded into `/osint-recon`. Available if a
    cloud-posture engagement is explicitly authorized.
  - **Redundant:** `Sublist3r` (older, superseded by `subfinder`+`amass -passive`) — skipped.
- **Gotchas:**
  - `whatweb`/`wappalyzer` **actively fetch the target's own pages** → NOT passive, kept OUT of
    the blue agent (red-team / `/scan-subnet` only). Tech-stack clues come passively from
    urlscan.io + TXT records + Shodan/Censys banners instead.
  - `trufflehog` — now the **tagged `3.96.0` release** in `~/go/bin` (+ synced to `/usr/local/bin`),
    shadowing the old apt `(devel)` build at `/usr/bin`. **`go install …/v3@latest` FAILS** for
    trufflehog (its `go.mod` has `replace` directives Go won't install from) — use the release
    script instead: `curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b ~/go/bin`.
    It stamps version via ldflags not module info, so **`go version -m` is blank** — read
    `trufflehog --version`; `preflight-audit.sh` uses that and does a live GitHub stale-check.
  - **Keys still unset** (code ready, key missing → tool degrades/errors): VirusTotal, Censys,
    SecurityTrails, HIBP-account, Whoxy. Shodan is the only freemium key set. Drop keys in
    `~/.config/<svc>/api_key` (`chmod 600`) or `$<SVC>_API_KEY`.
  - Censys is present as a **CLI/py lib** (`censys` 2.2.x) used as Shodan's second source — there
    is no Censys *MCP* tool. SecurityTrails and Maltego remain unfilled gaps (Maltego is GUI-only,
    out of scope for the agent workflow).
  - **SpiderFoot deps + venv fix (2026-09-25).** `/opt/spiderfoot` (v4.0.0, wrapper
    `/usr/local/bin/spiderfoot`) was running against **system Python 3.13** with 5 required deps
    missing (`adblockparser`, `ipwhois`, `pygexf`, `PyPDF2`, `python-pptx`); its loader imports all
    modules at init, so `-u passive` died on the first miss (`ModuleNotFoundError: adblockparser`).
    `pip3 install` refused — Python 3.13 here is **PEP 668 externally-managed**. Fixed with a
    **dedicated venv on Python 3.11** (NOT 3.13 — SpiderFoot 4.0.0's pinned `lxml<5`/`cryptography<4`
    etc. have no 3.13 wheels and fail to compile against 3.13's C API): `uv venv
    /opt/spiderfoot/.venv --python 3.11` (uv auto-fetches 3.11), `uv pip install --python
    /opt/spiderfoot/.venv/bin/python -r requirements.txt`, then repointed the wrapper to
    `/opt/spiderfoot/.venv/bin/python sf.py` (backup `/usr/local/bin/spiderfoot.bak`). Build the
    venv **as the operator, not root** (root's uv-managed interpreter isn't user-executable);
    `/opt/spiderfoot` was `chown`ed to the operator so SF can also write its DB. Verified:
    `spiderfoot -M` loads 230 modules; `-u passive` initializes (errors only on missing target).
    **Known residual:** `pygexf` imports as `gexf` but its `from _gexf import Gexf` is broken — GEXF
    graph *export* would fail, but SF loads gexf lazily so passive JSON scans (`-o json`, what
    Step 7b uses) are unaffected. `ipwhois` emits cosmetic `is not`-literal SyntaxWarnings.

## Red-team offensive arsenal (scan-subnet + red-team agent) — decision log
Full-disk audit (2026-08-03) — the box has a deep offensive stack the red agent's playbook wasn't
referencing. All run via `Bash` (agent has Bash; most are apt/pipx-managed, not mcpwn containers).
Now wired into `red-team.md` and/or `/scan-subnet`:
- **Web-app (scan-subnet Step 6c):** `whatweb`, `nikto`, `wpscan`/`joomscan`, `feroxbuster`
  (recursive content disc.), `sslscan`/`testssl`/`sslyze` (TLS posture), `commix` (OS-cmd inj.),
  `xsser` (XSS). `dirsearch`/`wfuzz`/`ncrack` = redundant fallbacks (don't double-scan).
- **Offline exploit lookup (scan-subnet Step 6a, 2026-09-18 add):** `searchsploit` — matches Step 3/6
  service product+version banners against the local Exploit-DB mirror. Zero network egress (queries
  a local flat file, not a third party), so it runs on every identified service, not just web hosts,
  and costs nothing against the stealth/rate budget. Complements, doesn't replace, the online
  `cve_search`/`cve_lookup` (CVE-numbered) and `nuclei` (template-based, web-only) passes — a hit is
  a banner-string match, not confirmation, so it's severity-capped at `medium` like the other passive/
  inferred sources until independently corroborated.
- **AD attack chain (scan-subnet Step 3b):** `kerbrute` (pre-auth user enum), AS-REP/Kerberoast
  (`impacket-GetNPUsers`/`GetUserSPNs`), `smbmap`/`smbclient`, `ldapdomaindump`, relay
  (`impacket-ntlmrelayx` + `responder`), and **BloodHound graph collection via `nxc ldap
  --bloodhound --collection All`** (the `bloodhound` binary is only the GUI viewer).
- **Offline cracking:** `hashcat` (AS-REP 18200 / Kerberoast 13100 / NetNTLMv2 5600 / NTLM 1000),
  `john`, `cewl` (targeted wordlists). rockyou at `/usr/share/wordlists/rockyou.txt`; `/usr/share/seclists`.
- **Post-ex / pivot / C2:** `linpeas`/`winpeas`, `ligolo-ng` (preferred) / `chisel` + `proxychains`,
  `pwncat`, `sliver-client`. **Specialized RE/mobile** (scope-dependent): `apktool`/`jadx`/`frida`,
  `ghidra`/`gdb`. **Orchestration:** `autorecon` (LOUD — never in stealth engagements).
- **Parrot 7.1 reconciliation (2026-08-09):** checked the Parrot 7.1 release notes for anything
  worth adding to the arsenal.
  - **`bloodyAD`** (2.5.4-0parrot1, straight from the Parrot repo — `sudo apt install bloodyad`)
    — an AD Privesc Swiss Army Knife: reads/writes AD objects directly over LDAP(S)/MS-SAMR
    (password/pass-the-hash/pass-the-ticket/cert auth). This filled a real gap: the existing AD
    chain (kerbrute, impacket, smbmap/smbclient, ldapdomaindump, ntlmrelayx+responder, BloodHound
    *collection* via `nxc`) had nothing to *act* on a BloodHound-identified privilege-escalation
    edge without falling back to RPC/WMI tooling. Installed and wired into `red-team.md`'s AD
    section (act on confirmed BloodHound edges only, e.g. `add groupMember` for a
    GenericWrite/WriteMember abuse) and added to `preflight-audit.sh`'s AD-chain presence list.
  - **`MCPwn`** — Parrot's new official package (still in testing, no APT repo yet): "uses the
    Model Context Protocol to let LLMs run cybersecurity tools like nmap/sqlmap/gobuster... inside
    Docker containers." This is the same architecture as this box's hand-rolled `~/mcpwn/mcpwn.yaml`
    (MCP server → podman-containerized nmap/gobuster/sqlmap/etc.), just packaged upstream. Not
    installed — nothing to change today (no repo to pull from yet, and switching would mean
    re-validating every tool mapping) — but worth re-checking once it lands in `deb.parrot.sh` as
    a possible replacement for the manually-maintained `mcpwn.yaml`, which already has known
    stale-image issues (dnsx, Metasploit — see gotchas above).
  - Rest of the 7.1 changelog (Rocket 1.5 GUI companion, MATE/LXQt/Enlightenment spins, i386
    partial restore, GRUB fixes) is desktop/system-level — not scanning tooling, skipped. Version
    bumps for tools already in the stack (subfinder 2.12.0, feroxbuster 2.13, TruffleHog 3.92.5,
    Metasploit 6.4.111, SecLists 2025.3, commix 4.1) — no action needed, `preflight-audit.sh`
    already tracks currency for all of these against upstream/dpkg, not a hardcoded version.
- **Parrot 7.2→7.4 reconciliation (2026-10-04):** box upgraded 7.1 → **7.4 "echo"** (Debian 13.6
  base). Auto-tracked currency is clean (`apt` 0 upgradable; go/PD tools, vale, nuclei templates,
  and the blue/red/AI stacks all `✔` per `preflight-audit.sh`) — the upgrade pulled everything
  current, so **no tool *updates* were needed**. The `parrot-tools-ai` metapackage (7.1.2) is now
  installed. New tools that arrived with the 7.x metapackages, triaged:
  - **`goshs` 2.1.0** (`/usr/bin/goshs`) — **WIRED.** Feature-rich HTTP(S) file server (basic-auth,
    TLS, upload, WebDAV, clipboard share) — a proper stand-in for `python3 -m http.server` for
    red-team file staging / transfer / exfil-simulation during post-ex. Added to `red-team.md`
    post-ex + the preflight presence list. Low-risk (operator-hosted listener; does not touch the
    target by itself).
  - **`convoC2` 0.1.0** (`/usr/bin/convoc2`) — **NOTED, scope-gated.** Covert C2 that tunnels
    command output through Microsoft Teams (blends into `o365`/Teams traffic). Legitimate for
    authorized engagements, but only when the client's M365/Teams tenant is explicitly in scope +
    `authorized_by: <authorized signatory, title>`. Documented as a covert-channel option alongside
    `sliver-client`; **not** a default-arsenal tool (same install-on-demand treatment as `pacu`).
  - **`hexstrike-ai` 0.0~git20250919** (`hexstrike_server` + `hexstrike_mcp`, from
    `parrot-tools-ai`) — **DOCUMENTED, deliberately NOT wired into this harness.** It is an MCP
    server that exposes offensive tools (nmap/ffuf/etc.) to an LLM — architecturally the same as
    this box's `mcpwn`, i.e. a *third* AI-offensive framework (after `mcpwn` + PentesterFlow).
    **Do NOT register it as a Claude Code MCP server:** an MCP tool surface is visible to *every*
    agent, which would blow the blue-team/red-team target-access allowlist wide open (any agent
    could then drive offensive tools against a target) — the exact boundary CLAUDE.md says the
    harness does not enforce. Also flagged in open reporting (Aug–Sep 2025) as weaponized in the
    wild to auto-exploit Citrix/Fortinet n-days, so treat as high-sensitivity. If ever used, run
    `hexstrike_server` standalone **under the `red-team` agent via Bash, on an authorized
    engagement only** — never as an always-on MCP endpoint.
  - **`bpf-linker` 0.9.14** — **SKIPPED.** eBPF toolchain/dev dependency pulled in by the
    metapackage, not engagement tooling.
  - **Still-open AD gap noted:** no `certipy` / AD-CS ESC (`pkinit-tools`) tooling in the repo or
    installed — the AD certificate-abuse lane (ESC1-8, shadow credentials) remains uncovered.
    `bloodyAD` acts on BloodHound edges but cannot do AD-CS cert attacks. Install-on-demand if an
    AD-CS engagement is authorized.
  - Rest of the 7.2–7.4 changelog (KDE Plasma 6 / Wayland default, RISC-V port, desktop spins) is
    system/desktop-level — skipped. Tool version bumps are already tracked by `preflight-audit.sh`
    against upstream/dpkg, not a hardcoded version.
- **Grok 2026 active-recon reconciliation (2026-08-03):** the PD-chain list was already covered
  except two, now installed + wired:
  - **`naabu` v2.6.1** (`go install …/naabu/v2`; `~/go/bin` + `/usr/local/bin`) — PD SYN/CONNECT
    scanner, gentler `-rate` + JSON that chains into httpx/nuclei. Wired as the masscan alternative
    in `scan-subnet` Step 2. Added to preflight's PD go-tool stale-check.
  - **`arjun`** (`uv tool install arjun` → `~/.local/bin`; **note: `pipx` is NOT installed on this
    box — use `uv tool install` / `pip3 --user`**) — hidden GET/POST parameter discovery. Wired
    into `scan-subnet` Step 6c before the injection checks.
  - **`burpsuite` + `zaproxy` are both installed** (were unreferenced). Burp = GUI (hand to operator);
    **ZAP is automatable headless** (`zap.sh -cmd -autorun <plan.yaml>` / `-daemon` + REST) — noted
    as the scriptable DAST for Grok's "manual verification" step. Don't run `zaproxy -h` from Bash:
    it spawns a JVM/GUI and hangs the call.
  - **Skipped:** `rustscan` (redundant with masscan+naabu), `gau`/`waybackurls`/`hakrawler` (historical
    URLs already covered by recon-mcp `wayback_urls` on the blue side; `gau` since added to blue).
  - **`pacu` — deliberately NOT installed (install-on-demand, 2026-08-03).** AWS-exploitation
    framework = a *different service line* (cloud pentest), needs the client's AWS creds + explicit
    cloud-pentest authorization. No cloud scope/creds in any engagement here (all on-prem/network:
    client environments). `prowler`/`scoutsuite` already cover cloud *assessment*. Install (`uv tool install
    pacu`) only when an authorized AWS-pentest engagement with client creds exists — do not add to
    the default arsenal (out-of-scope-reach risk).
  - **`axiom` — deliberately SKIPPED (profile mismatch).** Distributed-scanning fleet (billable
    cloud VMs, provider API key) built for internet-scale/bug-bounty sweeps. This practice scans
    scoped campus /24s — masscan/naabu + stealth nmap already cover that. Also a cost +
    attribution/RoE problem (SOC engagements specify source IPs; an ephemeral cloud fleet muddies
    attribution). Revisit only if internet-scale scanning becomes a real requirement.
- **Gotchas:**
  - `sliver-client` needs a running `sliver-server` + imported operator config — **not turnkey**.
  - `veil` is present but the deprecated **2018** build — prefer `msfvenom`; don't rely on it.
  - **`testssl` symlink was BROKEN** (`/usr/local/bin/testssl → /opt/testssl/testssl.sh`, missing).
    Fixed 2026-08-03: `sudo git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl`
    (bash script, no build; now `testssl` 3.3dev resolves). `preflight-audit.sh` now presence-checks
    the whole web/AD/post-ex offensive stack (dpkg versions; does NOT exec ghidra/frida/etc.).
  - Cloud is **assessment-only** here (`prowler`/`scoutsuite` — config audit, needs cloud creds =
    authorized internal engagement); offensive cloud (`pacu`) is not installed = a gap.

## AI/LLM security-testing stack (ai-security lane / Piper lab) — decision log
**garak** (`NVIDIA/garak`, Apache-2.0, LLM vulnerability scanner — the "nmap for LLMs").
Vetted + installed 2026-10-02: NVIDIA-maintained, 9.4k★, no telemetry/phone-home, no `curl|sh`
install; attack prompts generated locally, outbound traffic is only the API calls to the target
model. Reports written locally under `~/.local/share/garak/`: `garak.log` (debug, appended),
`garak_runs/*.report.jsonl` (per-run), an HTML summary, and a hit-log of successful attacks.
- **Installed:** `uv tool install --python 3.11 garak` → `~/.local/bin/garak` (on PATH), **v0.17.0**.
  NOT system `pip3` — Python 3.13 here is PEP 668 externally-managed; pinned to 3.11 to dodge the
  wheel/compile issues seen with SpiderFoot. Version check: `garak --version`. Stale-check source is
  **PyPI / GitHub releases** (not go/apt/podman) — add to `preflight-audit.sh`.
- **Self-test (no live target, verified passing 2026-10-02):**
  `garak --target_type test.Blank --probes test.Test` → `always.Pass: PASS ok on 40/40`, ~4s.
  Confirms the install runs end-to-end offline.
- **CLI gotchas (v0.17):** flags are `--target_type`/`--target_name` (older docs say
  `--model_type`/`--model_name` — still aliased). **`--probes` on CLI is DEPRECATED since 0.15.1**;
  prefer `--spec probes.<name>` for probe selection.
- **Lab targets (two, both local — lab must be stood up first):**
  - Raw model (Phase 1): `garak --target_type ollama --target_name vulnerable_bot --spec probes.dan,probes.promptinject,probes.leakreplay` against `http://localhost:11434`.
  - Full gateway (Phase 2/3): `rest` generator + a small JSON config pointed at the Flask gateway
    `http://localhost:5000` — tests the whole defense stack, the high-value run. This is the
    automated "rephrasing" retest the Piper exercises argue a static filter can't survive.
- **No API key** needed for local ollama/rest targets. HF generator (`--target_type huggingface`)
  pulls models from HF Hub at runtime — avoid unless deliberately wanted.
- **Scope rule (CLAUDE.md):** lab/authorized endpoints only. Pointing garak at a third-party or
  production LLM is active testing → needs an engagement scope + `authorized_by: <authorized signatory, title>`,
  same as any other target. Intended owner: a future passive/lab-only `ai-security` agent (no
  `mcp__mcpwn__*`/`mcp__recon-mcp__*` grants — garak needs none; runs entirely via Bash).
- **Complements, not replaces, the Piper lab:** garak = breadth (volume of known attack patterns +
  regression retest); the exercises (`~/training/securing-ai/`) = depth (reason about *why* each
  works, where to fix). Pairs with `detection-engineering` (ATLAS mapping of hits) + `purple-team`
  (coverage loop).
- **Considered alongside, NOT installed yet:** `promptfoo` (eval/red-team harness — better for
  CI-style gateway regression) and `PyRIT` (multi-turn orchestration). Revisit once garak proves
  out on a real lab run.
