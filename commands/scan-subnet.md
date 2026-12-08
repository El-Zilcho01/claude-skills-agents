# scan-subnet

Perform a comprehensive subnet scan for a SOC engagement. Runs host discovery, service enumeration, asset classification, and Shodan enrichment on high-value targets. Logs all results to the engagement database.

## Usage
```
/scan-subnet <engagement_id> <subnet_or_ip> <internal|external>
```

**Examples:**
```
/scan-subnet 2 10.0.0.0/16 internal
/scan-subnet 3 203.0.113.0/24 external
/scan-subnet 4 203.0.113.41 external
```

If any argument is missing, query the DB for active engagements and ask the user to provide the missing values before proceeding.

---

## Step 0 — Prerequisites check

Read the operator config:
```bash
cat ~/SOC/.soc-config 2>/dev/null || echo "MISSING"
```

If the file does not exist:
> "SOC workspace is not set up. Please run `/setup-soc` first — it will create the database, directory structure, and config file."

Stop immediately if config is missing.

If the file exists, parse it and set these variables for use in all subsequent steps:
- `SOC_DIR` — base workspace directory (e.g. `$SOC_DIR`)
- `SOC_DB` — full path to the SQLite database
- `SOC_OPERATOR_NAME`, `SOC_OPERATOR_EMAIL`, `SOC_OPERATOR_ORG` — operator identity

Quick tool check:
```bash
which nmap >/dev/null 2>&1 && echo "nmap OK" || echo "nmap MISSING"
# core web-layer (Step 4c) + vuln (Step 6b) toolchain
for t in httpx katana gowitness dnsx nuclei; do which "$t" >/dev/null 2>&1 && echo "$t OK" || echo "$t MISSING"; done
# fast-sweep scanners (Step 2 — used only for ranges larger than /24; falls back to nmap -sn)
for t in masscan naabu; do which "$t" >/dev/null 2>&1 && echo "$t OK" || echo "$t MISSING (Step 2 fast sweep — will fall back to nmap -sn)"; done
# dependency-free / pivot fallback (Step 2) — stdlib python3, no binary needed
test -f ~/portscanner.py && echo "portscanner.py OK (Step 2 pivot / no-dep fallback)" || echo "portscanner.py MISSING (Step 2 pivot/no-dep fallback unavailable)"
# offline exploit lookup (Step 6a) — optional, zero network egress
which searchsploit >/dev/null 2>&1 && echo "searchsploit OK" || echo "searchsploit MISSING (Step 6a — skip this specific check)"
# targeted web-app tools (Step 6c — ALL optional; skip each individually if MISSING)
for t in whatweb nikto feroxbuster arjun sslscan testssl wpscan joomscan commix xsser sqlmap; do which "$t" >/dev/null 2>&1 && echo "$t OK" || echo "$t MISSING (Step 6c — skip this specific check)"; done
```

If nmap is missing:
> "nmap is not installed. Run `/setup-soc` to install it, or install it manually for your OS."
Stop.

`httpx`, `katana`, `gowitness`, and `dnsx` power the web-layer recon in Step 4c; `nuclei` powers
the vuln-scan pass in Step 6b; `searchsploit` powers the offline exploit-lookup pass in Step 6a.
If any are missing, note it and skip only the stages that need
them (the nmap-based host/service scan still runs). Per the standing rule, refresh these before
scanning — they are ProjectDiscovery/sensepost Go binaries in `/usr/local/bin`
(`go install ...@latest` → `sudo install` into `/usr/local/bin`); run `nuclei -update-templates`
after updating nuclei. `gowitness` needs a Chrome/Chromium binary (`/usr/bin/chromium` here).
The **fast-sweep** (`masscan`/`naabu`, Step 2) and **Step 6c web-app** tools are all optional — a
`MISSING` there is not fatal: Step 2 falls back to the stealth `nmap -sn` sweep, and each Step 6c
check is skipped individually (Step 6c already says "skip any tool that's missing"). Only `nmap`
being absent is a hard stop.

---

## Step 1 — Authorization check

**Never skip this step.**

Confirm the target is in scope using **CIDR containment math, not string matching**. A single
IP is treated as a `/32`; a target range is authorized only if it is fully contained within an
authorized scope entry. String `LIKE` matching is unsafe here — it both false-negatives
(`10.0.0.0/16` never substring-matches `10.0.4.5`) and false-positives (`10.0.0.5` matches
`210.0.0.50`), so use `ipaddress` containment instead:

```bash
python3 - "$SOC_DB" <engagement_id> "<subnet_or_ip>" <<'PY'
import sqlite3, sys, ipaddress
db, eid, target = sys.argv[1], sys.argv[2], sys.argv[3]
conn = sqlite3.connect(db)
eng  = conn.execute("SELECT name, status FROM engagements WHERE id=?", (eid,)).fetchone()
rows = conn.execute("SELECT id, target, type, ports, authorized_by FROM scope WHERE engagement_id=?",
                    (eid,)).fetchall()
excl = conn.execute("SELECT id, target, reason FROM exclusions WHERE engagement_id=?",
                    (eid,)).fetchall()
conn.close()

def as_net(s):
    try: return ipaddress.ip_network(s.strip(), strict=False)
    except ValueError: return None
tgt = as_net(target)

authorized = None
for sid, target_s, typ, ports, auth in rows:
    net = as_net(target_s)
    if net is not None and tgt is not None and tgt.version == net.version and tgt.subnet_of(net):
        authorized = (sid, target_s, ports, auth); break                  # IP/CIDR containment
    if net is None and tgt is None and target_s.strip().lower() == target.strip().lower():
        authorized = (sid, target_s, ports, auth); break                  # hostname exact match

# Exclusions override authorization — checked regardless of the scope match above.
excluded, unparsed = [], []
for xid, ex_target, reason in excl:
    ex_net = as_net(ex_target)
    if ex_net is None:
        unparsed.append((xid, ex_target, reason))          # prose/unparseable — can't auto-enforce
        continue
    if tgt is not None and ex_net.version == tgt.version and \
       (tgt.subnet_of(ex_net) or ex_net.subnet_of(tgt) or tgt.overlaps(ex_net)):
        excluded.append((xid, ex_target, reason))

print("ENGAGEMENT:", (eng[0] if eng else "NOT FOUND"), "| status:", (eng[1] if eng else "n/a"))
for xid, ex_target, reason in unparsed:
    print(f"EXCLUSION_NOTE id={xid}: '{ex_target}' (not a parseable IP/CIDR) — reason: {reason} "
          f"— review manually, not auto-enforced")
if excluded:
    for xid, ex_target, reason in excluded:
        print(f"EXCLUDED: '{target}' overlaps exclusion id={xid} target='{ex_target}' reason: {reason}")
elif authorized:
    print(f"SCOPE_ID={authorized[0]}")   # capture — Step 7's findings INSERT needs this scope_id
    print(f"AUTHORIZED: '{target}' ⊆ scope entry '{authorized[1]}' "
          f"(ports={authorized[2]}, authorized_by={authorized[3]})")
else:
    print(f"NOT AUTHORIZED: '{target}' is not contained in any scope entry for engagement {eid}")
PY
```

If the output shows `NOT AUTHORIZED` (or `ENGAGEMENT: NOT FOUND`), **stop immediately** and tell
the user:
> "Target `<subnet>` is not in the scope table for engagement #<id> (<name>). Add it with written authorization before scanning."

**If the output shows `EXCLUDED`, stop immediately — this overrides an otherwise-authorized
match.** An exclusion means the client explicitly carved this target out of scope; unlike a
missing-authorization gap, this is a standing refusal, not something to re-confirm around:
> "Target `<subnet>` overlaps an explicit exclusion for engagement #<id> (<name>): `<reason>`.
> This target cannot be scanned under the current scope — resolve with the client (narrow the
> target to avoid the excluded range, or get the exclusion formally lifted) before proceeding."

**If the output shows `EXCLUSION_NOTE`,** the engagement has an exclusion recorded as free text
(not a parseable IP/CIDR), so it couldn't be checked programmatically — surface the reason to the
operator and ask them to manually confirm the target doesn't fall under it before continuing.

If the engagement status is not `active`, warn the user and ask for confirmation before proceeding.


---

## Step 1b — Rules-of-engagement completeness check (hard gate)

Active scanning sends real traffic at a real client network. If something goes wrong mid-scan —
an outage, a host that turns out to be out of scope, evidence of a prior compromise — the
operator needs a POC to call and pre-agreed stop conditions **right then**, not after the fact.
An engagement missing these fields has no functioning escalation path, so this is a hard stop, not
a warning:

```bash
python3 - "$SOC_DB" <engagement_id> <<'PY'
import sqlite3, sys
db, eid = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(db)
row = conn.execute(
    "SELECT poc_name, poc_contact, testing_window, stop_conditions FROM engagements WHERE id=?",
    (eid,)
).fetchone()
conn.close()
fields = ["poc_name", "poc_contact", "testing_window", "stop_conditions"]
missing = [f for f, v in zip(fields, row or (None,)*4) if not v]
if missing:
    print("MISSING_ROE_FIELDS:", ",".join(missing))
else:
    print("ROE_COMPLETE")
PY
```

**If the output shows `MISSING_ROE_FIELDS`, stop immediately** and tell the user:
> "Engagement #<id> is missing required rules-of-engagement fields: `<missing_fields>`. Active
> scanning needs a POC to call and agreed stop conditions in case something goes wrong mid-scan.
> Provide these and I'll record them before proceeding:
> - POC name/role
> - POC contact (phone + email)
> - Authorized testing window
> - Stop conditions (what halts testing — e.g. evidence of prior compromise, outage/instability, an
>   out-of-scope host)"

Once supplied, record them and re-run this check:
```sql
UPDATE engagements SET poc_name=?, poc_contact=?, testing_window=?, stop_conditions=?
WHERE id=<engagement_id>;
```
Do not proceed to Step 2 until the check prints `ROE_COMPLETE`.

---

## Step 2 — Host discovery

Save all scan output files to `$SOC_DIR/scans/<ClientShortName>/` (one folder per client — create it first with `mkdir -p $SOC_DIR/scans/<ClientShortName>`; `<ClientShortName>` is the same short name used in the filenames) using this naming convention:
`<ClientShortName>-<subnet_dashes>-<phase>-<YYYYMMDD>.nmap`
Example: `ACME-10.0.0.0-16-discovery-20260521.nmap`

**Stealth discipline:** engagement environments have IPS/IDS in place. Use slow timing on discovery too — aggressive sweeps risk being blocked mid-scan and losing visibility.

### Internal scan
```bash
sudo nmap -sn -T2 --scan-delay 500ms --max-rate 50 <subnet> -oN $SOC_DIR/scans/<ClientShortName>/<filename>
```

### External scan
ICMP is typically blocked externally — use `-Pn` and treat TCP-response as alive:
```bash
nmap -sn -Pn -T2 --scan-delay 500ms --max-rate 50 --max-retries 1 <subnet> -oN $SOC_DIR/scans/<ClientShortName>/<filename>
```

Parse the output to build a list of live host IPs. If no hosts are found on an external scan, proceed to Step 3 with the full IP list anyway (hosts may be up but blocking ping).

### Large ranges (larger than /24) — masscan fast sweep first
The stealth `-T2` sweep above does not scale past a /24 — a /16 is 65,536 hosts and at
`--scan-delay 500ms` would take days. For a range **larger than /24**, use `masscan` (via `Bash`,
`/usr/bin/masscan`) to find live hosts fast, then feed **only the responders** into the stealth
nmap service scan in Step 3.

⚠ **masscan is loud by nature** — a high-rate SYN scanner with no fragmentation/stealth equivalent
to the nmap flags. This deliberately trades stealth for tractability: use it only when the range
is too large to sweep slowly *and* the engagement authorizes it. Keep it strictly inside
authorized scope and rate-cap it. If the engagement requires staying under detection thresholds,
narrow the range instead of raising the rate.

```bash
sudo masscan <subnet> \
  -p22,23,25,80,110,135,139,143,389,443,445,500,587,993,995,1194,1443,1723,2083,2087,2096,3306,3389,4443,4500,5060,5061,5900,8080,8443,8888,9090,9443,10443 \
  --max-rate 1000 --open \
  -oL $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-masscan-<YYYYMMDD>.txt
# Extract unique live host IPs for the stealth nmap service scan (Step 3):
awk '/^open/ {print $4}' $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-masscan-<YYYYMMDD>.txt \
  | sort -u > $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-livehosts-<YYYYMMDD>.txt
```
Use the resulting `livehosts` file as `<live_hosts_space_separated>` in Step 3 — nmap then runs its
slow, stealthy `-sV` pass against only the hosts masscan proved alive, keeping the detailed scan
small enough to stay under the stealth timing.

**`naabu` alternative (ProjectDiscovery-native — better when you want a stealthier rate + JSON that
chains into httpx/nuclei).** naabu (`~/go/bin/naabu`, v2.6+) is a SYN/CONNECT scanner that respects
a rate cap and emits JSON the rest of the PD chain consumes directly. Prefer it over masscan on a
`-T2`-style engagement; it's less brutal than masscan's high-rate sweep but still loud vs. the nmap
stealth pass — same scope/authorization/rate discipline applies:
```bash
naabu -list <ip_or_range_file> -rate 500 -silent \
  -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-naabu-<YYYYMMDD>.txt   # host:port lines
# unique live hosts → the Step 3 nmap -sV target list (same as the masscan bridge above):
cut -d: -f1 $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-naabu-<YYYYMMDD>.txt \
  | sort -u > $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-livehosts-<YYYYMMDD>.txt
```
Either scanner feeds the **same** stealth nmap `-sV` pass in Step 3 — pick masscan for raw speed on
huge ranges, naabu for PD-chain interop and a gentler rate.

### Dependency-free / pivot fallback — `~/portscanner.py`
`masscan`, `naabu`, and even `nmap` all need a binary on the box **and** a raw-packet path to the
target. Two situations break both at once — and this is where the stdlib-only `~/portscanner.py`
(threaded TCP-connect scanner with banner grab, zero dependencies) is the *correct* tool, not a
consolation prize:

- **Through a SOCKS pivot** (`ligolo-ng` / `chisel`): SYN scanners (masscan, `nmap -sS`) **cannot
  traverse a SOCKS tunnel** — there is no raw-packet path through it. Only a full TCP-connect scan
  works. It has **native SOCKS5** (`--socks5 HOST:PORT`, `--socks-auth user:pass`), so it tunnels
  through the pivot listener with **no `proxychains` needed** on the (often stripped) foothold —
  target DNS is resolved proxy-side. Wrapping it in `proxychains` also still works if you prefer.
- **On a stripped/locked-down host** with no Go stack and no install rights: it's one stdlib file
  you can paste or `curl` in and run with stock `python3` (no `proxychains`/`PySocks` either).

**Gating (RoE — do not skip):**
- Use it **only** in the two cases above. Whenever `nmap`/`naabu`/`masscan` are present and have a
  direct path to the target, use those instead — **never run this alongside them against the same
  target** (double traffic = double footprint, an RoE violation). It is a fallback, never an
  addition.
- It accepts a single host, a **comma-list**, a **small CIDR**, or `-iL <file>` — fine for sweeping
  the handful of hosts reachable across a pivot. It is **not** a mass sweeper: a hard **1024-host
  cap** stops accidental large sweeps (it errors and points you at masscan/naabu). The `--rate`
  cap is **global across all hosts×ports**, so total connection rate stays bounded regardless of
  target count.
- **Always pass `--rate` for any client target** — the RoE volume/rate cap (mirrors nmap's
  `--max-rate 50`). Add `--jitter 0.3` to break up the launch cadence and `--randomize` to shuffle
  host/port order (both defeat simple rate/sequence IDS heuristics); `--retries 2-3` recovers
  false-negatives on a lossy tunnel. Unlimited (`--rate 0`, the default) is only for a throwaway
  localhost check.
- Scan the **canonical port set** with the built-in presets: `-p external` (35-port set) or
  `-p internal` (48-port set). These are read **live at runtime** from `CLAUDE.md` → "Standard Port
  Lists" (the same single source of truth as the Step 3 nmap lists, so they can't drift out of
  sync; it falls back to a built-in copy only if that file is unreadable). It also accepts an
  nmap-style spec (`-p 22,80,443,8000-8100`) or the positional `start end` range for ad-hoc scans.

```bash
# pivot sweep of a small internal range via the ligolo/chisel SOCKS listener — no proxychains.
# --format hostport writes a ready-to-pipe host:port list (no jq needed); rate-capped + jittered.
python3 ~/portscanner.py 10.0.0.0/28 -p external \
  --socks5 127.0.0.1:1080 --rate 50 --jitter 0.3 --randomize --retries 2 \
  --format hostport -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-pivot-livehostports-<YYYYMMDD>.txt
# feed it straight into the PD chain:
httpx -l $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-pivot-livehostports-<YYYYMMDD>.txt ...   # Step 4c
# for the DB, re-run (or run once) with --json instead of --format hostport — the JSON carries
# host/port/service/banner per line for the Step 7 hosts/findings inserts.
```
(Use `-p internal` on internal engagements. Drop `--socks5` for the no-dep-host case, where you're
already *on* the host.) When nmap *can* run, still prefer the Step 3 stealth `-sV` pass; reach for
this only when nmap can't (pivot / no-dep).

---

## Step 3 — Service enumeration

**Always use the stealth template — never aggressive timing.** Environments have IPS/IDS. The real stealth levers are the **slow timing (`-T2`), scan-delay, and rate cap** — they keep the scan under volume/rate-based detection and avoid getting blocked mid-scan. The fragmentation (`-f --mtu 24`) is a minor supplement: it splits the initial SYN and can slip past naive signature matching, but modern IDS reassemble fragments and it does **not** apply to the `-sV` version probes that follow — so don't rely on it as the primary control. Do **not** use `-A`, `-O`, or the `vuln` NSE category on this first pass.

Run the stealth service scan against all live hosts (or the full target if external with no ping response):

**Port lists are the canonical set defined in `CLAUDE.md` → "Standard Port Lists" (single source of
truth — keep these three in sync). External = 35 ports; internal adds the FTP/DNS/AD/DB block so
Step 3b's AD enumeration (Kerberos 88, LDAPS 636, GC 3268, WinRM 5985/5986) actually has ports to
key off.**

External:
```bash
sudo nmap -sS -T2 -f --mtu 24 \
  --scan-delay 500ms --max-rate 50 \
  -p 22,23,25,80,110,135,139,143,389,443,445,465,500,587,993,995,1194,1443,1723,\
2083,2087,2096,3306,3389,4443,4500,5060,5061,5900,8080,8443,8888,9090,9443,10443 \
  --version-intensity 2 -sV --open \
  <live_hosts_space_separated> \
  -oA $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-services-<YYYYMMDD>
```

For internal scans, add the FTP/DNS/AD/DB ports but keep every timing/fragmentation/rate flag intact:
```bash
sudo nmap -sS -T2 -f --mtu 24 \
  --scan-delay 500ms --max-rate 50 \
  -p 21,22,23,25,53,80,88,110,135,139,143,161,389,443,445,464,465,500,587,636,993,995,\
1194,1443,1723,2083,2087,2096,3268,3306,3389,4443,4500,5060,5061,5432,5900,5985,5986,\
6379,8080,8443,8888,9090,9100,9443,10443,27017 \
  --version-intensity 2 -sV --open \
  <live_hosts_space_separated> \
  -oA $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-services-internal-<YYYYMMDD>
```

The port list may be adjusted per target profile, but the `-sS -T2 -f --mtu 24 --scan-delay 500ms --max-rate 50` flags must stay intact. Parse results: for each host, record IP, open ports, and service banners.

---

## Step 3b — Internal AD / SMB enumeration (internal engagements only)

**Run this only when `<internal|external>` is `internal`** and Step 3 found Windows/Active Directory service ports on one or more hosts — SMB (139/445), LDAP/GC (389/636/3268), Kerberos (88/464), WinRM (5985/5986), or RDP (3389). Skip entirely for external engagements and for hosts without these ports.

These are **local CLIs run via Bash** (not mcpwn tools, so the refresh hook does not cover them). Confirm presence first and skip gracefully if missing:
```bash
for t in nxc enum4linux-ng evil-winrm responder kerbrute smbmap smbclient ldapdomaindump; do which "$t" >/dev/null 2>&1 && echo "$t OK" || echo "$t MISSING"; done
# impacket ships as impacket-<tool>, e.g. impacket-secretsdump / impacket-GetNPUsers / impacket-GetUserSPNs
```

**Scope & authorization still apply** — only the in-scope IPs from Step 1. **Stealth caveat:** SMB/LDAP enumeration is inherently chattier than the nmap stealth pass (there is no `-f`/`--mtu` equivalent). Keep it **targeted to AD hosts only**, avoid the loud options on a first pass, and stop if you're asked to stay under detection thresholds.

### 1. Unauthenticated enumeration (low-risk first pass)
Null/guest session — OS, domain, shares, password policy. Do **not** add `--rid-brute` or user enumeration on the first pass (noisy):
```bash
# NetExec (nxc — the maintained CrackMapExec successor)
nxc smb <ip1> <ip2> ...                          # OS / domain / signing / SMBv1
nxc smb <ip> -u '' -p '' --shares --pass-pol     # null-session shares + lockout policy (read BEFORE any auth attempt)
nxc ldap <ip> -u '' -p ''                         # anonymous LDAP bind info, naming context
enum4linux-ng -A <ip>                             # consolidated SMB/RPC/LDAP enum
```
Record: domain/forest name, SMB signing (unsigned = relay-capable), SMBv1 presence, readable shares, and the **account-lockout policy** — you need `pass-pol` before any credential work below.

Deeper unauthenticated share/object recon (still low-risk, targeted to AD hosts):
```bash
smbmap -H <ip>                                    # share list + read/write perms at a glance
smbclient -L //<ip>/ -N                           # null-session share listing (manual browse: smbclient //<ip>/<share> -N)
ldapdomaindump -u '' -p '' ldap://<dc_ip> -o $SOC_DIR/scans/<ClientShortName>/ldd-<ip>-<YYYYMMDD>/  # anon LDAP → users/groups/computers HTML+JSON (if anon bind allowed)
```

### 1b. Pre-auth user enumeration & Kerberos roasting (quiet, high-value)
Kerberos pre-auth abuse needs **no credentials** and is far quieter than spraying — do it before any password work. Respect the lockout policy read above (username enum does not increment lockout; spraying does).
```bash
# kerbrute — validate usernames pre-auth against the DC (needs a user list + domain/realm)
kerbrute userenum -d <domain> --dc <dc_ip> /usr/share/seclists/Usernames/xato-net-10-million-usernames.txt
# AS-REP roast — users with "do not require Kerberos pre-auth"; crackable offline (hashcat 18200)
impacket-GetNPUsers <domain>/ -no-pass -usersfile users.txt -dc-ip <dc_ip> -format hashcat
# Kerberoast — SPN accounts' service tickets; crackable offline (hashcat 13100). Needs ONE valid cred:
impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc_ip> -request -outputfile kerberoast.hashes
```
Feed captured AS-REP/TGS hashes to **offline** cracking only (see red-team arsenal: hashcat/john) — never online.

### 1c. Attack-path mapping — BloodHound (authenticated, targeted)
With one valid credential, collect the AD graph so you can *see* privilege paths instead of guessing. The `bloodhound` binary here is the GUI viewer; **collection** is via NetExec (already present) — no separate collector needed:
```bash
nxc ldap <dc_ip> -u <user> -p <pass> --bloodhound --collection All --dns-server <dc_ip>
# → .json/.zip to import into the BloodHound GUI (`bloodhound`) for path analysis (e.g. → Domain Admins).
```
Log the shortest attack path to a high-value target as a `high` finding **with the path** as evidence.

### 2. LLMNR/NBT-NS/mDNS poisoning — `responder` (EXPLICIT authorization required)
This is an **active man-in-the-middle** on the local segment — the loudest, most intrusive thing in this step. **Do not run poisoning without explicit written authorization for on-network credential capture.** Start in **analyze-only** mode (observes, does not poison) and stop there unless authorized to poison:
```bash
sudo responder -I <interface> -A          # ANALYZE only — passive observation, no poisoning
# Active poisoning (authorized engagements only; captures NetNTLMv2 hashes):
# sudo responder -I <interface>
```
Captured NetNTLMv2 hashes are for **offline** cracking (hashcat mode 5600) or relay (`ntlmrelayx`) — never crack/relay outside the authorized scope and window.

### 3. Authenticated actions (only with engagement-authorized credentials)
Once the engagement provides — or you lawfully obtain in scope — valid credentials, and **after** checking the lockout policy:
```bash
nxc smb <ip> -u <user> -p <pass> --shares --users     # authenticated share/user enum
nxc smb <ip> -u <user> -p <pass> -M spider_plus        # find interesting files in shares
# Post-exploitation (evidence-gathering; keep output for the finding):
evil-winrm -i <ip> -u <user> -p <pass>                 # interactive WinRM shell (5985/5986)
impacket-secretsdump <domain>/<user>:<pass>@<ip>       # dump SAM/LSA/NTDS (high-impact — log carefully)
```

**Credential attacks (password spraying / brute) are the loudest action here** and follow the red-team credential rule: only in-scope accounts the engagement authorizes, **one password per round against the lockout threshold you just read**, and `--continue-on-success` off unless intended:
```bash
# Spray ONE password across users — never loop passwords per user (lockout risk):
nxc smb <dc_ip> -u users.txt -p '<SinglePassword>' --continue-on-success
```

**Log to the DB (Step 7)** with the same severity guard: unauthenticated exposure (null-session shares, SMBv1, unsigned SMB) is a real finding, but do not rate `critical` without confirmed evidence. A dumped hash / readable sensitive share with proof is a `high`; an authenticated foothold with a captured shell is `high`/`critical` **with** the evidence attached.

---

## Step 4 — Asset classification

For each live host, classify its probable role using **all three signals together**: open ports, service banners, and hostname/PTR record.

| Asset Type | Classification Signals | High Value? |
|---|---|---|
| Public web server | Ports 80/443 open + HTTP content served + hostname like `www`, `portal`, `lms`, `canvas`, `mysite` | Yes |
| Email gateway | SMTP/IMAP/POP open OR hostname like `mail`, `smtp`, `mx`, `exchange` | Yes |
| VPN / remote access gateway | Ports 500/4500/1194/1723 open OR hostname like `vpn`, `remote`, `ras`, `access` | Yes |
| Identity / directory server | Port 389 open OR hostname like `dc`, `ldap`, `ad`, `directory`, `auth` | Yes |
| DNS server | Port 53 open and responding authoritatively | Yes |
| Admin / management panel | Non-standard HTTPS (8443, 9090, 10443, 4443) OR hostname like `admin`, `mgmt`, `monitor`, `manage`, `dashboard` | Yes |
| Firewall / edge device | Gateway IP position, low service count, vendor banner (Cisco, Palo Alto, Fortinet, pfSense) | Yes |
| Student information system | Hostname like `banner`, `erp`, `sis`, `peoplesoft`, `colleague` | Yes |
| Internal file server | SMB/445 only, no web, no remote access | No |
| Printer / IoT | Hostname like `printer`, `copier`, `camera`, `ap-`, `switch-` OR port 9100 | No |
| Internal workstation | Single host, no server-class ports, private IP in .0/24 | No |

Add the classification to the `type` field when inserting into the `hosts` table.

**Ingest the passive perimeter-appliance handoff (`/osint-recon` Step 5c).** If passive recon
flagged candidate **firewalls / VPN gateways** (FortiGate/FortiOS, Palo Alto GlobalProtect/PAN-OS,
Ivanti Connect Secure, Citrix NetScaler, Cisco ASA/Firepower, SonicWall, Check Point, Sophos,
Juniper SRX, pfSense) for in-scope IPs, treat them as **priority confirmation targets** here — the
passive pass could only *infer* product/version from third-party banners. Confirm the live product
and exact firmware version (nmap `-sV`; TLS cert CN / `http.title` on the mgmt or SSL-VPN port —
10443 FortiGate, 4433 SonicWall, 443 GlobalProtect/NetScaler/Pulse/ASA, IKE 500/4500), then map the
confirmed version to KEV in Step 6/6b. A KEV-affected, internet-facing VPN/firewall is the single
highest-priority finding class — escalate above the passive `medium` cap **only** once the version
is confirmed on the live host (Step 7 severity guard), recording the version + source as evidence.

---

## Step 4b — Web header grab (hosts with 80/443 open)

Any time the scan produces hosts with port 80 or 443 open, follow up with curl header analysis before finalizing — this surfaces what nmap misses: internal header leakage, missing security headers, HSTS config, version disclosures, and cookie structure.

For each host with an open HTTP/HTTPS port:
```bash
curl -skI -L https://<ip>/    # and http://<ip>/ for port 80
```

Record notable headers in the host `notes` field. Flag as findings where appropriate:
- Missing `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options` → low/info
- `Server:` / `X-Powered-By:` version disclosure → info (feeds Step 4 classification and Step 7 EOL checks)
- `Set-Cookie` without `Secure`/`HttpOnly` → low

---

## Step 4c — Web-layer recon (httpx → katana → gowitness)

Run this whenever Step 3 found in-scope hosts with a web port open (80/443/8080/8443). It is the
active complement to the **passive** subdomain/URL names gathered in `/osint-recon` — here we
finally probe, crawl, and screenshot, but **only against authorized in-scope IPs already
discovered above**. Do **not** feed in new hostnames/domains from `/osint-recon` unless they
resolve (via Step 5 / `dnsx`) to an authorized in-scope IP.

**Stealth discipline still applies** — IPS/IDS is present. Keep the rate limits below intact;
they hold httpx/katana well under the thresholds the nmap flags respect. Screenshotting is one
GET per host and is low-noise.

Build the web-host target file from the live hosts in Step 3 (one IP per line):
```bash
WEB=$SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-webhosts-<YYYYMMDD>.txt
printf '%s\n' <ip1> <ip2> ... > "$WEB"
```

**Pivot / connect-scan input (Step 2 `~/portscanner.py` fallback).** If Step 2 produced the port
data via the pivot/no-dep fallback, skip the manual `printf` — derive `$WEB` straight from its
output, keeping only web ports as `host:port` lines (httpx probes those directly):
```bash
# from a --format hostport file:
grep -E ':(80|443|8080|8443|8888|9090|9443)$' \
  $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-pivot-livehostports-<YYYYMMDD>.txt | sort -u > "$WEB"
# …or from a --json connectscan:
# jq -r 'select([.port]|inside([80,443,8080,8443,8888,9090,9443])) | "\(.host):\(.port)"' \
#   $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<host>-connectscan-<YYYYMMDD>.jsonl | sort -u > "$WEB"
```
⚠ **If Step 2 scanned through a SOCKS pivot, the whole web chain must traverse the same proxy** —
add `-proxy socks5://<HOST:PORT>` to the `httpx` and `katana` commands below (and `nuclei` in
Step 6b), and route gowitness's Chromium through it
(`--chrome-flags "--proxy-server=socks5://<HOST:PORT>"`). Everything else in this step is unchanged.

**1. httpx — probe & fingerprint** (richer than the Step 4b `curl`; confirms which hosts truly
serve web and captures status/title/tech/server):
```bash
httpx -l "$WEB" \
  -sc -title -td -server -location -ip -silent \
  -rl 10 -threads 10 -timeout 10 -retries 1 \
  -json -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-httpx-<YYYYMMDD>.jsonl
# derive the live-URL list the next two stages consume:
jq -r 'select(.url) | .url' \
  $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-httpx-<YYYYMMDD>.jsonl \
  > $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-liveurls-<YYYYMMDD>.txt
```

**2. katana — bounded crawl** for endpoints/parameters/JS routes (depth-capped and rate-limited
to stay stealthy). Raise `-depth` to 3 and add `-kf robotstxt,sitemapxml` only if you need known
files (that flag requires depth ≥ 3):
```bash
katana -list $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-liveurls-<YYYYMMDD>.txt \
  -depth 2 -js-crawl -rl 10 -c 3 -rd 1 -timeout 10 -silent \
  -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-katana-<YYYYMMDD>.txt
```
**Wider net when a plain crawl comes up thin — use katana's own modes, not a second crawler.** A
second active crawler (e.g. `hakrawler`) just re-fetches the same target for more traffic/noise and
negligible new coverage — katana v1.6+ already supersets it. Reach for these instead:
- `-hl` / `-hybrid` — **headless Chrome** for JS-rendered SPAs a plain crawl misses (loudest; use sparingly).
- `-kf all` + `-jsluice` (needs `-depth 3`) — known files (robots/sitemap) + deeper JS endpoint extraction.
- **Seed from the blue side's `gau` output** (passive, no extra target traffic): feed the deduped
  `*-gau-*.txt` URL list in as additional `-list` input so archived endpoints get crawled/confirmed too.

**3. gowitness — screenshot** the live hosts for visual triage and the report (uses local
Chromium; `--delay`/`--threads` kept gentle):
```bash
gowitness scan file \
  -f $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-liveurls-<YYYYMMDD>.txt \
  --chrome-path /usr/bin/chromium \
  --screenshot-path $SOC_DIR/scans/<ClientShortName>/screenshots-<subnet_dashes>-<YYYYMMDD> \
  --threads 4 --delay 3 --timeout 30 \
  --write-db --write-db-uri sqlite://$SOC_DIR/scans/<ClientShortName>/gowitness-<subnet_dashes>-<YYYYMMDD>.sqlite3
# browse results later with: gowitness report server --db-uri sqlite://<the .sqlite3 above>
```

**Fold results into the DB (Step 7):**
- Add each host's httpx `title` / `webserver` / `tech` and its screenshot path to the host `notes`.
- Skim katana output for high-value paths (`/admin`, `/login`, `/api`, `/dev`, `/backup`,
  `/.git`, `/actuator`, `/phpmyadmin`) and log each as an `info` finding with the URL as evidence
  — apply the same severity guard as elsewhere (nothing above `medium` without confirmed evidence).
- A reachable admin/login panel or exposed `.git`/backup path is worth a `medium` with the
  screenshot + URL as evidence.

---

## Step 5 — DNS recon

For each live host, perform a reverse DNS lookup. **Prefer the locally installed `dnsx`** — it
resolves PTRs in bulk with no third-party quota and is already in the toolchain:
```bash
dnsx -l $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-livehosts-<YYYYMMDD>.txt \
  -ptr -resp -silent -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-ptr-<YYYYMMDD>.txt
# single host: dig +short -x <ip> @8.8.8.8
```
Fall back to the HackerTarget API only if you need it (note: ~50 lookups/day on the free tier, so
it's a last resort, not the default):
```bash
curl -s "https://api.hackertarget.com/reversedns/?q=<ip>"
```

For the engagement's primary domain (derive from scope or hostnames found), run:
```bash
dig +short A <domain> @8.8.8.8
dig +short MX <domain> @8.8.8.8
dig +short NS <domain> @8.8.8.8
dig +short TXT <domain> @8.8.8.8
```

Save DNS results in the host's `notes` field in the DB.

**Bulk-resolve passive subdomains with `dnsx`.** When `/osint-recon` produced a subdomain list
(CT logs / `subfinder`), resolve it here to turn names into IPs and drop dead entries:
```bash
dnsx -l $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-subdomains-<YYYYMMDD>.txt \
  -a -resp -silent \
  -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-resolved-<YYYYMMDD>.txt
```
This is the passive→active bridge: `/osint-recon` collected the names without touching the
target; `dnsx` resolves them so you can see which map to **authorized in-scope IPs**.

**Scope note:** hostnames/domains discovered here are recorded for context only. Keep scanning scoped to the authorized **IP addresses** — do not expand the scan to hostnames, domains, or URLs surfaced by DNS unless the user explicitly asks and they map to authorized in-scope IPs. A resolved subdomain whose IP is **outside** authorized scope is out of bounds — record it, do not scan it.

---

## Step 6 — Exposure enrichment (high-value assets only)

**Only enrich hosts classified as high-value in Step 4.** These are `recon-mcp` passive reads
(stored third-party scan data, not packets to the target) — both are granted to the red-team
agent. Do **not** use `mcp__shodan__ip_lookup`; there is no standalone `shodan` MCP server on
this box (only `mcpwn` + `recon-mcp` are configured).

**Do not skip this step and do not wait for user confirmation — attempt lookups automatically.** If a lookup fails, note the failure and continue with the remaining hosts rather than stopping.

For each high-value host:
1. **`mcp__recon-mcp__internetdb_lookup` first** — keyless and consumes **zero Shodan query
   credits**. Returns open ports, hostnames, CPEs, tags, and known CVEs. Use it to decide which
   hosts warrant a credit-spending deep look.
2. **`mcp__recon-mcp__shodan_host_lookup`** on the hosts InternetDB flagged as interesting —
   pulls what InternetDB can't: service **banners/versions**, product/OS detail, last-seen date,
   full CVE/tag context.

For each host:
- Extract: open ports the index sees, service banners, hostnames, last-seen date, any CVEs/tags.
- Add the observations to the host's `notes` field, tagged with the source (`InternetDB:` / `Shodan:`).
- If the index reveals additional open ports nmap missed, note them and consider an info-level finding.
- Apply the Step 7 severity guard — index data is passive/inferred, so cap any resulting finding
  at `medium` and note the confirmation gap.

**If a lookup fails** (network error, HTTP 1005, auth/block): record `"Shodan: blocked/unavailable"` in the host notes, and at Step 8 tell the user: "Shodan was blocked for N hosts — switch to a mobile hotspot and re-run `mcp__recon-mcp__shodan_host_lookup` for: [list of IPs]." (InternetDB is keyless and usually still works when the credited Shodan endpoint is blocked.)

---

## Step 6a — Offline exploit lookup (searchsploit)

For every service product/version identified in Step 3 (nmap `-sV` banners) or Step 6
(Shodan/InternetDB banners), check the local Exploit-DB mirror alongside the online CVE lookups.
**Zero network egress** — this queries a local database file, not a third party, so it costs
nothing against the stealth/rate budget and covers every service, not just web hosts (Step 6b's
`nuclei` only reaches HTTP(S)).

```bash
searchsploit "<product> <version>"      # e.g. searchsploit "vsftpd 2.3.4"
searchsploit -w "<product> <version>"   # include the Exploit-DB URL in output — cite as evidence
```

Refresh the local mirror before relying on it (same "update tooling before scanning" standing
rule as the rest of the arsenal):
```bash
searchsploit -u
```

- A hit is a **candidate, not confirmation** — searchsploit matches on the banner string, which
  can be generic, version-masked, or a backported-patch false match. Apply the same severity guard
  as Step 6/6b: cap at `medium` unless independently confirmed (e.g. corroborated by a matching
  `nuclei` template hit or manual verification), and record the `EDB-ID` + URL as evidence.
- Complements, doesn't replace, Step 6's `cve_search`/`cve_lookup` (online, CVE-numbered) and Step
  6b's `nuclei` (template-based, web-only) — this is the offline, product-name-driven pass that
  catches services those miss (SSH, FTP, SMB, database ports, etc.) and needs no target/internet
  reachability at all.
- `searchsploit` missing is not fatal — skip this step individually (per Step 0).

**Fold into Step 7** the same way as other findings: `reproduction` = the exact `searchsploit`
command, `evidence` = `EDB-ID` + the banner it matched, severity per the guard above.

---

## Step 6b — Vulnerability scanning (nuclei)

Run this **whenever Step 4c produced a live-URL list** (in-scope web hosts on 80/443/8080/8443).
This is the automated vuln pass that turns the discovery/classification above into evidence-backed
findings — without it, everything above `info` relies only on the manual EOL-banner heuristics in
Step 7. Scope is the **authorized in-scope live URLs only** (the `liveurls-<date>.txt` file
httpx produced in Step 4c) — never feed in hostnames that don't resolve to authorized IPs.

**Standing rule:** update templates first. **Stealth discipline still applies** — rate-limit, and
exclude intrusive/DoS/brute templates on this first pass (they are loud and can disrupt the
target):
```bash
nuclei -update-templates    # per the "update tools before scanning" rule

LIVEURLS=$SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-liveurls-<YYYYMMDD>.txt
nuclei -list "$LIVEURLS" \
  -rl 10 -c 10 -timeout 10 -retries 1 \
  -severity low,medium,high,critical \
  -etags intrusive,dos,fuzzing,brute-force \
  -stats -silent \
  -jsonl -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-nuclei-<YYYYMMDD>.jsonl
```
- `-rl 10 -c 10` holds nuclei to the same gentle rate as the httpx/katana passes; `-etags` drops
  the templates that would breach stealth or risk instability. Drop `-severity` to include `info`
  only if you want the full exposure list (it can be noisy).
- If a specific product/version surfaced in Step 3/6 (e.g. an exposed panel or known CVE), you can
  target it precisely with `-tags <tech>` or `-id <template-id>` instead of a full run.

**Fold results into the DB (Step 7):** each nuclei hit becomes a finding — use its
`template-id`, `matcher-name`, `matched-at` (URL), and any `classification` (CVE/CWE/CVSS) it
reports. **Apply the Step 7 severity guard rigorously:** nuclei severity is the *template's*
rating, not confirmation against this host. Keep the finding at nuclei's severity only when the
match is unambiguous (e.g. a returned version string or reflected payload); otherwise cap at
`medium` and note "nuclei match — confirm manually" in the description. Do not promote a
`nuclei`-tagged CVE to `critical` without corroborating evidence (the Step 8 validation pass, or a
second tool). Record the exact `nuclei` command as the finding's `reproduction`.

---

## Step 6c — Targeted web-app scanning (optional, after nuclei)

When nuclei or Step 4 flags an interesting web host (a CMS, a login/admin panel, a specific stack),
follow up with the specialized scanners below — all against the **authorized in-scope live URLs
only**, same rate/stealth discipline, `info`-until-confirmed severity guard. Skip any tool that's
missing.
```bash
whatweb -a1 <url>                                  # tech/CMS/version fingerprint (a1 = stealthy, passive-ish)
sslscan <host:443>   ||  testssl <host:443>        # TLS: weak ciphers, protocols, cert/expiry (a common report finding)
nikto -host <url> -Tuning 123bde -nointeractive    # classic server misconfig/known-file scan (skip loud tuning 6=DoS)
feroxbuster -u <url> -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  --rate-limit 20 -d 2 -q                           # recursive content discovery (deeper than gobuster/ffuf)
arjun -u '<url-endpoint>' -oT arjun-<host>.txt      # discover HIDDEN GET/POST params on a dynamic endpoint
```
`arjun` finds parameters that don't appear in the crawl (katana) or content brute (feroxbuster) —
run it on dynamic endpoints before the injection checks below so `sqlmap`/`commix`/`xsser` have the
real parameter surface to test.
CMS-specific (only when whatweb/nuclei identifies the CMS):
```bash
wpscan --url <url> --enumerate vp,vt,u --stealthy   # WordPress (vuln plugins/themes/users). --api-token <WPVulnDB> for CVE data
joomscan -u <url>                                    # Joomla
```
Active injection confirmation — **only on a parameter nuclei/katana already flagged**, and only with authorization to exploit (this modifies requests, not just reads):
```bash
sqlmap -u '<url-with-param>' --batch --level 2 --risk 1     # SQLi (already in the arsenal)
commix -u '<url-with-param>' --batch                        # OS command injection
xsser -u '<url-with-param>'                                 # reflected/stored XSS
```
Fold each confirmed issue into Step 7 with the exact command as `reproduction` and the tool's
evidence (matched banner, cipher list, reflected payload). Redundant alternatives if a primary is
missing: `dirsearch`/`wfuzz` for content discovery, `ncrack` for login brute — pick one, don't
double-scan (noise).

---

## Step 6d — Web-login credential stuffing (explicit authorization required)

**Distinct from Step 3b's password spraying.** Spraying tries *one guessed password* across many
accounts to dodge lockout thresholds. **Stuffing tries known username:password *pairs*** —
sourced from a real breach corpus, not guessed — against a **web login form**, on the premise of
credential reuse. Different technique, different data source, different target surface (web
auth, not AD/SMB) — do not conflate the two or reuse Step 3b's authorization as covering this.

**Gating — do not skip:**
- **Requires its own explicit authorization**, separate from the general active-scan go-ahead for
  this engagement. Confirm with the operator that credential-*stuffing* specifically (not just
  spraying) is in the ROE before running anything below — same standard as Step 3b's responder
  gate.
- **Only use a lawfully-sourced, org-relevant credential corpus** — pairs the client provided
  directly, or a breach corpus already confirmed (via `/osint-recon` Step 7 `hibp-check`) to
  involve the org's own domain and known to include a `[creds]` (password/hash) data class.
  `hibp-check` only proves breach *membership*; it does not hand you plaintext pairs — sourcing
  the actual corpus is a separate, engagement-specific step. Never run this against a generic
  public combo-list with no connection to the target org.
- **Target only login endpoints on in-scope, authorized IPs** discovered in Step 4c (`liveurls`) —
  never a hostname that doesn't resolve to an authorized IP.

Quick tool check (skip gracefully if missing — all are optional, pick one):
```bash
for t in hydra medusa ffuf ncrack; do which "$t" >/dev/null 2>&1 && echo "$t OK" || echo "$t MISSING"; done
```

**1. Identify login endpoints** from the Step 4c crawl/probe output:
```bash
LIVEURLS=$SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-liveurls-<YYYYMMDD>.txt
grep -iE '/(login|signin|log-in|sign-in|auth|portal|admin|wp-login\.php)' \
  $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<subnet_dashes>-katana-<YYYYMMDD>.txt "$LIVEURLS" \
  2>/dev/null | sort -u
```

**2. Account-safety discipline (the whole point of this step):**
- **One attempt per pair, no retries** — a pair either works or it doesn't; do not loop variations of it.
- **Cap total attempts per username** across the whole pair list, and stop that username early if
  a lockout/CAPTCHA/WAF-challenge response appears — read error text and status codes for lockout
  signals before continuing (same principle as reading `--pass-pol` in Step 3b, just no formal
  policy query on a generic web login).
- **Heavily rate-limited and jittered** — this is a login form on a monitored perimeter, not an
  internal SMB share; treat it as louder than spraying, not quieter.
- **Stop immediately on any lockout/CAPTCHA/WAF trigger** — do not attempt to bypass or retry
  through it.

**3. Run it — `hydra` (native `http-post-form` combo-pair support is the best fit here):**
```bash
# combos.txt: one "user:pass" per line, from the authorized corpus (Step 6d gating above)
hydra -C combos.txt -t 1 -W 5 -w 30 \
  <host> https-form-post \
  "/login:username=^USER^&password=^PASS^:F=incorrect" \
  -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<host>-stuffing-<YYYYMMDD>.txt
```
`-t 1 -W 5 -w 30` keeps it to one thread with a 5s connect wait and 30s between attempts — slower
than hydra's defaults, deliberately, to stay under lockout/rate detection. `-C combos.txt` feeds
`user:pass` pairs directly (not hydra's usual separate `-L`/`-P` cartesian product, which would
turn stuffing back into spraying/brute-force). Adjust the `F=` failure string to match the
target's actual login-failure response.

**Alternatives** (pick one, don't double-attack the same login — noise and duplicate lockout
risk): `medusa -M http -C combos.txt -h <host>` (module-based, similar combo-pair mode);
`ffuf_fuzz` with a POST-body template and `-mode pitchfork` reading two aligned wordlists (user
list + matched password list) for a web-native combo-pair run already in this toolchain; `ncrack`
for non-HTTP login services (RDP/SSH/FTP) if the reused pair might apply beyond the web app.

**Fold into Step 7:** a confirmed valid pair is a `high` finding — **credential reuse confirmed**,
title it `Credential Stuffing: Valid Reused Credential — <host>`, evidence = the username **and**
the fact a valid pair was found (never store the plaintext password in the DB/report — redact per
the report-masking rule), `attack_id` = **T1078** (Valid Accounts). If MFA blocked the login after
a valid password match, note that explicitly — it's still a reuse finding, just not full account
takeover; do not rate it above `medium` without a confirmed MFA bypass. Record the exact command
(with the password redacted) as `reproduction`.

---

## Step 7 — DB logging

### Log each live host
```sql
INSERT INTO hosts (engagement_id, ip, hostname, type, status, notes)
VALUES (
  <engagement_id>,
  '<ip>',
  '<hostname_or_null>',
  '<asset_type_from_classification>',
  'up',
  '<dns_records_and_shodan_summary>'
);
```

If a host already exists for this engagement + IP, UPDATE instead of INSERT.

### Log info-level findings for notable services

Create an `info` severity finding for each high-value asset discovered:
```sql
INSERT INTO findings (engagement_id, scope_id, title, severity, host, port, description, evidence, attack_id, status)
VALUES (
  <engagement_id>,
  <scope_id>,          -- the SCOPE_ID printed by Step 1's authorization check
  '<Asset Type> Identified: <hostname_or_ip>',
  'info',
  '<ip>',
  <primary_port>,
  'Asset classified as <type> based on <signals used>. Flagged for detailed review.',
  '<service banner or Shodan summary>',
  '<attack_id_or_null>',   -- MITRE technique from the ATT&CK-tagging list below (e.g. T1046)
  'open'
);
```

### Ingesting a pivot / connect-scan (`~/portscanner.py`)
When Step 2's fallback produced the port data, its `--json` connectscan **is** the evidence source
for the two inserts above — one JSON object per open port carrying `host` / `port` / `service` /
`banner`. Iterate it and feed each row into the `hosts` + `info`-finding INSERTs: use `banner` as
the finding `evidence` (and in the host `notes`), `port` as `<primary_port>`, and tag each
open-port finding **T1046** (Network Service Discovery) — the same technique as any port sweep:
```bash
jq -c '.' $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-<host>-connectscan-<YYYYMMDD>.jsonl | while read -r row; do
  H=$(jq -r '.host' <<<"$row"); P=$(jq -r '.port' <<<"$row")
  SVC=$(jq -r '.service' <<<"$row"); B=$(jq -r '.banner // ""' <<<"$row")
  # → build the hosts + info-finding INSERTs from H/P/SVC/B (evidence="$B", port=$P, attack_id='T1046').
  #   Quote/escape $B for SQL (it's attacker-influenced banner text); prefer parameterized inserts.
done
```
**Severity guard applies with extra force here:** a connect-scan banner proves an *open service*,
but any version/CVE claim read off a grabbed banner stays capped at `medium` until confirmed live —
a banner crossing a pivot can be truncated or proxy-mangled, so treat it as unconfirmed by default.

For any service with a notably old version in the banner (check against well-known EOL dates for Apache, OpenSSL, IIS, nginx, OpenSSH), automatically escalate to a `medium` or `high` finding with an appropriate title and description.

**Severity guard — do not over-rate on unconfirmed versions.** Never assign `critical` unless the affected version is actually confirmed in a banner/evidence. If the version is masked, ambiguous, or inferred (e.g. tcpwrapped, generic banner, perimeter SYN-proxy), cap the finding at `medium` or lower and **explicitly note the confirmation gap** in the description (e.g. "version not confirmed passively; requires authenticated check"). A plausible-but-unconfirmed CVE is not a critical.

EOL version thresholds to flag automatically:
- Apache < 2.4.50 → high
- OpenSSL 1.0.x → high
- OpenSSL 1.1.0 → medium
- IIS < 10.0 → medium
- OpenSSH < 8.0 → medium
- PHP < 8.0 → medium
- nginx < 1.18 → low

### ATT&CK tagging (set `attack_id` on each finding)
Populate the `attack_id` column with the MITRE ATT&CK technique ID(s) the finding maps to
(comma-separated) so the report and the `/validate-logs` detection pass line up. **Cross-check
technique/sub-technique IDs against the canonical source, https://attack.mitre.org/, rather than
tagging from memory** — the same discipline Step 6 applies to CVEs against NVD/KEV. IDs get
retired, split into sub-techniques, or renumbered between ATT&CK releases, so verify before
writing one to the DB rather than assuming the mapping below is still current. Common mappings
for this workflow (verify each against the site before use):
- Open/enumerated service, port sweep, InternetDB/Shodan exposure → **T1046** (Network Service Discovery)
- Exposed web app / public-facing service with a known CVE → **T1190** (Exploit Public-Facing Application)
- nuclei-detected exposed admin/login panel or default creds → **T1190** (+ **T1078** Valid Accounts if creds work)
- SMB null-session / share enumeration (Step 3b) → **T1135** (Network Share Discovery)
- LDAP/AD enumeration → **T1087** (Account Discovery) / **T1069** (Permission Groups Discovery)
- responder LLMNR/NBT-NS poisoning → **T1557.001** (LLMNR/NBT-NS Poisoning and SMB Relay)
- Credential spray / brute-force (Step 3b) → **T1110.003** (Password Spraying)
- Credential stuffing — valid reused pair confirmed (Step 6d) → **T1110.004** (Credential
  Stuffing) + **T1078** (Valid Accounts)
- Leaked credential in public repo (from `/osint-recon`) → **T1552.001** (Credentials In Files)
Leave `attack_id` NULL when no technique cleanly applies (e.g. a pure hygiene/header finding). For
a finding already inserted, set it with `UPDATE findings SET attack_id='<Txxxx>' WHERE id=<finding_id>;`.

---

## Step 8 — Summary

Print a clean summary table:

```
Scan complete — <engagement name>
Target: <subnet>  |  Type: <internal|external>  |  Date: <YYYYMMDD>

HOSTS
  Live hosts discovered:   N
  High-value assets:       N
  Asset types found:       [web-server, mail-gateway, ...]

FINDINGS LOGGED
  High:    N
  Medium:  N
  Low:     N
  Info:    N

WEB LAYER (Step 4c)
  Live web hosts (httpx):  N
  Endpoints crawled:       N   (notable: [/admin, /login, /api, ...])
  Screenshots captured:    N

VULN SCAN (Step 6b — nuclei)
  Templates matched:       N   (crit: N, high: N, med: N, low: N)
  Notable:                 [CVE-…, exposed-panel, misconfig, …]  (severity-guarded)

AD / SMB (Step 3b — internal only)
  AD/SMB hosts enumerated: N
  Domain / forest:         <name or n/a>
  Exposure:                [SMBv1, unsigned SMB, null-session shares, anon LDAP]
  Credential capture:      <responder hashes / none>   (authorized: yes/no)

CREDENTIAL STUFFING (Step 6d — web login, authorized only)
  Login endpoints tested:  N
  Pairs attempted:         N   (corpus source: <client-provided / hibp-confirmed breach>)
  Valid reused creds:      N   (MFA-blocked: N)
  Lockout/CAPTCHA halts:   N

SCAN FILES
  $SOC_DIR/scans/<ClientShortName>/<discovery-file>.nmap
  $SOC_DIR/scans/<ClientShortName>/<services-file>.nmap
  $SOC_DIR/scans/<ClientShortName>/<httpx-file>.jsonl
  $SOC_DIR/scans/<ClientShortName>/<katana-file>.txt
  $SOC_DIR/scans/<ClientShortName>/screenshots-<subnet>-<date>/

DB
  Hosts inserted/updated:  N
  Findings inserted:       N
```

### Numbered walkthrough (always include after the table)

After the summary table, present a **numbered, step-by-step walkthrough** of the findings and next actions — not just the raw table. For each notable finding: what it is, why it matters, and what to do next. Define any jargon and explain the reasoning briefly (the operator is building SOC skills), and keep it scoped to what the scan actually observed.

Example shape:
```
1. <Host/finding> — <plain-language what it is>. Why it matters: <risk>. Next: <action>.
2. ...
N. Overall next actions: <e.g. verify unconfirmed versions, review high-value assets>.
```

Then ask the user:
> "Would you like to generate the report now? (`/generate-report <engagement_id>`) — or, if this
> engagement captured defender telemetry (EVTX/pcap), run
> `/validate-logs <engagement_id> <evidence_path>` first to confirm which of these actions were
> logged/alerted (purple-team loop), so the report includes detection coverage."
