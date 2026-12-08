# osint-recon

Run **passive** OSINT reconnaissance for a SOC engagement (Phase 3 of the workflow). Gathers WHOIS/ASN ownership, DNS records + passive DNS history, email-security posture (SPF/DMARC/DKIM), Certificate Transparency subdomains, subdomain-takeover candidates, Shodan/Censys exposure, cloud-bucket exposure, breach-credential exposure, and public-repo/employee footprint — reading only third-party data, never touching the target directly. Logs assets and info-level findings to the engagement database, then hands off to `/scan-subnet` for active work.

## Usage
```
/osint-recon <engagement_id> <domain_or_ip>
```

**Examples:**
```
/osint-recon 3 example.org
/osint-recon 4 203.0.113.41
```

If any argument is missing, query the DB for active engagements and ask the user to supply the missing values before proceeding.

---

## Step 0 — Prerequisites check

Read the operator config:
```bash
cat ~/SOC/.soc-config 2>/dev/null || echo "MISSING"
```

If the file does not exist:
> "SOC workspace is not set up. Please run `/setup-soc` first — it will create the database, directory structure, and config file."

Stop immediately if config is missing.

If it exists, parse it and set for use in all subsequent steps:
- `SOC_DIR` — base workspace directory
- `SOC_DB` — full path to the SQLite database
- `SOC_OPERATOR_NAME`, `SOC_OPERATOR_EMAIL`, `SOC_OPERATOR_ORG` — operator identity

The passive tooling here is MCP-based (`recon-mcp`); there is no CLI prerequisite to check.

---

## Step 1 — Authorization check

**Never skip this step.**

Confirm the target is in scope using **CIDR/domain containment, not string `LIKE`** (same
robust gate as `/scan-subnet` Step 1). An IP target is authorized only if contained in an
IP/CIDR scope entry; a domain target matches a scope entry that is the same domain or a parent
domain (so `www.example.org` is authorized by scope `example.org`):

```bash
python3 - "$SOC_DB" <engagement_id> "<domain_or_ip>" <<'PY'
import sqlite3, sys, ipaddress
db, eid, target = sys.argv[1], sys.argv[2], sys.argv[3].strip().lower()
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
        authorized = (sid, target_s, ports, auth); break                   # IP/CIDR containment
    if net is None and tgt is None:                                        # both are hostnames
        base = target_s.strip().lower().lstrip("*.")
        if target == base or target.endswith("." + base):
            authorized = (sid, target_s, ports, auth); break               # domain or subdomain

# Exclusions override authorization — checked regardless of the scope match above.
excluded, unparsed = [], []
for xid, ex_target, reason in excl:
    ex_target_norm = ex_target.strip().lower()
    ex_net = as_net(ex_target_norm)
    if ex_net is not None:
        if tgt is not None and ex_net.version == tgt.version and \
           (tgt.subnet_of(ex_net) or ex_net.subnet_of(tgt) or tgt.overlaps(ex_net)):
            excluded.append((xid, ex_target, reason))
    elif tgt is None:                                                      # both are hostnames
        base = ex_target_norm.lstrip("*.")
        if target == base or target.endswith("." + base) or base.endswith("." + target):
            excluded.append((xid, ex_target, reason))
    else:
        unparsed.append((xid, ex_target, reason))          # prose/unparseable — can't auto-enforce

print("ENGAGEMENT:", (eng[0] if eng else "NOT FOUND"), "| status:", (eng[1] if eng else "n/a"))
for xid, ex_target, reason in unparsed:
    print(f"EXCLUSION_NOTE id={xid}: '{ex_target}' (not a parseable IP/CIDR/domain) — reason: {reason} "
          f"— review manually, not auto-enforced")
if excluded:
    for xid, ex_target, reason in excluded:
        print(f"EXCLUDED: '{target}' overlaps exclusion id={xid} target='{ex_target}' reason: {reason}")
elif authorized:
    print(f"SCOPE_ID={authorized[0]}")   # capture — Step 8's findings INSERT needs this scope_id
    print(f"AUTHORIZED: '{target}' ⊆ scope entry '{authorized[1]}' (authorized_by={authorized[3]})")
else:
    print(f"NOT AUTHORIZED: '{target}' is not in any scope entry for engagement {eid}")
PY
```

If the output shows `NOT AUTHORIZED` (or `ENGAGEMENT: NOT FOUND`), **stop immediately**:
> "Target `<target>` is not in the scope table for engagement #<id> (<name>). Add it with written authorization before recon."

**If the output shows `EXCLUDED`, stop immediately — this overrides an otherwise-authorized
match**, the same standing-refusal treatment as `/scan-subnet` Step 1:
> "Target `<target>` overlaps an explicit exclusion for engagement #<id> (<name>): `<reason>`.
> This target cannot be recon'd under the current scope — resolve with the client before
> proceeding."

**If the output shows `EXCLUSION_NOTE`,** the exclusion is free text (not a parseable IP/CIDR/
domain) — surface the reason to the operator and ask them to manually confirm the target doesn't
fall under it before continuing.

If the engagement status is not `active`, warn and ask for confirmation before proceeding.

> **Note:** passive recon reads only public/third-party data, but scope discipline still applies — findings are logged against this engagement and must trace to authorized targets.

**Rules-of-engagement completeness (warn, don't block).** `/scan-subnet` hard-stops on a missing
POC/testing-window/stop-conditions record, since active scanning needs a working escalation path.
Passive recon never touches the target, so there's no equivalent operational risk — but the
record still needs to exist before this engagement moves to `/scan-subnet`. Check and surface a
warning rather than blocking:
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
PY
```
If `MISSING_ROE_FIELDS` prints, note it in the Step 9 summary and remind the operator: "This
engagement is missing `<missing_fields>` — passive recon can proceed, but these must be recorded
before `/scan-subnet` will run (it hard-stops on them)."

---

## ⚠ Passivity boundary — enforce throughout

This command is **passive only**. Every step reads a *third party's* data; nothing here sends packets to the target. Do **not**, in this command:
- resolve enumerated subdomains against the target's authoritative NS,
- trigger a Shodan **On-Demand Scan** (read existing scan data only),
- fetch a target-hosted URL (use `cache:` / Wayback instead).

The moment any of those is needed, it belongs in `/scan-subnet` (Phase 4+), not here.

---

## Step 2 — Ownership & ASN (WHOIS / RDAP → announced prefixes)

Call `mcp__recon-mcp__whois_lookup` for the target (domain or IP).
- Extract: registrar, registrant org, creation/expiry, ASN, netblock owner.
- For IPs, confirm the netblock owner matches the authorized client — flag a mismatch to the user before continuing.

**Expand the ASN into the org's full footprint.** When WHOIS surfaces an ASN, call `mcp__recon-mcp__asn_prefixes` with it (e.g. `AS13335`). This returns the ASN `holder` and every IPv4/IPv6 CIDR the org announces to the global routing table — turning one IP into the org's whole announced surface (passive, keyless, via RIPEstat).
- Cross-check the returned `holder` against the authorized client as a second ownership signal.
- ⚠ **Announced ≠ authorized.** These prefixes are *candidates only*. Do **not** treat them as in-scope — surface them to the user and confirm each against written authorization before any active work in `/scan-subnet`. Large orgs announce thousands of prefixes; most will be out of scope.

**Reverse WHOIS — expand the org's domain footprint.** Call `mcp__recon-mcp__reverse_whois` on the registrant org/company (or a registrant email from the WHOIS result) to find *other* domains the same owner registered — sibling brands, forgotten properties, staging domains (Whoxy; needs `WHOXY_API_KEY`). Passive (queries Whoxy's WHOIS DB, not the target). **No key configured → note `"Whoxy: no key, skipped"` and run `amass intel -org "<Org Name>"` via `Bash` instead** (free, keyless, already installed) for the same sibling-domain signal.
- ⚠ **Registrant/org match ≠ authorized scope** — exactly like announced prefixes above. These are footprint *candidates*; surface them and confirm each against written authorization before any active work. Privacy/GDPR-redacted registrations won't appear.

Record ownership context (registrar, ASN, holder, in-scope prefixes, sibling domains) for the host `notes` field.

---

## Step 3 — DNS (current + passive history)

**Current records** — call `mcp__recon-mcp__dns_lookup` for A, AAAA, MX, TXT, NS.
- TXT often reveals SaaS/SPF/DKIM providers (tech-stack clues).
- MX reveals the mail platform; NS reveals hosting/DNS provider.

**Passive DNS history** (no target contact) — call `mcp__recon-mcp__passive_dns` for the domain. This reads historical resolutions observed in real traffic (Mnemonic PDNS, keyless) — it never queries the target's nameservers.
- Inspect `distinct_ips`: historical A/AAAA records can expose an **origin server now hidden behind a CDN/WAF**. This is the highest-value output of the step — any origin IP that falls inside authorized scope is a prime `/scan-subnet` target.
- Each record carries `first_seen`/`last_seen`, so you can tell a current IP from a stale one.
- You can also run it on an **in-scope IP** to pull the domains that historically pointed at it (shared-hosting / virtual-host discovery). Use `record_type` to filter (e.g. `mx`, `ns`) when a bare lookup is dominated by A records.
- Record any in-scope historical IPs to the host `notes`; **do not resolve or probe them here** — hand to `/scan-subnet`.

---

## Step 3b — Email security posture (SPF / DMARC / DKIM)

Evaluate the domain's anti-spoofing controls — a high-value, fully passive check: read the domain's DNS TXT via a **public resolver** (same passivity as Step 3; you never touch the target's own mail servers). Weak or absent policies let an attacker spoof mail *from* the domain (phishing, BEC).
```bash
# SPF — must exist; ends in -all (hard fail) is good, ~all (soft) is weak, ?all/+all or none is spoofable
dig +short TXT <domain> @1.1.1.1 | grep -i "v=spf1"
# DMARC — the key control. p=reject (strong), p=quarantine (moderate), p=none / missing (spoofable)
dig +short TXT _dmarc.<domain> @1.1.1.1
# DKIM — probe common selectors (absence here isn't conclusive; a hit confirms signing)
for s in default google selector1 selector2 k1 mail dkim; do
  echo "[$s] $(dig +short TXT $s._domainkey.<domain> @1.1.1.1)"; done
```
Log **one** finding capturing the posture, with the raw SPF/DMARC strings as evidence:
- **No SPF, or SPF `+all`/`?all`** → domain trivially spoofable.
- **DMARC missing or `p=none`** → no enforcement; spoofed mail is delivered. This is the one that matters most.
- **DMARC `p=quarantine`/`reject`** → note as a *positive* control (a good report credits strong hygiene too).

Spoofability is confirmable passively, so a `medium` is defensible **with the record shown**; don't inflate beyond that from DNS alone (Step 6 severity guard).

---

## Step 3c — DNSBL / RBL blacklist status

The MXToolbox-style **blacklist check**: is the domain's mail-sending infrastructure (or its
domain name) listed on a spam/abuse blocklist? A listing hurts mail deliverability and often
signals a **compromised/abused host or spam relay** — SOC-relevant on its own. Fully passive:
you query the *blocklist operators'* public DNS zones, never the target. (Complements Step 5
`greynoise`, which gives IP *scanner-noise* reputation, not spam-RBL membership.)

A DNSBL lookup reverses the IP's octets and appends the RBL zone; an `A` answer in `127.0.0.0/8`
means **listed** (the associated `TXT` gives the reason/removal URL).

```bash
# Passive — queries third-party RBL zones, not the target. Checks apex A + each MX host's A,
# plus the domain name against the domain-based blocklist (DBL).
RBLS="zen.spamhaus.org bl.spamcop.net b.barracudacentral.org dnsbl.sorbs.net cbl.abuseat.org"
mapfile -t IPS < <( { dig +short A <domain>;
  for mx in $(dig +short MX <domain> | awk '{print $2}'); do dig +short A "$mx"; done; } | sort -u )
for ip in "${IPS[@]}"; do
  rev=$(echo "$ip" | awk -F. '{print $4"."$3"."$2"."$1}')
  for rbl in $RBLS; do
    ans=$(dig +short A "$rev.$rbl")
    [ -z "$ans" ] && continue
    case "$ans" in
      127.255.255.*) echo "[$ip] $rbl -> QUERY BLOCKED/policy ($ans) — recheck via non-public resolver";;
      127.*)         echo "[$ip] $rbl -> LISTED ($ans) :: $(dig +short TXT "$rev.$rbl")";;
      *)             echo "[$ip] $rbl -> $ans (unexpected)";;
    esac
  done
done
# Domain-based blocklist (checks the name itself, not an IP)
dbl=$(dig +short A <domain>.dbl.spamhaus.org); echo "[DBL] <domain> -> ${dbl:-not listed}"
```

⚠ **Resolver gotcha (do not misread this):** **Spamhaus** and **Barracuda** *block* DNSBL queries
that arrive via large public resolvers (Google `8.8.8.8`, Cloudflare `1.1.1.1`). Such a query
returns a **`127.255.255.x`** answer, which means **"query refused by policy," NOT "listed."** So
for RBL lookups use the **system/ISP resolver** (omit `@1.1.1.1` — unlike Step 3b's SPF/DMARC
checks) or a dedicated resolver; the snippet above flags `127.255.255.*` as *blocked* rather than
a hit. SpamCop/SORBS/abuseat generally answer via public resolvers.

Log outcome as one finding:
- **Listed on a real RBL** (`127.0.0.x`, x≠255-range policy code) → `info`, or a defensible
  `medium` when it's a mail-sending IP on a major list (Spamhaus ZEN / Barracuda) **with the
  `TXT` reason as evidence** — it degrades deliverability and can indicate compromise/abuse.
- **Not listed** → note as a *positive* control (clean sending reputation), same as a strong
  DMARC policy in Step 3b.
- **All lookups blocked by resolver policy** → record "DNSBL: inconclusive (public-resolver
  block) — recheck via system resolver," don't report clean.

Severity guard (Step 6): passive evidence — cap at `medium`; never `critical` from an RBL hit alone.

---

## Step 3d — Wildcard DNS test (do this before trusting any enumerated name)

**The single highest-value five seconds in this workflow, and it belongs before Step 4, not
after.** Resolve a name that cannot possibly exist under the target domain, via a public resolver
(passive — same as Step 3b):
```bash
rand="nonexistent-$(date +%s)-$RANDOM"
dig +short A "${rand}.<domain>" @1.1.1.1
dig +short AAAA "${rand}.<domain>" @1.1.1.1
```
If either returns an address, the domain has a **wildcard DNS record** — and every name Step 4's
enumerators produce will *appear* to resolve, whether or not it's real. Left unflagged, this has
produced on the order of two hundred phantom hosts from a single run, including a convincingly-named
fake VPN endpoint.

- **Wildcard present:** don't add any Step 4 name to the asset inventory on resolution alone —
  require independent corroboration first (a CT-logged certificate for that exact name, a passive-DNS
  record, or a response that differs from the wildcard's own). Note "wildcard DNS: `<record>`" once,
  up front, so every later step is read against it.
- **No wildcard:** proceed normally; resolution in Step 4 is meaningful on its own.

---

## Step 4 — Subdomain discovery (Certificate Transparency)

**If Step 3d flagged wildcard DNS, treat everything below as candidates, not confirmed hosts** —
require the corroboration Step 3d describes before any name here enters the asset inventory.

Call `mcp__recon-mcp__ct_log_subdomains` for the apex domain.
- This queries **two CT sources — crt.sh and Cert Spotter — concurrently and merges** the results; the response includes a `sources` map with per-source counts and any errors. Check it: if one source erred (e.g. crt.sh overloaded), note that coverage came from the other and consider a re-run later for completeness.

**Output location:** all files below go in the per-client folder — run `mkdir -p $SOC_DIR/scans/<ClientShortName>` once first.

**Supplement with passive CLI enum** (installed locally; run via Bash). Both use **public datasets only — no DNS resolution against the target**, so they stay passive:
```bash
# subfinder — passive sources, silent, dedup
subfinder -d <domain> -all -silent \
  -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-subfinder-<YYYYMMDD>.txt
# amass — passive mode ONLY (never plain `amass enum` here — that resolves against the target)
amass enum -passive -d <domain> -silent \
  -o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-amass-<YYYYMMDD>.txt
# merge + dedup CT + subfinder + amass into one candidate list for /scan-subnet's dnsx bridge
sort -u $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-*-<YYYYMMDD>.txt \
  > $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-subdomains-<YYYYMMDD>.txt
```
⚠ **`amass enum -passive` only** — plain `amass enum` (active) resolves names against the target's NS and crosses the passivity boundary; that belongs in `/scan-subnet`, not here.

**theHarvester — multi-source passive aggregation.** Pulls emails, employee names, subdomains, and hosts from many public sources in a single pass. Use **passive sources only** — do **not** pass `-n` (active DNS resolution) or any DNS-brute option:
```bash
theHarvester -d <domain> \
  -b bing,duckduckgo,crtsh,otx,hackertarget,anubis,threatminer,urlscan \
  -f $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-theharvester-<YYYYMMDD>
```
Fold theHarvester's hosts/subdomains into `<ClientShortName>-subdomains-<YYYYMMDD>.txt`, and carry its **emails/names** forward to Step 7 (footprint). These feed the phishing-surface narrative only — **never contact or test any discovered address here.**

Capture the merged subdomain list (`<ClientShortName>-subdomains-<YYYYMMDD>.txt` is the file `/scan-subnet` Step 5 feeds to `dnsx`). Flag interesting names (`vpn`, `sslvpn`, `remote`, `gp`/`globalprotect`, `anyconnect`, `pulse`/`ivanti`, `citrix`/`netscaler`, `fw`/`firewall`, `fortigate`/`forti`, `asa`, `sonicwall`, `checkpoint`, `sophos`, `gateway`, `edge`, `mail`, `admin`, `dev`, `staging`, `test`, `portal`, `api`, `gitlab`) as candidate high-value assets — the firewall/VPN-gateway names especially feed **Step 5c** (perimeter-appliance footprint). **Do not resolve or probe them here** — hand them to `/scan-subnet` for in-scope IPs only.

---

## Step 4b — Historical URLs & endpoints (Wayback)

Call `mcp__recon-mcp__wayback_urls` for the apex domain (leave `include_subdomains` on to sweep `*.domain`). This mines the Internet Archive's crawl history — it reads **Archive.org's stored data and sends nothing at the target**.
- Surfaces old admin panels, API endpoints, parameterized URLs (`?id=`, `?file=`), and forgotten `/dev`, `/staging`, `/backup` paths that CT logs and DNS never reveal.
- Review `unique_paths` and skim the `urls` list for high-value paths; note the `status`/`mimetype` (a former `200` on `/admin` is worth flagging).
- **Passivity boundary:** this only reads the archive. **Do not fetch any discovered URL here** — a live fetch touches the target and belongs in `/scan-subnet`. Hand interesting paths forward as targets for in-scope hosts.
- Archive.org is often slow/flaky; the tool retries and fails fast. If it errors, note "Wayback: unavailable" and move on — re-run later.

**Backup / wider net — `gau`** (`~/go/bin/gau`, run via Bash). `wayback_urls` reads **only** the Internet Archive; `gau` pulls the same historical URLs from **multiple archives at once — Wayback + Common Crawl + URLScan + AlienVault OTX** — so it catches endpoints the Wayback-only pass misses (or when Archive.org is down). Still fully passive: it reads those third-party archives and **sends nothing to the target** (`gau` only *lists* URLs; it does not fetch them — never pipe it into a live probe here):
```bash
gau --subs --providers wayback,commoncrawl,otx,urlscan --o $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-gau-<YYYYMMDD>.txt <domain>
sort -u $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-gau-<YYYYMMDD>.txt | wc -l   # dedupe; diff against the wayback_urls set
```
Its Common Crawl + OTX sources are the unique add over `wayback_urls` (Wayback) + `urlscan_search` (URLScan) you already ran. Same passivity rule: hand interesting paths forward as `/scan-subnet` targets; do not fetch them here. (`hakrawler`/`waybackurls` are **not** used on the blue side — `hakrawler` actively crawls the target → red-team/`katana`; `waybackurls` is a Wayback-only subset of `gau`.)

Log notable endpoints as `info` findings (Step 8) with the source URL as evidence.

**Cross-reference urlscan.io** — call `mcp__recon-mcp__urlscan_search` for the apex domain
(bare input is wrapped as `domain:<value>`; use `page.domain:<domain>` to restrict to
primary-page hits). This reads urlscan.io's archive of **public scans others already ran** —
screenshots, final URLs, resolved IPs, ASNs, TLS issuers — so it complements Wayback (which
gives historical *paths*) with a recent *rendered* view, and often surfaces origin IPs and
tech that CT/DNS miss. **Passive — search only; never submit a new scan** (that fetches the
target live and belongs in `/scan-subnet`). Feed any in-scope IPs it reveals into Step 5.

---

## Step 4c — Subdomain-takeover candidates

From the subdomains (Step 4) and their DNS records (Step 3), flag **dangling CNAMEs** — a subdomain whose CNAME points at a third-party service (S3, CloudFront, GitHub Pages, Heroku, Azure, Fastly, Shopify, Zendesk, etc.) where the backing resource may be **unclaimed**. If an attacker can register that resource, they serve content on the org's own subdomain (takeover) — frequently a high/critical finding.
```bash
# Resolve CNAME targets for the candidate subdomains via a public resolver (passive)
while read -r sub; do
  cname=$(dig +short CNAME "$sub" @1.1.1.1)
  [ -n "$cname" ] && echo "$sub -> $cname"
done < $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-subdomains-<YYYYMMDD>.txt
```
- Cross-reference each CNAME target against known takeover fingerprints (`NoSuchBucket`, `There isn't a GitHub Pages site here`, `Heroku | No such app`, unclaimed `*.azurewebsites.net`, etc.). The canonical reference is the **Can-I-Take-Over-XYZ** list.
- **Passivity boundary:** identifying a *candidate* from the CNAME + a known-vulnerable service is passive. **Confirming** the takeover means fetching the subdomain or claiming the resource — that is **active** and belongs in `/scan-subnet` (or a controlled PoC with explicit authorization). Log candidates here as `info` with the dangling CNAME as evidence and note "takeover unconfirmed — verify in active phase."

---

## Step 5 — Exposure intel (Shodan / Censys — read-only)

**Free first pass — triage before spending credits.** For every candidate IP, call `mcp__recon-mcp__internetdb_lookup` first. It is **keyless and consumes zero Shodan query credits**, returning open ports, hostnames, CPEs, tags, and known CVEs. Run it across the in-scope IPs to find which hosts are actually interesting.
- The Shodan plan is credit-limited, so InternetDB triage keeps credits for hosts that warrant a deep look.

**Deep pass — spend credits only where it pays.** For the IPs InternetDB flagged as interesting (open ports, CVEs, notable CPEs), call `mcp__recon-mcp__shodan_host_lookup`; for domain/org pivots, use `mcp__recon-mcp__shodan_search`.
- Extract what InternetDB can't: service **banners/versions**, product/OS detail, last-seen date, full CVE/tag context.
- Both are **passive** — you are reading stored scan data, not initiating a scan.

**If a lookup fails** (network error, HTTP 1005, auth/block): record `"Shodan: blocked/unavailable"` and tell the user at Step 9 to switch to a mobile hotspot and re-run the lookup for the affected targets.

**VirusTotal enrichment (third independent source + passive DNS).** Call `mcp__recon-mcp__virustotal_lookup` on the domain and on candidate IPs (VT API v3; needs `VIRUSTOTAL_API_KEY`, free tier ~4/min). It adds what Shodan/Censys don't: domain/IP **reputation + AV-detection stats + categories**, and — most useful — its passive relationships: **`resolutions`** (domain↔IP history, like `passive_dns` in Step 3) and **`subdomains`** (fold back into Step 4). Read-only — never submit a URL/file for scanning. Tag observations `VirusTotal:`; any in-scope IP it reveals is a `/scan-subnet` target. Apply the Step 6 severity guard (passive/inferred → cap at `medium`). **No key configured → note `"VirusTotal: no key, skipped"` and move on** — `passive_dns`/`ct_log_subdomains` already cover the resolutions/subdomains angle, and `internetdb_lookup` covers exposure.

**Censys fallback (independent second source — use when Shodan is blocked, or to corroborate).** Censys runs its own internet-wide scans, so it is a fully independent dataset — invaluable exactly when an institutional network blocks Shodan. It is a local CLI (`censys`, installed) run via Bash, and stays **passive** (you read Censys' stored scan data, never scanning the target). **Check auth first** (`~/.config/censys/censys.cfg` has a populated `api_id`, or `$CENSYS_API_ID` is set) — **if unconfigured, note `"Censys: no key, skipped"` and don't prompt for `censys config` mid-scan**; rely on `shodan_host_lookup`/`internetdb_lookup` as the sole exposure source instead. Once a key exists:
```bash
censys view <ip>                       # host view: open ports, services, certs, last-seen
censys search 'services.service_name: {SSH, HTTP} and ip: <ip>'   # field-scoped queries
censys search 'services.tls.certificates.leaf_data.subject.organization: "<Org>"'  # org pivot
```
Subcommand/flag names vary across `censys-python` versions — if `view`/`search` differ, check `censys --help`. Extract the same fields as Shodan (ports, banners/versions, certs, last-seen) into the host `notes`, and **tag the source** (`Censys:` vs `Shodan:`) so the report shows which dataset each observation came from. Apply the Step 6 severity guard — this is passive/inferred evidence, so cap any resulting finding at `medium`.

**Netlas (third independent asset-search dataset — corroborate / when both Shodan+Censys are blocked).** `netlas` (installed CLI) runs its own internet-wide scans with especially strong certificate/DNS coverage — a useful tiebreaker and another Shodan-block fallback. Passive (reads Netlas' stored data). **Key:** the CLI has **no env var** — it reads `~/.config/netlas/netlas.key` (symlinked to the canonical `~/.config/netlas/api_key`). Paste a free key into `~/.config/netlas/api_key` (or run `netlas savekey <key>`); if the file is empty, note "Netlas: no key" and skip.
```bash
netlas host <ip> -f json                      # host view: ports, services, certs (reads the key file)
netlas search 'domain:*.<domain>' -f json     # cert/DNS-driven subdomain + host discovery (fold subdomains back into Step 4)
```
Tag observations `Netlas:`. Same severity guard (passive → cap at `medium`).

**GreyNoise (IP-reputation / internet-noise context — read-only).** For any IP surfaced above, `greynoise` (installed CLI) tells you whether that IP is a **known internet scanner** (mass-scanning background noise) vs. targeted, and whether it's in **RIOT** (common benign business services — CDNs, cloud, SaaS). This contextualizes exposure and, in a live SOC, separates real attackers from background noise. Passive (queries GreyNoise, not the target). **Key:** paste a free community key into `~/.config/greynoise/api_key`; source it per-invocation via the env var (highest precedence). If the file is empty, note "GreyNoise: no key" and skip.
```bash
GN=$(cat ~/.config/greynoise/api_key 2>/dev/null)
[ -n "$GN" ] && GREYNOISE_API_KEY="$GN" greynoise ip <ip>   || echo "GreyNoise: no key"   # full context: classification, actor, tags
[ -n "$GN" ] && GREYNOISE_API_KEY="$GN" greynoise riot <ip>                                # is it a common benign service?
```
Tag `GreyNoise:`. This is context/enrichment, not a finding on its own.

**AbuseIPDB (crowd-sourced IP-abuse reputation — read-only, second reputation source).** For any IP surfaced above, `abuseipdb-check` (installed wrapper) returns the IP's **abuse-confidence score**, report count/recency, ISP/usage-type, country, and Tor-exit status — the complement to GreyNoise (GreyNoise = scanner-vs-targeted noise; AbuseIPDB = has-this-IP-been-reported-for-abuse). Passive (reads AbuseIPDB's stored reports, never the IP). **Key REQUIRED — no keyless tier:** paste a free key (1000 checks/day) into `~/.config/abuseipdb/api_key` (`chmod 600`) or `$ABUSEIPDB_API_KEY`; if absent it exits with a clear message — note "AbuseIPDB: no key" and skip.
```bash
abuseipdb-check <ip> [<ip> ...]        # abuse-confidence %, reports, ISP/usage, Tor, country
abuseipdb-check <ip> -o json           # machine-readable for the DB
```
Tag `AbuseIPDB:`. Enrichment/context, not a standalone finding; passive → cap any derived finding at `medium`.

**HackerTarget (independent passive DNS/ASN/reverse-IP dataset — corroborate / backup).** `hackertarget-check` (installed wrapper) reads HackerTarget's aggregated data as another independent source for Steps 2–4: **reverse-IP neighbours** (who else shares an IP — shared-hosting footprint), **hostsearch** subdomains, **aslookup** ASN ownership, plus passive `dnslookup`/`reversedns`/`whois`/`geoip`. The wrapper enforces a **passive allowlist** — HackerTarget's active endpoints (`nmap`/`httpheaders`/`pagelinks`/`mtr`/`ping`, which make *it* probe the target) are refused and belong to red-team / `/scan-subnet`. **Keyless** (IP-rate-limited free pool); a membership key in `~/.config/hackertarget/api_key` (or `$HACKERTARGET_API_KEY`) raises the quota.
```bash
hackertarget-check reverseiplookup <ip>    # other hostnames on this IP (shared hosting — classify in Step 7c, don't assume org-owned)
hackertarget-check hostsearch <domain>     # subdomains+IPs → fold into Step 4 (confirm via CT; wildcard caveat Step 3d)
hackertarget-check aslookup <ip>           # ASN / announced range / holder → corroborates Step 2
```
Tag `HackerTarget:`. Passive → cap any derived finding at `medium`; on "API count exceeded" note it and fall back to the other sources.

---

## Step 5b — Cloud asset discovery (public buckets / blobs)

Look for object storage exposed under the org's name — misconfigured S3/Azure/GCP buckets are a frequent data-leak source. These tools **query the cloud providers** with permutations of the org/domain name; they do **not** touch the client's own infrastructure, so this stays passive w.r.t. the engagement target (same model as Shodan):
```bash
# cloud_enum — S3 + Azure + GCP in one pass (keywords = org short name / brand / domain root)
cloud_enum -k <org> -k <domain_root> -k <brand> \
  -l $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-cloudenum-<YYYYMMDD>.txt
# s3scanner — dedicated S3 check from a candidate-name list
s3scanner -bucket-file $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-bucketnames-<YYYYMMDD>.txt scan
```
- An **OPEN / listable** bucket is a finding; a bucket that exists but is locked down is `info` (attack-surface note). **Do not download or exfiltrate** contents — record existence, access level, and a short sample listing as evidence only.
- Severity guard: an open, listable bucket with sensitive-looking keys is a defensible `medium`/`high` **with** the listing as evidence; mere existence is `info`.

---

## Step 5c — Perimeter security appliances (firewalls / VPN gateways)

**Footprint the perimeter.** Internet-facing firewalls and SSL-VPN gateways are the single
highest-value class of external asset for a SOC: they are the exact devices behind the top
in-the-wild **initial-access KEV** CVEs (Fortinet FortiOS/FortiGate SSL-VPN, Palo Alto
GlobalProtect/PAN-OS, Ivanti Connect Secure, Citrix NetScaler/ADC Gateway, Cisco ASA/Firepower,
SonicWall, Check Point, Sophos, Juniper SRX, pfSense/OPNsense). Identifying them — and their
product/version — is a distinct objective, so give it its own pass rather than letting it hide in
Step 5's general banner sweep. **Fully passive:** every signal below is read from a third-party
dataset (Shodan/Censys/CT/urlscan); **never fetch the appliance's own login/portal page** — that
is active and belongs in `/scan-subnet`.

**a) Pivot on Shodan/Censys product, tag, title & port signatures** (over the in-scope IPs / ASN /
org from Step 2, and any candidate IPs from Steps 3–5). These are stored-scan reads — passive:
```
# recon-mcp shodan_search — org/ASN/cert-scoped appliance hunts (reads Shodan's stored data)
org:"<Org>" (product:"FortiGate" OR product:"PanOS" OR product:"Cisco ASA")
ssl.cert.subject.CN:"<domain>" (http.title:"GlobalProtect Portal" OR http.title:"SSL-VPN Service")
hostname:"<domain>" (port:10443 OR port:4433 OR port:500 OR port:4500)   # SSL-VPN / IKE signatures
http.title:"Citrix Gateway"  |  http.html:"Pulse Secure"  |  http.title:"SonicWall"  |  http.title:"Sophos"
```
Product/CPE & tag tells (from `internetdb_lookup` CPEs and `shodan_host_lookup` banners/tags):
`fortinet:fortios`, `paloaltonetworks:pan-os`, `ivanti`/`pulsesecure:connect_secure`,
`citrix:netscaler`/`application_delivery_controller`, `cisco:adaptive_security_appliance`/`firepower`,
`sonicwall`, `checkpoint:gaia`, `sophos:sfos`, `juniper:junos`; Shodan `tag:vpn`. Port fingerprints:
IKE/IPsec **UDP 500 + 4500**; FortiGate SSL-VPN **10443**; SonicWall SSL-VPN **4433**; Check Point
SecuRemote **264**; GlobalProtect / NetScaler / Pulse / ASA WebVPN on **443**. Censys is the
independent second source (`censys search 'services.software.product:{FortiOS, PAN-OS} and ip:<ip>'`).

**b) Appliance-hint hostnames from CT/subdomains (Step 4).** Grep the merged subdomain list for
naming that betrays a gateway — these are candidate perimeter devices to confirm in Step 5c(a):
```bash
grep -iE 'vpn|sslvpn|remote|gp|globalprotect|anyconnect|pulse|ivanti|citrix|netscaler|fw|firewall|fortigate|forti|paloalto|asa|sonicwall|checkpoint|sophos|edge|gateway' \
  $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-subdomains-<YYYYMMDD>.txt
```
(These names are also added to Step 4's high-value-candidate list.) Corroborate with **urlscan.io**
(Step 4b) — its rendered screenshots/titles/TLS issuers often name the vendor login page without
you ever fetching it, and `http.favicon.hash` pivots in Shodan can cluster an org's appliances by a
known vendor favicon (pull current hashes from a fingerprint source — don't hardcode guessed values).

**c) Hand product+version to Step 6 for KEV mapping.** Any FortiOS/PAN-OS/Connect-Secure/NetScaler/
ASA version you recover is a prime KEV candidate — famous initial-access examples to *watch for*
(confirm the exact ID/version via `cve_search`/KEV in Step 6, don't assert from a banner):
FortiOS SSL-VPN auth-bypass/RCE class, PAN-OS GlobalProtect command-injection, Ivanti Connect Secure
auth-bypass chain, Citrix NetScaler "CitrixBleed", Cisco ASA WebVPN disclosure, Check Point gateway
path-traversal.

**Log** each identified appliance as an `unconfirmed` host (Step 8) with `type` = its role
(`firewall`/`vpn-gateway`) and the vendor/product/version + source in `notes`. **Severity guard
(Step 6): passive/inferred — cap at `medium`** and note "version from Shodan/Censys banner, not
confirmed against live host." An exposed management/SSL-VPN portal on a KEV-affected version is the
first thing to confirm in `/scan-subnet`; flag it prominently in the Step 9 walkthrough.

---

## Step 6 — CVE pre-mapping

For each product/version surfaced in Steps 3–5 (Shodan banner, Shodan/InternetDB tag, InternetDB CPE, CVEs InternetDB already reported, TXT-record provider), call `mcp__recon-mcp__cve_search` / `mcp__recon-mcp__cve_lookup`.
- Cross-check https://nvd.nist.gov/ and the CISA KEV catalog.
- Record CVE ID, CVSS, and KEV status.

**Severity guard — passive evidence only.** Versions here are inferred from third-party data and are **not confirmed on the live host**. Cap any resulting finding at `medium` and note the confirmation gap (e.g. "version from Shodan banner, not confirmed against live host; verify in active scan"). Never assign `critical` on passive evidence alone.

**Two mapping errors that recur and produce wrong findings:**
- **NAT misattribution.** A reputation/behavioral signal (malware beaconing, scanner activity)
  observed at an organisation's *egress* address is a claim about some device using that
  connection — very often a personal laptop or phone on a guest network — not about an
  institutional server. Don't write this up as a host finding unless the signal is tied to an
  address that is demonstrably the server itself, not a shared NAT gateway.
- **Product-class advisory ≠ host finding.** "This product has known CVEs" is a statement about
  the product line, not proof a specific host runs the vulnerable version/config. Binding it to a
  host needs a version this workflow can actually see (banner, CPE) — record the CVE as
  *applicable to the product*, not as confirmed against the host, until Step 5's version evidence
  supports it.
- **Non-disclosure is not a gap.** A host that does not advertise a version string is exhibiting
  good practice, not a deficiency — don't log "version undetermined" as a finding against the
  target.

---

## Step 7 — Footprint & leaks (public sources)

Leaked secrets in public code are a top real-world initial-access vector — action this step, don't just narrate it.

**Public-repo secret scanning with `trufflehog`** (installed locally; run via Bash). This reads a **third party's** hosted code (GitHub/GitLab), so it stays passive — you are not touching the engagement target:
```bash
# Whole GitHub org — needs a read-only token in $GITHUB_TOKEN (public repos only; no target contact)
trufflehog github --org=<org> --only-verified --json \
  > $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-trufflehog-<YYYYMMDD>.json
# A single known repo (no token needed for public repos)
trufflehog github --repo=https://github.com/<org>/<repo> --only-verified --json
```
- `--only-verified` filters to live, validated secrets (drops most false positives) — but **do NOT let TruffleHog verify against the engagement target's own services**; org/repo scanning verifies against the *credential's own provider* (AWS/GitHub/etc.), which is third-party and fine.
- Treat any verified hit as sensitive: record the repo/path/commit and secret *type* as evidence — **never paste the raw secret** into the DB or report. **Do not use or test leaked credentials here** (that's active, and belongs in `/scan-subnet` / red-team only with explicit authorization).
- `detect-secrets scan <cloned_repo_dir>` (installed) is a complementary second engine — entropy + regex, good at catching high-entropy strings TruffleHog's detectors miss. Run it on a **public** repo you've already cloned locally (passive; no target contact). Same rule: log the finding *type* + location, never the raw secret.

**Username / people OSINT with `sherlock`.** For handles tied to the org (from theHarvester names/emails, or known org usernames), enumerate their presence across platforms — this supports the social-engineering / phishing-surface narrative. Third-party lookups only (queries the platforms, not the target):
```bash
sherlock <username> --timeout 10 --print-found \
  --output $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-sherlock-<username>-<YYYYMMDD>.txt
```
Record only what's relevant to the engagement narrative (org-linked accounts, work/personal overlap). Respect privacy — this is footprint *context*, not targeting of individuals; **do not contact or test any account.**

**Breach-credential exposure with `hibp-check`** (installed at `/usr/local/bin/hibp-check`; run via Bash). Reads Have I Been Pwned — a third party — so it stays passive. Two modes:
```bash
# DOMAIN mode — KEYLESS. Which known breaches involved the org's mail domain, how many
# accounts, and what data classes (incl. whether passwords/creds) leaked. Always run this.
hibp-check <domain> -o json > $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-hibp-<YYYYMMDD>.json
# ACCOUNT mode — per-address membership. Needs an HIBP API key in ~/.config/hibp/api_key
# (chmod 600) or $HIBP_API_KEY; degrades with a clear message if absent. Feed org emails
# theHarvester surfaced (above) — never invent addresses, never test the credential.
hibp-check --account <email1> <email2> -o json
```
- Log the breach **name + date + data classes** as `info`-level exposure (a `[creds]` tag means passwords/hashes were in the dump — higher narrative weight). **Never** print, store, or test a raw credential — membership only (Step 6 severity guard: passive → cap at `medium`).

**Document-metadata OSINT with `exiftool`** (installed). Public documents (PDF/DOCX/XLSX/images the org publishes — found via Wayback in Step 4b or urlscan) frequently leak **internal usernames, software versions, local file paths, printer/host names, and GPS** in their metadata. Fully passive — you analyze files you've already collected, never the target:
```bash
# Pull metadata from docs already downloaded to the engagement scans dir
exiftool -Author -Creator -Producer -Company -LastModifiedBy -Software -a -G1 \
  $SOC_DIR/scans/<ClientShortName>/docs/*.pdf $SOC_DIR/scans/<ClientShortName>/docs/*.docx 2>/dev/null
```
Log recurring internal usernames / software versions as `info` footprint (feeds the phishing-surface and CVE-mapping narrative). Never contact a named person.

Also note (record where in-scope/relevant):
- **Breach data** — `hibp-check` (above) is the automated pass; dehashed / Intelligence X are manual follow-ups if a paid account is available *(handle leaked creds per policy — do not test them here)*.
- **Public repos** — GitHub / GitLab for leaked keys, config, internal hostnames (TruffleHog above is the automated pass; also skim manually for internal hostnames/config).
- **Employee footprint** — LinkedIn, job postings (tech-stack and org clues); theHarvester (emails/names) and sherlock (handles) above are the automated first pass.

These inform the engagement narrative and Phase 4 targeting; log meaningful hits as `info` findings (secret *type* + source only — no raw credential material).

---

## Step 7b — Automated OSINT correlation backstop (SpiderFoot, passive)

Optional but high-value: after the targeted steps above, run a broad **passive-only** SpiderFoot sweep as a catch-all — it correlates 200+ sources (WHOIS, CT, passive DNS, threat-intel, breach, paste, social) from the single domain seed and often surfaces links the targeted steps missed. Use the **`passive` use case**, which enables only modules that never touch the target:
```bash
# -u passive = passive-only modules; never use `-u all`/`footprint`/`investigate` here
# (those enable modules that resolve/probe the target → active, hand to /scan-subnet).
spiderfoot -s <domain> -u passive -o json -q \
  > $SOC_DIR/scans/<ClientShortName>/<ClientShortName>-spiderfoot-<YYYYMMDD>.json
```
- Treat SpiderFoot output as **candidate** intel, not authorized scope: fold new subdomains back into Step 4's list, new IPs into Step 5 (still subject to the Step 1 authorization gate before any active work), and de-dup against what the targeted steps already found so the report doesn't double-count.
- Some SpiderFoot modules need API keys (Shodan/VT/etc.) to enrich; it runs without them, just with thinner results. Same severity guard — passive/inferred → cap at `medium`.
- `recon-ng` (installed) is an alternative modular framework for structured passive workflows; use its `--stealth` marketplace-passive modules if you prefer a scripted recon-ng resource file over SpiderFoot. Either one is a backstop, not a replacement for the targeted steps.

> **Not here (active → red-team / `/scan-subnet`):** `whatweb`/`wappalyzer` tech-fingerprinting **fetch the target's own web pages**, so they are active and must not run from this passive skill. Get tech-stack clues passively from urlscan.io (Step 4b), TXT records (Step 3), and Shodan/Censys banners (Step 5) instead.

---

## Step 7c — Classify ownership before logging

Before Step 8, go through every host/domain gathered above and classify who actually runs it — a
hostname under the org's domain does not mean the org runs the infrastructure behind it:

- **`org-run`** — resolves inside an authorized, org-owned netblock (Step 2 ASN/prefix match).
- **`vendor-hosted`** — the org controls the DNS name, but the infrastructure sits on a
  third-party SaaS platform (ticketing, marketing, mail). The org can't patch or remediate this;
  say so in `notes` so the report doesn't imply otherwise.
- **`third-party`** — a departmental or vendor site on hosting the org doesn't control and that
  isn't in the authorized scope (Step 1). Record it as context; don't scan it.
- **`unattributed`** — ownership couldn't be established from the sources above. This is a
  legitimate state — log it as such rather than guessing, and never default a name to `org-run`
  just because it's under the org's domain.

Carry the classification into Step 8's `notes` field as a leading tag, e.g. `[vendor-hosted]
<rest of notes>`, so it's visible in the report without a schema change.

---

## Step 8 — DB logging

### Log each discovered asset (in-scope IPs / confirmed hosts)
```sql
INSERT INTO hosts (engagement_id, ip, hostname, type, status, notes)
VALUES (<engagement_id>, '<ip_or_null>', '<hostname>', '<provisional_type>', 'unconfirmed',
        '<whois/dns/shodan/ct summary>');
```
Use status `unconfirmed` — passive recon has not verified the host is live. `/scan-subnet` promotes it to `up`. If a host already exists for this engagement + IP/hostname, UPDATE instead of INSERT.

### Log info-level findings
```sql
INSERT INTO findings (engagement_id, scope_id, title, severity, cve, cvss, host, port, description, evidence, attack_id, status)
VALUES (<engagement_id>, <scope_id>, '<Passive: exposure/leak/subdomain finding>', 'info',
        '<cve_or_null>', <cvss_or_null>, '<host>', <port_or_null>,
        '<what was found, passively, and why it matters>',
        '<source: whois/ct/shodan/hibp + raw value>',
        '<attack_id_or_null>',   -- MITRE technique from the ATT&CK-tagging list below
        'open');
```
Apply the Step 6 severity guard — nothing above `medium` on passive evidence, and note the confirmation gap in `description`.

### ATT&CK tagging (set `attack_id` on each finding)
Populate `attack_id` the same way `/scan-subnet` does (comma-separated MITRE technique IDs), so
the report and `/validate-logs` detection pass line up across both passive and active findings.
**Cross-check every ID against https://attack.mitre.org/ before writing it** — same discipline as
`/scan-subnet`'s tagging section. Passive recon sits in ATT&CK's **Reconnaissance** tactic, which
maps differently than the active-scan mappings in `/scan-subnet` (that skill's `T1046`, for
example, is *active* Network Service Discovery — don't reuse it here for a passive Shodan/CT
read). Common mappings for this skill (verify each against the site before use):
- Shodan/InternetDB-indexed host or open-port observation (Step 5) → **T1596.005** (Search Open
  Technical Databases: Scan Databases)
- Certificate Transparency subdomain/dev-host/AD-naming discovery (Step 4, 4c, 5c) → **T1596.003**
  (Search Open Technical Databases: Digital Certificates)
- DNS/passive-DNS/MX/named-host discovery (Step 3) → **T1590.002** (Gather Victim Network
  Information: DNS)
- Historical/origin-IP or on-prem netblock exposure (Step 3 passive DNS) → **T1590.005** (Gather
  Victim Network Information: IP Addresses)
- Broader network topology/exposure findings (BGP, exposed ranges beyond stated scope) →
  **T1590.004** (Gather Victim Network Information: Network Topology)
- Perimeter security appliance / obfuscation behavior (Step 5c, "all ports open" scan-masking) →
  **T1590.006** (Gather Victim Network Information: Network Security Appliances)
- Tech-stack/version disclosure (headers, banners, Step 5/5c) → **T1592.002** (Gather Victim Host
  Information: Software)
- VPN/remote-access/management-console exposure (Step 5c perimeter appliances, remote-access
  surface) → **T1133** (External Remote Services); add **T1190** (Exploit Public-Facing
  Application) too if a specific KEV/CVE applies to the confirmed product+version
- Dangling CNAME / subdomain-takeover candidate (Step 4c) → **T1584.001** (Compromise
  Infrastructure: Domains)
- Leaked credential in public repo (Step 7 TruffleHog) → **T1552.001** (Credentials In Files)
- Breach-credential membership hit (Step 7 `hibp-check`) → **T1589.001** (Gather Victim Identity
  Information: Credentials)
- Public-facing EOL/vulnerable software version identified passively → **T1190** (Exploit
  Public-Facing Application) — same mapping `/scan-subnet` uses once confirmed live

**Leave `attack_id` NULL** for findings with no clean technique: pure hygiene/posture items
(SPF/DMARC/DNSBL posture, TLS-expiry, positive-control notes), narrative/meta findings (ownership
confirmation, "no footprint found," attack-surface-characterized summaries, rescan/posture-stable
notes), and third-party-attribution notes that aren't the org's own exposure. Don't force a
technique onto a finding that's really just recon-process narrative.

---

## Step 9 — Summary

Print a clean summary table:
```
Passive recon complete — <engagement name>
Target: <domain_or_ip>   |   Date: <YYYYMMDD>

OWNERSHIP
  Registrant / ASN owner:   <org / ASN (holder)>
  Announced prefixes:       N   (in-scope: N — candidates, confirm vs authz)
  Scope match:              <confirmed | MISMATCH>

SURFACE
  Subdomains (CT):          N   (crt.sh: N, certspotter: N)
  Historical IPs (PDNS):    N   (origin-behind-CDN candidates, in-scope: N)
  Wayback URLs / paths:     N / N unique   (notable: [/admin, /api, ...])
  Candidate high-value:     [vpn, mail, admin, ...]
  Cloud buckets:            N   (open/listable: N)
  Takeover candidates:      N   (dangling CNAMEs — unconfirmed)
  IPs triaged (InternetDB): N   (free pass)
  Shodan deep-lookups:      N   (credits spent)
  Perimeter appliances:     N   (firewalls/VPN gw — [FortiGate 10443, GlobalProtect 443, ...]; KEV-watch: N)
  Provider/tech clues:      [M365, Cloudflare, ...]

INTEL
  Email posture:            SPF <ok/weak/none> · DMARC <reject/quarantine/none>
  DNSBL / blacklist:        <clean | LISTED on N (zen,barracuda,...) | inconclusive-resolver-block>
  IP reputation:            <N flagged | clean | no-key>  (AbuseIPDB score / GreyNoise noise)
  CVEs pre-mapped:          N   (KEV: N)
  Breach/leak hits:         N
  Public-repo hits:         N
  Emails / names found:     N / N   (theHarvester; footprint only)

DB
  Assets logged:            N (status=unconfirmed)
  Info findings inserted:   N
```

### Numbered walkthrough (always include after the table)

Present a **numbered, plain-language walkthrough** of what was found and what it means — the operator is building SOC skills. For each notable item: what it is, why it matters, and the next action. Define jargon briefly and keep it scoped to what was actually observed.

---

## Step 10 — Auto-chain to active scan (confirm-gated)

Passive recon ends here — nothing above sent a packet to the target. This step offers to move
straight into `/scan-subnet` so the operator doesn't have to re-type the command, but it **never
skips the human checkpoint at the passive→active boundary**: active scanning sends real traffic
and can trip IPS/IDS, so it always stops for an explicit yes/no first.

**a) Look up this engagement's authorized active-scan scope** (not just the single
`<domain_or_ip>` this run targeted — a passive pass often confirms findings across the org's
whole authorized range, so offer every scope entry). **Note:** the scope table's `type` column
is the target *format* (`cidr`/`domain`), **not** network class — `/scan-subnet`'s
`<internal|external>` argument isn't persisted anywhere, so derive it from whether the CIDR is
RFC1918-private:
```bash
python3 - "$SOC_DB" <engagement_id> <<'PY'
import sqlite3, sys, ipaddress
db, eid = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(db)
rows = conn.execute(
    "SELECT id, target, type, authorized_by FROM scope WHERE engagement_id=?", (eid,)
).fetchall()
conn.close()
for sid, target, typ, auth in rows:
    if typ == "cidr":
        net = ipaddress.ip_network(target.strip(), strict=False)
        scan_type = "internal" if net.is_private else "external"
        print(f"{sid}|{target}|{scan_type}|{auth}")
    else:
        print(f"{sid}|{target}|hostname|{auth}")   # domain entry — needs resolution, see (b)
PY
```

**b) Filter to entries `/scan-subnet` can actually take as a target** — a `cidr`-type row (now
labeled `internal`/`external` above). Skip `hostname`-type rows here (`/scan-subnet` scans IP
ranges, not domains); note them to the user as "in scope for recon, but needs a resolved IP
before an active scan can target them." If a hostname's own DNS (Step 3) or `dnsx` resolution
already surfaced an IP that itself falls inside an authorized CIDR row, that IP is covered by the
CIDR entry already offered — don't treat the hostname as a separate scan target.

**c) If no IP/CIDR scope rows exist**, skip the auto-chain silently and fall back to the plain
message:
> "Passive recon is complete and nothing here touched the target. No IP/CIDR scope is on file yet
> for this engagement — add one, then run `/scan-subnet <engagement_id> <subnet_or_ip>
> <internal|external>` to move into active discovery."

**d) Otherwise, ask for explicit confirmation before doing anything active** — do not proceed on
an assumed "yes," and do not run `/scan-subnet` until the operator answers:
> "Passive recon on `<engagement_name>` is complete — nothing above touched the target. This
> engagement's authorized active-scan scope is:
>   - `<target_1>` (`<type_1>`, authorized_by `<auth_1>`)
>   - `<target_2>` (`<type_2>`, authorized_by `<auth_2>`)
>
> Proceed to active scanning now? This runs `/scan-subnet <engagement_id> <target> <type>` for
> each entry above, starting with real traffic against the target. (yes / no)"

**e) On "yes"**, run `/scan-subnet <engagement_id> <target> <type>` in turn for each confirmed
entry — `/scan-subnet`'s own Step 1 authorization check still runs on each (cheap re-verification,
not redundant paperwork: it's the last automated gate before nmap/httpx/etc. touch the wire).

**On "no" or no response**, stop here and leave the manual hand-off available:
> "Understood — passive recon stands as complete. Run `/scan-subnet <engagement_id> <subnet_or_ip>
> <internal|external>` whenever you're ready to move into active discovery."
