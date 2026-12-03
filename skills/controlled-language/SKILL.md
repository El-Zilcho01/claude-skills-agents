---
name: controlled-language
description: Canonical controlled-language writing rules (adapted from ASD-STE100 Simplified Technical English, the Federal Plain Language Guidelines, and ICD 203 calibrated confidence) shared by /generate-report and the tech-writer agent — global prose rules, STRICT rules for procedures, NARRATIVE rules for summaries, the calibrated evidence vocabulary, the one-term-per-concept vocabulary table, and how to run the ste_lint.py / Vale checks. Load before drafting or editing any report, write-up, SOP, memo, or other professional text.
---

# Controlled language — the canonical writing rules

This file is the **single source of truth** for writing style. `/generate-report` and the
`tech-writer` agent both apply it; do not copy these rules into another file — point here.
Edit a rule here and every consumer picks it up.

Sources: ASD-STE100 Simplified Technical English (writing rules, not the full approved-word
dictionary), the Federal Plain Language Guidelines (plainlanguage.gov), and ICD 203 Analytic
Standards (calibrated confidence).

**Using ASD-STE100 as rules, not a dictionary.** The full STE approved-word list is built for
aircraft maintenance manuals. Applied literally to executive or narrative text it reads stilted.
Apply the STE *rules* everywhere, apply them strictly to procedures, and use the plain-language
rules for narrative.

## Global rules (all prose)
- **Active voice.** "Disable the TRACE method", not "TRACE should be disabled". Passive voice is
  allowed only when the actor is genuinely unknown or irrelevant.
- **Present tense** for observations and current state ("The host exposes port 5060"); simple past
  only for actions already performed ("The scan enumerated 17 hosts").
- **One idea per sentence.** Do not stack clauses with em-dashes or nested parentheticals inside a
  single sentence — split them.
- **Sentence length:** instruction sentences ≤ 20 words; descriptive/narrative sentences ≤ 25 words.
  Paragraphs ≤ 6 sentences. Split anything longer.
- **Define each acronym at first use in the body** as `Full Name (ACRONYM)` — e.g.
  `Session Border Controller (SBC)` — even when a glossary also defines it. A glossary is a
  reference, not a substitute for first-use expansion.
- **One term per concept** — use the approved term from the vocabulary table below; never alternate
  synonyms for variety.
- **Simple, common words:** "use" not "utilize"/"leverage", "start" not "commence", "help" not
  "facilitate", "to" not "in order to", "before" not "prior to", "if" not "in the event that".
- **No noun stacks over three words.** "Domain controller patch status report" → "report on the
  patch status of the domain controllers".
- **Put verbs back in nominalizations:** "perform an analysis of" → "analyze"; "make a
  determination" → "decide".
- **Lists** for three or more parallel items; **tables** for comparisons.
- Never print raw DB tokens or hybrid ratings such as "Low-Medium".

## Procedural text — STRICT
Applies to: remediation, steps to reproduce, next actions, tactical recommendations, SOP/runbook
steps, how-to instructions.
- **One instruction per sentence**, imperative mood, starting with the verb.
- Sequence steps in the order they are performed; number any multi-step procedure.
- Put a warning or caution **before** the step it applies to.
- No hedging inside an instruction: "Consider disabling…" → "Disable…".
- State the expected result after a step when the reader must verify it.

## Narrative text — PLAIN LANGUAGE
Applies to: executive summaries, impact, root cause, briefs, memos, explanations.
- Lead with the bottom line (BLUF): the decision or action the reader needs goes in the first two
  sentences, then supporting detail (Minto Pyramid: answer → grouped reasons → evidence).
- Business language for executive readers; no tool names or unexplained jargon.
- Readability target for executive text: Gunning Fog ≤ 12 (≈ Flesch-Kincaid grade 12).

## Calibrated evidence vocabulary (adapted from ICD 203)
Use exactly one of these confidence terms for a factual claim; do not invent others and do not use
"almost certainly / probably / likely / may indicate / presumably" as loose hedges:

| Term | Use when |
|---|---|
| **confirmed** | Verified by direct interrogation of the target or primary evidence (active work only). |
| **observed** | Seen directly in tool output, a log, or a record, but not independently verified. |
| **indicates** / **consistent with** | Evidence supports an inference but does not prove it. |
| **not actively confirmed** | Passive-only observation from third-party data; the target was not touched. |

Passive (`osint`) work MUST NOT use "confirmed", and must not upgrade a passive observation to a
definite claim merely to satisfy the active-voice/be-definite rule. Honesty about confidence
outranks concision.

For **forecasts** (not facts), state the ICD 203 likelihood band in words and number once — e.g.
"unlikely (20–45%)" — and keep that band consistent through the document.

## Controlled vocabulary — one term per concept
| Use this | Not these | Notes |
|---|---|---|
| certificate | cert | |
| enumerate (verb) / reconnaissance (noun) | recon (in prose), probe, interrogate (as loose synonyms) | "recon" is fine in a filename or DOC-ID, not in prose |
| development | dev | except inside a hostname printed verbatim (e.g. `dev.example.edu`) |
| host | box, machine | security writing only |
| internet-facing | internet-routable, publicly routable | |
| credential | creds | |
| vulnerability | vuln | except in CVE/KEV proper nouns |

Extend this table per document whenever a new concept would otherwise acquire two names. Text
printed verbatim from tool output (hostnames, banners, log lines, certificate fields) is quoted
as-is and is exempt from the vocabulary and acronym rules.

## Policy wording
In policy/standard text, use **must / must not / should / should not / may** with their RFC 2119
meanings, and no other modal verbs for requirements.

## Checking a draft

1. **`ste_lint.py`** (always available; seeded by `/setup-soc` Step 9b):
   ```bash
   python3 ~/OSINT/report-templates/ste_lint.py <file.md|file.html>                     # security (default)
   python3 ~/OSINT/report-templates/ste_lint.py --profile general <file.md|file.html>   # non-security writing
   ```
   - `security` profile: **HYBRID-RATING and VOCAB are blocking** (non-zero exit);
     ACRONYM, HEDGE, LENGTH, PLAIN are warnings.
   - `general` profile: no security vocabulary or rating checks, acronyms auto-detected, all flags
     are warnings, always exits 0.
   - A warning may be waived when the flagged text is verbatim tool output. Note the waiver.
2. **Vale** (optional, advisory — broader prose checks from the Microsoft and Google style guides
   plus a custom `SOC` style mirroring the table above). Run only if `vale` is on PATH:
   ```bash
   vale --config ~/OSINT/report-templates/vale/.vale.ini <file.md|file.html>
   ```
   Vale never blocks a release on its own; `ste_lint.py` remains the gate. If the styles folder is
   empty, run `vale --config ~/OSINT/report-templates/vale/.vale.ini sync` once.
