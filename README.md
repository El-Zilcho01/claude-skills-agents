# Claude Code skills & agents

Personal Claude Code agents and skills for security / SOC workflows.

- `agents/` — subagent definitions (blue-team, red-team, purple-team, detection-engineering,
  log-analysis, malware-forensics, doc-review, tech-writer, soc-tutor, host-hardening, news-agent)
- `commands/` — slash-command skills (`setup-soc`, `scan-subnet`, `osint-recon`,
  `validate-logs`, `generate-report`)
- `skills/` — `soc-tooling-notes`, `controlled-language`

Copy into `~/.claude/` (agents → `agents/`, commands → `commands/`, skills → `skills/`).

Engagement-specific data (clients, scopes, targets, authorizing parties) has been removed or
replaced with placeholders. Examples use documentation IP ranges. For authorized security work only.
