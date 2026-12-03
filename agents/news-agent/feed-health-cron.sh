#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# feed-health-cron.sh — daily feed-health audit for the Threat Intelligence
# Dashboard. Runs `fetch_news.py --health` and is SILENT on success. On any
# unhealthy feed it fires a desktop notification, logs to syslog, and writes an
# ALERT file. Designed to be run from cron.
#
# Install (done by setup): a crontab line such as
#     0 14 * * *  ~/.claude/agents/news-agent/feed-health-cron.sh
# ---------------------------------------------------------------------------
set -uo pipefail

AGENT_DIR="$HOME/.claude/agents/news-agent"
LOG_DIR="$HOME/.claude/logs"
LOG="$LOG_DIR/feed-health.log"
ALERT="$LOG_DIR/feed-health.ALERT"
PYTHON="/usr/bin/python3"
mkdir -p "$LOG_DIR"

TS="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"

# Run the audit (table goes to stderr; we merge it for the log). No --quiet so
# the per-feed table is captured.
OUT="$(cd "$AGENT_DIR" && "$PYTHON" fetch_news.py --health 2>&1)"
RC=$?

# Append to a size-capped log (keep the last ~600 lines).
{
  echo "===== [$TS] exit=$RC ====="
  echo "$OUT"
} >> "$LOG"
if [ "$(wc -l < "$LOG" 2>/dev/null || echo 0)" -gt 600 ]; then
  tail -n 600 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
fi

if [ "$RC" -ne 0 ]; then
  BAD="$(echo "$OUT" | grep -E 'ERROR|EMPTY|NOT-A-FEED' || true)"
  SUMMARY="$(echo "$OUT" | grep '\[health\]' | tail -1)"

  # Persistent alert file (cleared automatically on the next healthy run).
  { echo "[$TS] THREAT-INTEL FEED HEALTH ALERT (exit $RC)"; echo "$SUMMARY"; echo; echo "$BAD"; } > "$ALERT"

  # Syslog (survives even with no desktop session).
  /usr/bin/logger -t threat-intel-health "feed health FAILED (exit $RC): ${SUMMARY:-see $LOG}"

  # Desktop notification — cron has no session env, so set it explicitly.
  export DISPLAY="${DISPLAY:-:0}"
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}"
  /usr/bin/notify-send -u critical -a "Threat Intel Dashboard" \
    "⚠ Feed health check FAILED" \
    "${BAD:-One or more feeds are unhealthy}
Details: $LOG" 2>/dev/null || true
else
  # Healthy — remove any stale alert from a previous failure.
  rm -f "$ALERT"
fi

exit "$RC"
