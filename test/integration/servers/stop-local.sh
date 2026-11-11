#!/bin/bash
# Stops the servers started by start-local.sh. Idempotent (nothing running is fine).
#
#   test/integration/servers/stop-local.sh [--purge]
#
# --purge also deletes the whole state directory (certificates, mail, DAV data, logs, endpoints.json).
set -u
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) die "unknown argument: $arg" ;;
  esac
done

# Liveness through /proc (a shell's `kill -0` builtin is not reliable everywhere; a zombie counts as dead).
alive() { [ -n "$1" ] && [ -r "/proc/$1/stat" ] && ! grep -q ') Z' "/proc/$1/stat" 2>/dev/null; }

stop_pidfile() { # <label> <pidfile>
  local pid i
  [ -f "$2" ] || return 0
  pid="$(cat "$2" 2>/dev/null || true)"
  if alive "$pid"; then
    kill "$pid" 2>/dev/null || true                      # SIGTERM; dovecot's master also stops its children
    for i in $(seq 1 40); do alive "$pid" || break; sleep 0.25; done
    if alive "$pid"; then /bin/kill -9 "$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true; fi
    log "stopped $1 (pid $pid)"
  fi
  rm -f "$2"
}

stop_pidfile "smtp sink" "$STATE/pids/smtp.pid"
stop_pidfile "radicale" "$STATE/pids/radicale.pid"
stop_pidfile "dovecot (move)" "$STATE/pids/dovecot-move.pid"
stop_pidfile "dovecot (nomove)" "$STATE/pids/dovecot-nomove.pid"

if [ "$PURGE" = "1" ]; then
  case "$STATE" in
    *itest*) rm -rf "$STATE"; log "removed $STATE" ;;
    *) die "refusing to purge $STATE (its path does not contain 'itest')" ;;
  esac
fi
log "servers stopped"
