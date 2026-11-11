#!/bin/bash
# Installs (apt) and launches the protocol-integration servers natively — no Docker daemon needed.
# Meant for a plain root Linux container / VM (Debian 13 "trixie" or newer: Dovecot 2.4, Radicale 3.5, aiosmtpd).
#
#   test/integration/servers/start-local.sh [--reset] [--no-install]
#
# Idempotent: servers that already answer are left alone; seeded data is only written once (--reset wipes mail,
# DAV and SMTP data and re-seeds). Waits for readiness, prints the endpoints and writes
# $ITEST_STATE_DIR/endpoints.json (default /tmp/icloud-mcp-bridge-itest/endpoints.json) plus endpoints.env.
# Stop with stop-local.sh. Environment knobs: see lib.sh (ITEST_STATE_DIR, ITEST_*_PORT, ITEST_PASSWORD).
set -u
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

RESET=0
INSTALL=1
for arg in "$@"; do
  case "$arg" in
    --reset) RESET=1 ;;
    --no-install) INSTALL=0 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) die "unknown argument: $arg" ;;
  esac
done

if [ "$INSTALL" = "1" ]; then ensure_packages; else packages_present || die "packages missing (drop --no-install to install them)"; fi

if [ "$RESET" = "1" ]; then "$ITEST_SERVERS_DIR/stop-local.sh" >/dev/null 2>&1 || true; fi

prepare_state "$([ "$RESET" = "1" ] && echo reset || true)"

PIDS="$STATE/pids"
mkdir -p "$PIDS" "$STATE/logs"
CA="$STATE/tls/ca.pem"

probe() { python3 "$ITEST_SERVERS_DIR/probe.py" "$1" "$CLIENT_HOST" "$2" ${3:-} >/dev/null 2>&1; }

# bg <name> <command...>: detached background process (own session) with a log; the pid file holds the pid of the
# command itself (the wrapper shell records its pid, then execs the command, so the pid does not change).
bg() {
  local name="$1"; shift
  ( setsid nohup bash -c 'pf="$1"; shift; echo $$ > "$pf"; exec "$@"' bash "$PIDS/$name.pid" "$@" \
      >>"$STATE/logs/$name.log" 2>&1 </dev/null & )
}

wait_ready() { # <label> <kind> <port> [ca]
  local i
  for i in $(seq 1 80); do
    if probe "$2" "$3" "${4:-}"; then return 0; fi
    sleep 0.5
  done
  log "$1 did not become ready; recent log lines:"
  tail -n 20 "$STATE/logs/$5.log" >&2 2>/dev/null || true
  die "$1 failed to start"
}

start_dovecot() { # <profile> <port>
  if probe imaps "$2" "$CA"; then log "dovecot ($1) already running on :$2"; return 0; fi
  bg "dovecot-$1" dovecot -F -c "$STATE/dovecot-$1/dovecot.conf"
  wait_ready "dovecot ($1)" imaps "$2" "$CA" "dovecot-$1"
}

start_dovecot move "$IMAP_PORT"
start_dovecot nomove "$IMAP_NOMOVE_PORT"

if probe smtp "$SMTP_PORT"; then log "smtp sink already running on :$SMTP_PORT"; else
  bg smtp python3 "$ITEST_SERVERS_DIR/smtp_sink.py" --bind "$BIND" --port "$SMTP_PORT" \
    --cert "$STATE/tls/server.pem" --key "$STATE/tls/server.key" \
    --user "$OWNER_ADDR" --user "$FRIEND_ADDR" --password "$PASSWORD" \
    --outbox "$STATE/smtp/outbox" --mail-root "$STATE/mail" --vmail-uid "$VMAIL_UID"
  wait_ready "smtp sink" smtp "$SMTP_PORT" "" smtp
fi

if probe http "$DAV_PORT"; then log "radicale already running on :$DAV_PORT"; else
  bg radicale radicale --config "$STATE/radicale/config"
  wait_ready "radicale" http "$DAV_PORT" "" radicale
fi

cat >&2 <<EOF

[itest] servers are up (state: $STATE)
  IMAPS   $CLIENT_HOST:$IMAP_PORT    implicit TLS, MOVE + UIDPLUS     user $OWNER_ADDR / $PASSWORD
  IMAPS   $CLIENT_HOST:$IMAP_NOMOVE_PORT    implicit TLS, UIDPLUS, no MOVE     (same accounts; second: $FRIEND_ADDR)
  SMTP    $CLIENT_HOST:$SMTP_PORT    STARTTLS then AUTH PLAIN/LOGIN   user $OWNER_ADDR / $PASSWORD
          messages land in $STATE/smtp/outbox and in the local Maildirs
  DAV     http://$CLIENT_HOST:$DAV_PORT   Radicale CalDAV + CardDAV     user $DAV_USER / $PASSWORD
  TLS CA  $CA
  endpoints: $STATE/endpoints.json   (env form: $STATE/endpoints.env)
EOF
