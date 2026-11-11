#!/bin/bash
# Entrypoint of the integration-servers image (see Dockerfile and ../docker-compose.yml).
#   init           generate certificates, seed data, write endpoints.json into /state, then exit
#   imap           Dovecot, MOVE + UIDPLUS profile (foreground)
#   imap-nomove    Dovecot, UIDPLUS-only profile (foreground)
#   smtp           submission sink (foreground)
#   radicale       CalDAV/CardDAV (foreground)
#   probe <kind> <host> <port> [ca]   readiness probe (used by compose healthchecks)
set -eu
. /opt/itest/servers/lib.sh

cmd="${1:-init}"
shift || true
case "$cmd" in
  init) prepare_state; log "initialised $STATE (endpoints: $STATE/endpoints.json)" ;;
  imap) exec dovecot -F -c "$STATE/dovecot-move/dovecot.conf" ;;
  imap-nomove) exec dovecot -F -c "$STATE/dovecot-nomove/dovecot.conf" ;;
  smtp) exec python3 "$ITEST_SERVERS_DIR/smtp_sink.py" --bind "$BIND" --port "$SMTP_PORT" \
          --cert "$STATE/tls/server.pem" --key "$STATE/tls/server.key" \
          --user "$OWNER_ADDR" --user "$FRIEND_ADDR" --password "$PASSWORD" \
          --outbox "$STATE/smtp/outbox" --mail-root "$STATE/mail" --vmail-uid "$VMAIL_UID" ;;
  radicale) exec radicale --config "$STATE/radicale/config" ;;
  probe) exec python3 "$ITEST_SERVERS_DIR/probe.py" "$@" ;;
  *) die "unknown command: $cmd" ;;
esac
