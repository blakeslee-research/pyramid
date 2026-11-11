#!/bin/bash
# Shared helpers for the protocol-integration servers (sourced by start-local.sh, stop-local.sh and the Docker
# entrypoint). Nothing in here touches the repository: all generated state (certificates, mail spools, DAV data, pid
# files, logs, endpoints.json) lives under $STATE, which defaults to a directory in /tmp. Nothing generated is committed.
#
# Servers (Debian trixie packages): Dovecot 2.4 (IMAPS), a Python aiosmtpd submission sink (STARTTLS + AUTH), Radicale 3.5.

ITEST_SERVERS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

STATE="${ITEST_STATE_DIR:-/tmp/icloud-mcp-bridge-itest}"      # where this process reads/writes state
PUBLIC_STATE="${ITEST_HOST_STATE_DIR:-$STATE}"                # the same directory as the test process sees it (differs in Docker)
BIND="${ITEST_BIND:-127.0.0.1}"                               # listen address (Docker sets 0.0.0.0; ports are published on 127.0.0.1)
CLIENT_HOST="127.0.0.1"                                       # address the tests connect to

IMAP_PORT="${ITEST_IMAP_PORT:-9993}"                          # implicit TLS, MOVE + UIDPLUS advertised
IMAP_NOMOVE_PORT="${ITEST_IMAP_NOMOVE_PORT:-9994}"            # implicit TLS, UIDPLUS advertised, MOVE not advertised
SMTP_PORT="${ITEST_SMTP_PORT:-9587}"                          # submission: STARTTLS, then AUTH PLAIN/LOGIN
DAV_PORT="${ITEST_DAV_PORT:-5232}"                            # Radicale, plain HTTP on loopback

PASSWORD="${ITEST_PASSWORD:-itest-app-password}"              # test-only password shared by every seeded account
OWNER_ADDR="owner@icloud.com"                                 # IMAP + SMTP login (mirrors MAIL_ADDRESS)
FRIEND_ADDR="friend@example.org"                              # second local mailbox (delivery target)
DAV_USER="owner@example.com"                                  # Radicale login (mirrors DAV_USERNAME)
VMAIL_UID=5000

log() { printf '[itest] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# --------------------------------------------------------------------------------------------------------------------
# Packages (native mode only; the Docker image installs the same packages at build time)
# --------------------------------------------------------------------------------------------------------------------
packages_present() {
  command -v dovecot >/dev/null 2>&1 && command -v radicale >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1 \
    && command -v curl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 \
    && python3 -c 'import aiosmtpd' >/dev/null 2>&1
}

ensure_packages() {
  if packages_present; then return 0; fi
  [ "$(id -u)" = "0" ] || die "server packages are missing and I am not root. Install: dovecot-core dovecot-imapd radicale python3-aiosmtpd openssl curl"
  command -v apt-get >/dev/null 2>&1 || die "apt-get not found; install dovecot (2.4), radicale (3.x), aiosmtpd, openssl and curl manually"
  log "installing dovecot-core dovecot-imapd radicale python3-aiosmtpd openssl curl ca-certificates (apt)"
  export DEBIAN_FRONTEND=noninteractive
  # A failing third-party apt source must not stop us: only the Debian index is needed.
  apt-get update >/dev/null 2>&1 || log "apt-get update reported errors (continuing with the indexes it did fetch)"
  local pkgs="dovecot-core dovecot-imapd radicale python3-aiosmtpd openssl curl ca-certificates"
  if ! apt-get install -y --no-install-recommends $pkgs >/tmp/itest-apt.log 2>&1; then
    # Some minimal containers ship a /bin/sh that cannot run debconf's confmodule (it needs `exec 3>&1`), which makes
    # the ssl-cert postinst fail and leaves dovecot unconfigured. We do not use the snakeoil certificate, so replace
    # that one maintainer script with a minimal equivalent and finish the configuration.
    if [ -f /var/lib/dpkg/info/ssl-cert.postinst ] && ! dpkg -s ssl-cert 2>/dev/null | grep -q '^Status: install ok installed'; then
      log "ssl-cert postinst failed in this shell; applying the minimal workaround"
      cat > /var/lib/dpkg/info/ssl-cert.postinst <<'POSTINST'
#!/bin/sh
set -e
getent group ssl-cert >/dev/null || addgroup --quiet --system --force-badname ssl-cert
exit 0
POSTINST
      dpkg --configure -a >>/tmp/itest-apt.log 2>&1 || true
      apt-get install -y --no-install-recommends $pkgs >>/tmp/itest-apt.log 2>&1 || true
    fi
  fi
  apt-get clean >/dev/null 2>&1 || true
  rm -rf /var/lib/apt/lists/* 2>/dev/null || true
  if ! packages_present; then
    tail -n 25 /tmp/itest-apt.log >&2 || true
    die "package installation failed (full log: /tmp/itest-apt.log)"
  fi
}

ensure_vmail() {
  getent group vmail >/dev/null 2>&1 || groupadd -g "$VMAIL_UID" vmail
  id vmail >/dev/null 2>&1 || useradd -u "$VMAIL_UID" -g vmail -M -d /nonexistent -s /usr/sbin/nologin vmail
}

# --------------------------------------------------------------------------------------------------------------------
# TLS: a throw-away CA and a server certificate valid for loopback names. Generated at start time, never committed.
# --------------------------------------------------------------------------------------------------------------------
gen_tls() {
  local d="$STATE/tls"
  mkdir -p "$d"
  if [ -f "$d/ca.pem" ] && [ -f "$d/server.pem" ] && [ -f "$d/server.key" ] \
    && openssl x509 -checkend 86400 -noout -in "$d/server.pem" >/dev/null 2>&1; then
    return 0
  fi
  log "generating a test CA and server certificate in $d"
  (
    cd "$d" || exit 1
    rm -f ca.pem ca.key server.pem server.key server.csr server.crt ca.srl ext.cnf
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
      -subj "/CN=icloud-bridge-itest-ca" -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca.key -out ca.pem >/dev/null 2>&1 || exit 1
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=localhost" \
      -keyout server.key -out server.csr >/dev/null 2>&1 || exit 1
    cat > ext.cnf <<'EXT'
subjectAltName=DNS:localhost,DNS:imap.mail.me.com,DNS:smtp.mail.me.com,IP:127.0.0.1,IP:::1
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth
EXT
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext.cnf \
      -out server.pem >/dev/null 2>&1 || exit 1
    rm -f server.csr ext.cnf ca.srl
    chmod 644 ca.pem server.pem
    chmod 600 ca.key server.key
  ) || die "certificate generation failed"
}

# --------------------------------------------------------------------------------------------------------------------
# Mail: Dovecot users and Maildir++ spools that mimic iCloud's folder names
# --------------------------------------------------------------------------------------------------------------------
write_users() {
  mkdir -p "$STATE"
  {
    printf '%s:{PLAIN}%s:%s:%s::%s/mail/%s\n' "$OWNER_ADDR" "$PASSWORD" "$VMAIL_UID" "$VMAIL_UID" "$STATE" "$OWNER_ADDR"
    printf '%s:{PLAIN}%s:%s:%s::%s/mail/%s\n' "$FRIEND_ADDR" "$PASSWORD" "$VMAIL_UID" "$VMAIL_UID" "$STATE" "$FRIEND_ADDR"
  } > "$STATE/users.dovecot"
  chmod 644 "$STATE/users.dovecot"
}

make_maildir() { # <user>
  local root="$STATE/mail/$1/Maildir" f
  mkdir -p "$root/cur" "$root/new" "$root/tmp"
  for f in "Sent Messages" "Deleted Messages" "Drafts" "Junk" "Archive"; do
    mkdir -p "$root/.$f/cur" "$root/.$f/new" "$root/.$f/tmp"
    : > "$root/.$f/maildirfolder"
  done
}

maildir_dir() { # <user> <folder>  → directory holding cur/ for that folder
  if [ "$2" = "INBOX" ]; then printf '%s/mail/%s/Maildir' "$STATE" "$1"; else printf '%s/mail/%s/Maildir/.%s' "$STATE" "$1" "$2"; fi
}

seed_mail() {
  local seed="$ITEST_SERVERS_DIR/seed/mail" n=0 folder flags file date epoch dir dest
  make_maildir "$OWNER_ADDR"
  make_maildir "$FRIEND_ADDR"
  while IFS='|' read -r folder flags file date; do
    case "$folder" in ''|'#'*) continue ;; esac
    n=$((n + 1))
    epoch="$(date -u -d "$date" +%s)"
    dir="$(maildir_dir "$OWNER_ADDR" "$folder")"
    dest="$dir/cur/$epoch.M${n}P1.itest:2,$flags"
    sed 's/$/\r/' "$seed/$file" > "$dest"          # Dovecot expects CRLF in stored messages
    touch -d "$date" "$dest"
  done < "$seed/manifest.txt"
  chown -R "$VMAIL_UID:$VMAIL_UID" "$STATE/mail"
}

# --------------------------------------------------------------------------------------------------------------------
# Radicale (CalDAV + CardDAV): config and seeded collections written straight into its storage
# --------------------------------------------------------------------------------------------------------------------
write_radicale_conf() {
  mkdir -p "$STATE/radicale"
  printf '%s:%s\n' "$DAV_USER" "$PASSWORD" > "$STATE/radicale/users"
  cat > "$STATE/radicale/config" <<EOF
[server]
hosts = $BIND:$DAV_PORT
[auth]
type = htpasswd
htpasswd_filename = $STATE/radicale/users
htpasswd_encryption = plain
[rights]
type = owner_only
[storage]
filesystem_folder = $STATE/radicale/collections
[logging]
level = info
EOF
}

seed_dav() {
  local seed="$ITEST_SERVERS_DIR/seed" home="$STATE/radicale/collections/collection-root/$DAV_USER"
  mkdir -p "$home/calendar" "$home/scratch" "$home/contacts"
  printf '{"tag": "VCALENDAR", "D:displayname": "Personal", "C:supported-calendar-component-set": "VEVENT"}' > "$home/calendar/.Radicale.props"
  printf '{"tag": "VCALENDAR", "D:displayname": "Scratch", "C:supported-calendar-component-set": "VEVENT"}' > "$home/scratch/.Radicale.props"
  printf '{"tag": "VADDRESSBOOK", "D:displayname": "Contacts"}' > "$home/contacts/.Radicale.props"
  cp "$seed"/calendar/*.ics "$home/calendar/"
  cp "$seed"/contacts/*.vcf "$home/contacts/"
}

# --------------------------------------------------------------------------------------------------------------------
# Dovecot 2.4 configuration (one instance per profile)
# --------------------------------------------------------------------------------------------------------------------
# The "nomove" profile overrides the advertised capability list with the default list minus MOVE (Dovecot 2.4 has no
# syntax to remove a single capability, and the list must be complete). The server still implements the MOVE command;
# it just does not advertise it, which is what a capability-driven client reacts to.
DOVECOT_CAPS_NOMOVE="IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE SORT SORT=DISPLAY THREAD=REFERENCES THREAD=REFS THREAD=ORDEREDSUBJECT MULTIAPPEND URL-PARTIAL CATENATE UNSELECT CHILDREN NAMESPACE UIDPLUS LIST-EXTENDED I18NLEVEL=1 CONDSTORE QRESYNC ESEARCH ESORT SEARCHRES WITHIN CONTEXT=SEARCH LIST-STATUS BINARY REPLACE SNIPPET=FUZZY PREVIEW=FUZZY PREVIEW SPECIAL-USE STATUS=SIZE SAVEDATE COMPRESS=DEFLATE INPROGRESS NOTIFY LITERAL+"

write_dovecot_conf() { # <profile: move|nomove> <port>
  local profile="$1" port="$2" d="$STATE/dovecot-$1" logpath caps=""
  mkdir -p "$d/run" "$d/state" "$d/index" "$STATE/logs"
  chown "$VMAIL_UID:$VMAIL_UID" "$d/index"            # the mail process runs as vmail and writes its indexes here
  logpath="$STATE/logs/dovecot-$profile.log"
  [ "${ITEST_DOCKER:-0}" = "1" ] && logpath="/dev/stderr"
  [ "$profile" = "nomove" ] && caps="imap_capability = $DOVECOT_CAPS_NOMOVE"
  cat > "$d/dovecot.conf" <<EOF
dovecot_config_version = 2.4.1
dovecot_storage_version = 2.4.1
base_dir = $d/run
state_dir = $d/state
log_path = $logpath
info_log_path = $logpath
protocols = imap
listen = $BIND
$caps
ssl = required
ssl_server {
  cert_file = $STATE/tls/server.pem
  key_file = $STATE/tls/server.key
}
auth_allow_cleartext = no
auth_mechanisms = plain login
service imap-login {
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = $port
    ssl = yes
  }
}
passdb passwd-file {
  passwd_file_path = $STATE/users.dovecot
  default_password_scheme = plain
}
userdb passwd-file {
  passwd_file_path = $STATE/users.dovecot
}
mail_driver = maildir
mail_path = ~/Maildir
mail_index_path = $d/index/%{user}
namespace inbox {
  inbox = yes
  separator = /
  mailbox Drafts {
    auto = subscribe
  }
  mailbox "Sent Messages" {
    auto = subscribe
  }
  mailbox "Deleted Messages" {
    auto = subscribe
  }
  mailbox Junk {
    auto = subscribe
  }
  mailbox Archive {
    auto = subscribe
  }
}
EOF
}

# --------------------------------------------------------------------------------------------------------------------
# endpoints.json / endpoints.env — what the tests read (see test/integration/README.md)
# --------------------------------------------------------------------------------------------------------------------
write_endpoints() {
  local f="$STATE/endpoints.json" p="$PUBLIC_STATE"
  cat > "$f.tmp" <<EOF
{
  "version": 1,
  "stateDir": "$p",
  "host": "$CLIENT_HOST",
  "tls": { "caPath": "$p/tls/ca.pem", "serverName": "localhost" },
  "accounts": {
    "owner":  { "address": "$OWNER_ADDR",  "imapUser": "$OWNER_ADDR",  "smtpUser": "$OWNER_ADDR",  "password": "$PASSWORD" },
    "friend": { "address": "$FRIEND_ADDR", "imapUser": "$FRIEND_ADDR", "smtpUser": "$FRIEND_ADDR", "password": "$PASSWORD" }
  },
  "imap":       { "host": "$CLIENT_HOST", "port": $IMAP_PORT,        "tls": "implicit", "advertisesMove": true },
  "imapNoMove": { "host": "$CLIENT_HOST", "port": $IMAP_NOMOVE_PORT,  "tls": "implicit", "advertisesMove": false },
  "smtp": { "host": "$CLIENT_HOST", "port": $SMTP_PORT, "tls": "starttls", "outboxDir": "$p/smtp/outbox", "mailRoot": "$p/mail" },
  "dav": {
    "baseUrl": "http://$CLIENT_HOST:$DAV_PORT", "username": "$DAV_USER", "password": "$PASSWORD",
    "principalPath": "/owner%40example.com/", "calendarPath": "/owner%40example.com/calendar/",
    "scratchCalendarPath": "/owner%40example.com/scratch/", "addressbookPath": "/owner%40example.com/contacts/"
  }
}
EOF
  mv "$f.tmp" "$f"
  chmod 644 "$f"
  cat > "$STATE/endpoints.env" <<EOF
ITEST_HOST=$CLIENT_HOST
ITEST_CA_PATH=$p/tls/ca.pem
ITEST_PASSWORD=$PASSWORD
ITEST_IMAP_PORT=$IMAP_PORT
ITEST_IMAP_NOMOVE_PORT=$IMAP_NOMOVE_PORT
ITEST_SMTP_PORT=$SMTP_PORT
ITEST_DAV_URL=http://$CLIENT_HOST:$DAV_PORT
ITEST_OWNER_ADDRESS=$OWNER_ADDR
ITEST_FRIEND_ADDRESS=$FRIEND_ADDR
ITEST_DAV_USER=$DAV_USER
ITEST_SMTP_OUTBOX=$p/smtp/outbox
ITEST_ENDPOINTS=$p/endpoints.json
EOF
}

# Everything that must exist before any server starts. Idempotent; `reset` wipes mail + DAV data first.
prepare_state() { # [reset]
  mkdir -p "$STATE"
  ensure_vmail
  if [ "${1:-}" = "reset" ]; then
    log "resetting mail, DAV and SMTP data"
    rm -rf "$STATE/mail" "$STATE/radicale/collections" "$STATE/smtp" "$STATE/dovecot-move" "$STATE/dovecot-nomove" "$STATE/.seeded-v1"
  fi
  gen_tls
  write_users
  write_radicale_conf
  write_dovecot_conf move "$IMAP_PORT"
  write_dovecot_conf nomove "$IMAP_NOMOVE_PORT"
  mkdir -p "$STATE/smtp/outbox" "$STATE/logs"
  chmod 755 "$STATE" "$STATE/smtp" "$STATE/smtp/outbox" 2>/dev/null || true
  if [ ! -f "$STATE/.seeded-v1" ]; then
    log "seeding mailboxes and DAV collections"
    seed_mail
    seed_dav
    : > "$STATE/.seeded-v1"
  fi
  write_endpoints
}
