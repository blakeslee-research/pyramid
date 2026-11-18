#!/usr/bin/env bash
# Starts the Worker on the real runtime (wrangler dev → workerd, local KV + Durable Object storage) for the
# browser check in owner-flows.mjs. Opt-in, manual; see README.md. Nothing is written to the working tree: the
# wrangler configuration is a copy in $WORK (so wrangler's `.wrangler/` bundling directory lands there too), and state,
# certificate, secrets and test settings live in $WORK as well. The Worker never sees the REPLACE_ME placeholders
# shipped in wrangler.jsonc: this script sets the hostname, route, identity, allowlist and time zone it needs.
#
#   WORK=/tmp/bridge-browser test/browser/start-worker.sh
#
# Listens on https://127.0.0.1:443 (port 443 so the browser origin is exactly https://<host>, as WebAuthn and the
# Worker's Origin checks require). Needs root or CAP_NET_BIND_SERVICE for port 443.
#
# Portable: bash 3.2 (macOS /bin/bash) and 5.x, OpenSSL or LibreSSL, BSD or GNU userlands (no `-addext`, no GNU-only
# options). The Worker runs in the foreground (exec), so stopping this script stops it.
set -eu
set -o pipefail

HOST="${BRIDGE_HOST:-mcp.example.com}"
WORK="${WORK:-/tmp/bridge-browser}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$WORK"
chmod 700 "$WORK"

# 1. A throwaway CA and a leaf certificate for $HOST (the browser trusts the CA by SPKI pin, see owner-flows.mjs).
#    Extensions come from a config file: `req -addext` is missing from older LibreSSL (macOS).
if [ ! -f "$WORK/leaf.pem" ]; then
  cat > "$WORK/openssl.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = bridge-browser-test-ca
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[v3_leaf]
subjectAltName = DNS:$HOST
extendedKeyUsage = serverAuth
basicConstraints = CA:FALSE
EOF
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config "$WORK/openssl.cnf" -extensions v3_ca \
    -keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$HOST" -keyout "$WORK/leaf.key" -out "$WORK/leaf.csr" 2>/dev/null
  openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
    -extfile "$WORK/openssl.cnf" -extensions v3_leaf -out "$WORK/leaf.pem" 2>/dev/null
fi
# SPKI sha256 of the leaf (for Chromium's --ignore-certificate-errors-spki-list).
openssl x509 -in "$WORK/leaf.pem" -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64 | tr -d '\n' > "$WORK/leaf.spki"

# 2. Local secrets and test settings, kept outside the repository (wrangler --env-file).
#    SETUP_TOKEN must be STRONG or the Worker treats it as no token at all (config.ts setupTokenStrength: at least
#    32 characters, at least 6 distinct characters, no dominant character, no short repeated block, no long runs of
#    consecutive characters). 48 random alphanumerics comfortably pass; the check below refuses a bad draw. The token
#    is kept across runs (owner-flows.mjs reads it from bridge.env); every other line is rewritten each time.
token=""
if [ -f "$WORK/bridge.env" ]; then
  token="$(sed -n 's/^SETUP_TOKEN=//p' "$WORK/bridge.env" | head -n 1)"
fi
if [ -z "$token" ]; then
  token="$(openssl rand -base64 96 | tr -dc 'A-Za-z0-9' | cut -c1-48)"
  distinct="$(printf '%s' "$token" | fold -w1 | sort -u | awk 'END { print NR }')"
  if [ "${#token}" -lt 32 ] || [ "$distinct" -lt 12 ]; then
    echo "start-worker.sh: generated setup token is not strong enough, run again" >&2
    exit 1
  fi
fi
{
  echo "SETUP_TOKEN=$token"
  echo "APPLE_APP_PASSWORD=aaaa-bbbb-cccc-dddd"   # dummy: no Apple call happens in this check
  echo "PUBLIC_HOSTNAME=$HOST"
  # The test identity owner-flows.mjs expects (never the REPLACE_ME placeholders shipped in wrangler.jsonc).
  echo "MAIL_ADDRESS=owner@icloud.com"
  echo "DAV_USERNAME=owner@example.com"
  echo "OUTBOUND_ALLOWLIST=owner@icloud.com"
  echo "OWNER_TIMEZONE=Europe/Berlin"
  # Keep the IP allowlist ENFORCED and add only the loopback address workerd reports as CF-Connecting-IP.
  echo "IP_ALLOWLIST_MODE=enforce"
  echo "IP_ALLOWLIST_EXTRA=127.0.0.1/32"
  # wrangler.jsonc ships no daily caps; set exactly one so owner-flows.mjs sees both a cap and "no daily cap".
  echo "LIMIT_DELETES_PER_DAY=10"
  # S2: the panel adds provider apps and accounts, which seal their secrets and refresh tokens under this key (a fresh random one per
  # run; the Worker refuses to store a secret without it). 36 random bytes = 48 base64 characters, above the strong-key floor.
  echo "LINKED_TOKEN_KEY=$(openssl rand -base64 36)"
} > "$WORK/bridge.env"
chmod 600 "$WORK/bridge.env"

# 3. A copy of wrangler.jsonc whose route names $HOST instead of the shipped REPLACE_ME placeholder.
sed -e "s#\"main\": *\"src/index.ts\"#\"main\": \"$ROOT/src/index.ts\"#" \
    -e "s#\"pattern\": *\"REPLACE_ME\"#\"pattern\": \"$HOST\"#" \
    -e '/"\$schema"/d' "$ROOT/wrangler.jsonc" > "$WORK/wrangler.jsonc"

cd "$ROOT"
CI=1
WRANGLER_SEND_METRICS=false
export CI WRANGLER_SEND_METRICS
exec pnpm exec wrangler dev --config "$WORK/wrangler.jsonc" --local \
  --ip 127.0.0.1 --port 443 --local-protocol https \
  --https-key-path "$WORK/leaf.key" --https-cert-path "$WORK/leaf.pem" \
  --local-upstream "$HOST" --upstream-protocol https \
  --env-file "$WORK/bridge.env" --persist-to "$WORK/state" \
  --inspector-port 0 --show-interactive-dev-session=false
