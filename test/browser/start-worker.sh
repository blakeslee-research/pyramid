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

# 3. The entry wrangler runs, generated into $WORK: the repository's own Worker (src/index.ts) answers every request, with one
#    addition for owner-flows.mjs's mail filter step, POST /__check/mail {name, args}. It runs one tool call through the Worker's
#    OWN MCP handler over the same Durable Object the owner pages write to, with this checkout's scripted IMAP server
#    (test/kit/scripted-imap-server.ts) as the mail socket, so "the filtered message is not there" can be seen without any mail
#    provider (the dummy password must never reach Apple). It needs no token; it exists only in this throwaway file, on a Worker
#    that listens on 127.0.0.1.
case "$ROOT" in *"'"* | *'\'*) echo "start-worker.sh: the repository path holds a quote or a backslash" >&2; exit 1 ;; esac
root_sed="$(printf '%s' "$ROOT" | sed -e 's/[\\&#]/\\&/g')"
sed -e "s#@ROOT@#$root_sed#g" > "$WORK/entry.ts" <<'ENTRY'
// GENERATED by test/browser/start-worker.sh; never part of a deployment.
import app from '@ROOT@/src/index';
export { BridgeState } from '@ROOT@/src/state/bridge-state';
import { makeDeps } from '@ROOT@/src/app';
import { getConfig } from '@ROOT@/src/core/config';
import { createRequestScope } from '@ROOT@/src/core/context';
import { createEgress } from '@ROOT@/src/core/egress';
import { createMcpApiHandler } from '@ROOT@/src/mcp/handler';
import { ICLOUD_CAPABILITIES, scriptedImapServer } from '@ROOT@/test/kit/scripted-imap-server';

const MODERN = '2026-07-28';
const message = (n: number, from: string, subject: string) => ({
  uid: n, flags: [] as string[], internalDate: `10-Nov-2026 09:0${n}:00 +0000`, size: null,
  raw: [`From: ${from}`, 'To: Owner <owner@icloud.com>', `Subject: ${subject}`, `Date: Tue, 10 Nov 2026 09:0${n}:00 +0000`,
    `Message-ID: <check-${n}@mail.example>`, 'Content-Type: text/plain; charset=utf-8', '', 'See you there.', ''].join('\r\n'),
});
const box = (name: string, uidValidity: number, messages: ReturnType<typeof message>[] = []) => ({
  name, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity, listed: true, messages,
});
const mailbox = () => scriptedImapServer({
  capabilities: ICLOUD_CAPABILITIES, canaries: [],
  mailboxes: [
    box('INBOX', 301, [message(1, 'Ann Friend <ann@friends.example>', 'Lunch on Friday?'), message(2, 'Teller <teller@bank.example>', 'Your monthly letter')]),
    box('Sent Messages', 302), box('Drafts', 303), box('Deleted Messages', 304), box('Junk', 305), box('Archive', 306),
  ],
});

type Fetch = (r: Request, e: unknown, c: unknown) => Promise<Response>;
const real = app as unknown as { fetch: Fetch; scheduled?: (event: unknown, e: unknown, c: unknown) => unknown };

export default {
  async fetch(req: Request, env: unknown, ctx: { waitUntil(p: Promise<unknown>): void }): Promise<Response> {
    if (new URL(req.url).pathname !== '/__check/mail' || req.method !== 'POST') return real.fetch(req, env, ctx);
    const q = (await req.json()) as { name: string; args?: Record<string, unknown> };
    // CIMD mode: the handler accepts a listed client id without a stored OAuth client.
    const world = { ...(env as Record<string, unknown>), OAUTH_CLIENT_MODE: 'cimd' };
    const cfg = getConfig(world as never);
    const deps = { ...makeDeps(world as never, cfg), egress: createEgress(world as never, cfg, { connect: mailbox().connect }) };
    const handler = createMcpApiHandler(deps, createRequestScope(req)) as unknown as { fetch: Fetch };
    const request = new Request(`https://${cfg.hostname}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': MODERN, 'mcp-method': 'tools/call', 'mcp-name': q.name },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: q.name, arguments: q.args ?? {}, _meta: {
        'io.modelcontextprotocol/protocolVersion': MODERN, 'io.modelcontextprotocol/clientCapabilities': {},
        'io.modelcontextprotocol/clientInfo': { name: 'browser-check', version: '1' },
      } } }),
    });
    const res = await handler.fetch(request, world, {
      props: { v: 1, grantedAt: Date.now() },
      auth: { token: 'check-token', audience: `https://${cfg.hostname}/mcp`, expiresAt: Math.floor(Date.now() / 1000) + 900, scope: ['mcp'], userId: 'owner', clientId: cfg.oauth.cimdClientIds[0] },
      waitUntil: (p: Promise<unknown>) => ctx.waitUntil(p),
      passThroughOnException: () => undefined,
    });
    const text = await res.text();
    const event = /^data: (.*)$/m.exec(text);
    return new Response(res.headers.get('content-type')?.includes('text/event-stream') && event !== null ? event[1] : text, {
      status: res.status, headers: { 'content-type': 'application/json' },
    });
  },
  scheduled(event: unknown, env: unknown, ctx: unknown) {
    return real.scheduled?.(event, env, ctx);
  },
};
ENTRY

# 4. A copy of wrangler.jsonc whose `main` is that entry, whose route names $HOST instead of the shipped one, WITHOUT the `ai`
#    binding: Workers AI has no local simulation, so with it wrangler dev would call Cloudflare (a login, billed calls). The panel
#    then says that Workers AI is not connected, which owner-flows.mjs checks. If any form of the entry is left, nothing is started.
work_sed="$(printf '%s' "$(cd "$WORK" && pwd -P)/entry.ts" | sed -e 's/[\\&#]/\\&/g')"
sed -e "s#\"main\": *\"src/index.ts\"#\"main\": \"$work_sed\"#" \
    -e "s#\"pattern\": *\"[^\"]*\"#\"pattern\": \"$HOST\"#" \
    -e '/"\$schema"/d' \
    -e '/^[[:space:]]*"ai"[[:space:]]*:[[:space:]]*{[^{}]*}[[:space:]]*,\{0,1\}[[:space:]]*$/d' \
    "$ROOT/wrangler.jsonc" > "$WORK/wrangler.jsonc"
if [ "$(grep -v '^[[:space:]]*//' "$WORK/wrangler.jsonc" | grep -cE '"ai"[[:space:]]*:|"binding"[[:space:]]*:[[:space:]]*"AI"')" != 0 ]; then
  echo "start-worker.sh: the throwaway wrangler config still has an \"ai\" binding; write it on one line in wrangler.jsonc" >&2
  exit 1
fi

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
