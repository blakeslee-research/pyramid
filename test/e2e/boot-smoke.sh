#!/usr/bin/env bash
# Boot smoke test on the REAL runtime (`pnpm run test:boot`): starts the Worker with `wrangler dev --local`
# (workerd, local KV + Durable Object storage) and checks with curl that it booted and answers its public routes.
# It exists because the vitest workers pool tolerates global-scope work (e.g. random-number generation at module load)
# that workerd under `wrangler dev` and at deploy rejects; only a real boot catches that class of defect.
#
# Nothing is written to the working tree: the wrangler configuration is a copy in a throwaway directory (so wrangler's
# own `.wrangler/` bundling directory lands there too), the secrets and test settings live in an env file next to it
# (never in the repo), and local state goes to --persist-to in the same directory. Everything is removed on exit.
# The check never relies on the placeholder values shipped in wrangler.jsonc: it sets the hostname, identity and
# allowlist it needs itself.
#
#   pnpm run test:boot                       # or: bash test/e2e/boot-smoke.sh
#   BOOT_KEEP=1 pnpm run test:boot           # keep the throwaway directory (log, config) for inspection
#
# Portable: runs under bash 3.2 (macOS /bin/bash) and bash 5.x, with BSD or GNU userlands. Deliberately plain: no job
# control (`set -m`), no bash-4 features, no GNU-only options; the Worker's process tree is found with `ps` and
# stopped explicitly.
#
# Exits non-zero on any failure and prints the wrangler log.
set -eu
set -o pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HOST="${BOOT_HOST:-boot-smoke.example.com}"
ORIGIN="https://$HOST"
# wrangler's own entry script, run with node directly (the .bin shim adds a shell hop that hides the process).
WRANGLER="$ROOT/node_modules/wrangler/bin/wrangler.js"
READY_TIMEOUT="${BOOT_READY_TIMEOUT:-120}"

[ -f "$WRANGLER" ] || { echo "boot-smoke: $WRANGLER not found (run pnpm install)" >&2; exit 2; }
for tool in node curl openssl ps awk sed grep tr; do
  command -v "$tool" >/dev/null 2>&1 || { echo "boot-smoke: $tool is required" >&2; exit 2; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bridge-boot.XXXXXX")"
chmod 700 "$WORK"
LOG="$WORK/wrangler.log"
HAD_DOT_WRANGLER=0
[ -e "$ROOT/.wrangler" ] && HAD_DOT_WRANGLER=1
PID=""
FAILURES=0
CLEANED=0

# Prints every descendant process id of $1 (one `ps` snapshot; `ps -A -o pid= -o ppid=` is the same on BSD and GNU).
descendants() {
  ps -A -o pid= -o ppid= 2>/dev/null | awk -v root="$1" '
    { parent[$1] = $2; pid[NR] = $1 }
    END {
      found[root] = 1
      changed = 1
      while (changed) {
        changed = 0
        for (i = 1; i <= NR; i++) {
          p = pid[i]
          if (!(p in found) && (parent[p] in found)) { found[p] = 1; changed = 1; print p }
        }
      }
    }'
}

# True while process $1 exists and is not a zombie.
running() {
  state="$(ps -p "$1" -o stat= 2>/dev/null || true)"
  case "$state" in
    '' | *Z*) return 1 ;;
    *) return 0 ;;
  esac
}

# Stops the Worker: TERM to wrangler and every process under it (workerd), up to 5 s to exit, then KILL.
stop_worker() {
  [ -n "$PID" ] || return 0
  tree="$PID $(descendants "$PID" | tr '\n' ' ')"
  for p in $tree; do kill -TERM "$p" 2>/dev/null || true; done
  n=0
  while [ "$n" -lt 50 ]; do
    left=0
    for p in $tree; do
      if running "$p"; then left=1; fi
    done
    [ "$left" = 0 ] && break
    sleep 0.1
    n=$((n + 1))
  done
  for p in $tree; do kill -KILL "$p" 2>/dev/null || true; done
  # Belt and braces: anything of THIS run still around names this run's private config path.
  if command -v pkill >/dev/null 2>&1; then pkill -KILL -f "$WORK/wrangler.jsonc" 2>/dev/null || true; fi
  wait "$PID" 2>/dev/null || true
  PID=""
}

cleanup() {
  code=$?
  [ "$CLEANED" = 1 ] && exit "$code"
  CLEANED=1
  stop_worker
  # Our run must not leave wrangler's directory in the tree (one that existed before is someone else's: keep it).
  if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then
    echo "boot-smoke: FAIL: wrangler created $ROOT/.wrangler; removing it" >&2
    rm -rf "$ROOT/.wrangler"
    code=1
  fi
  if [ "${BOOT_KEEP:-0}" = 1 ]; then echo "boot-smoke: kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  echo "boot-smoke: FAIL: $*" >&2
  FAILURES=$((FAILURES + 1))
}

dump_log() {
  echo "----- wrangler log ($LOG) -----" >&2
  cat "$LOG" >&2 || true
  echo "----- end of wrangler log -----" >&2
}

# 1. A free local port.
PORT="${BOOT_PORT:-$(node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close();});')}"

# 2. Throwaway configuration: the repository's wrangler.jsonc with an absolute `main` and the route pointing at $HOST
#    (instead of the shipped REPLACE_ME placeholder), outside the tree.
#    BOOT_MAIN (absolute path) swaps the entry module, e.g. to prove that this check catches a module-scope defect.
MAIN="${BOOT_MAIN:-$ROOT/src/index.ts}"
sed -e "s#\"main\": *\"src/index.ts\"#\"main\": \"$MAIN\"#" \
    -e "s#\"pattern\": *\"REPLACE_ME\"#\"pattern\": \"$HOST\"#" \
    -e '/"\$schema"/d' \
    -e '/^[[:space:]]*"ai"[[:space:]]*:[[:space:]]*{[^{}]*}[[:space:]]*,\{0,1\}[[:space:]]*$/d' \
    "$ROOT/wrangler.jsonc" > "$WORK/wrangler.jsonc"
grep -q "\"main\": \"$MAIN\"" "$WORK/wrangler.jsonc" || { echo "boot-smoke: could not rewrite main in wrangler.jsonc" >&2; exit 2; }
# Workers AI has no local simulation: with the `ai` binding wrangler dev would call Cloudflare (a login, billed calls).
# The sed above removes the one-line entry; if any form of it is left, nothing is started.
if [ "$(grep -v '^[[:space:]]*//' "$WORK/wrangler.jsonc" | grep -cE '"ai"[[:space:]]*:|"binding"[[:space:]]*:[[:space:]]*"AI"')" != 0 ]; then
  echo "boot-smoke: the throwaway wrangler config still has an \"ai\" binding; write it on one line in wrangler.jsonc" >&2
  exit 2
fi

# 3. Secrets and test settings in an env file outside the repository (as test/browser/start-worker.sh does). The setup
#    token must be STRONG (config.ts setupTokenStrength) or the Worker treats it as absent.
token="$(openssl rand -base64 96 | tr -dc 'A-Za-z0-9' | cut -c1-48)"
distinct="$(printf '%s' "$token" | fold -w1 | sort -u | awk 'END { print NR }')"
if [ "${#token}" -lt 32 ] || [ "$distinct" -lt 12 ]; then
  echo "boot-smoke: generated setup token is not strong enough, run again" >&2
  exit 2
fi
{
  echo "SETUP_TOKEN=$token"
  echo "APPLE_APP_PASSWORD=aaaa-bbbb-cccc-dddd"   # dummy: no Apple call happens in this check
  echo "PUBLIC_HOSTNAME=$HOST"
  # Explicit test identity: never the placeholders shipped in wrangler.jsonc. Nobody on the allowlist.
  echo "MAIL_ADDRESS=boot-smoke@icloud.com"
  echo "DAV_USERNAME=boot-smoke@icloud.com"
  echo "OUTBOUND_ALLOWLIST="
  # Keep the IP allowlist ENFORCED and add only the loopback address workerd reports as CF-Connecting-IP.
  echo "IP_ALLOWLIST_MODE=enforce"
  echo "IP_ALLOWLIST_EXTRA=127.0.0.1/32"
} > "$WORK/bridge.env"
chmod 600 "$WORK/bridge.env"

# 4. Start the Worker in the background (no job control: stop_worker finds and stops its process tree).
CI=1
WRANGLER_SEND_METRICS=false
NO_COLOR=1
FORCE_COLOR=0
WRANGLER_LOG_PATH="$WORK/logs"
export CI WRANGLER_SEND_METRICS NO_COLOR FORCE_COLOR WRANGLER_LOG_PATH
(
  cd "$WORK" || exit 2
  exec node "$WRANGLER" dev --config "$WORK/wrangler.jsonc" --local \
    --ip 127.0.0.1 --port "$PORT" \
    --local-upstream "$HOST" --upstream-protocol https \
    --env-file "$WORK/bridge.env" --persist-to "$WORK/state" \
    --inspector-port 0 --show-interactive-dev-session=false
) > "$LOG" 2>&1 < /dev/null &
PID=$!

BASE="http://127.0.0.1:$PORT"
# wrangler may colour its log even with NO_COLOR, which splits "[ERROR]" with escape sequences: startup_errors matches
# on the log with every ESC byte removed (`tr -d '\033'`, portable), so "[<ESC>[41;97mERROR" still reads "[[41;97mERROR".
STARTUP_ERRORS='Uncaught|\[(\[[0-9;]*m)?ERROR|Disallowed operation|global scope|Failed to start'
startup_errors() { tr -d '\033' < "$LOG" | grep -Ei "$STARTUP_ERRORS"; }

# 5. Wait for readiness (or an early death / a startup exception).
ready=0
tries=0
while [ "$tries" -lt "$((READY_TIMEOUT * 4))" ]; do
  tries=$((tries + 1))
  if ! running "$PID"; then
    echo "boot-smoke: FAIL: wrangler dev exited during startup" >&2
    dump_log
    exit 1
  fi
  if startup_errors > /dev/null; then
    echo "boot-smoke: FAIL: the Worker threw during startup (see the [ERROR] lines below)" >&2
    dump_log
    exit 1
  fi
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$BASE/owner/login" || true)"
  if [ -n "$code" ] && [ "$code" != "000" ]; then ready=1; break; fi
  sleep 0.25
done
if [ "$ready" != 1 ]; then
  echo "boot-smoke: FAIL: the Worker did not answer within ${READY_TIMEOUT}s" >&2
  dump_log
  exit 1
fi

# --- helpers ---------------------------------------------------------------------------------------------------------
# request METHOD PATH [curl args…] → sets STATUS, HEADERS (lowercased names), BODY
request() {
  method="$1"
  path="$2"
  shift 2
  hfile="$WORK/h.txt"
  bfile="$WORK/b.txt"
  : > "$hfile"
  : > "$bfile"
  # ${1+"$@"}: the extra curl arguments, safe under `set -u` with none given on every bash version.
  STATUS="$(curl -s -X "$method" -D "$hfile" -o "$bfile" -w '%{http_code}' --max-time 20 ${1+"$@"} "$BASE$path" || echo 000)"
  HEADERS="$(tr -d '\r' < "$hfile" | awk '/^[A-Za-z0-9-]+:/ { i = index($0, ":"); printf "%s:%s\n", tolower(substr($0, 1, i - 1)), substr($0, i + 1) }')"
  BODY="$(cat "$bfile")"
}
header() { printf '%s\n' "$HEADERS" | awk -v n="$1:" 'index($0, n) == 1 { sub(/^[^:]*: ?/, ""); print; exit }'; }
# The first $2 characters of $1 (for failure messages).
clip() { printf '%s' "$1" | cut -c1-"$2"; }
expect_status() { [ "$STATUS" = "$1" ] || fail "$2: status $STATUS, expected $1 (body: $(clip "$BODY" 300))"; }
expect_contains() { case "$1" in *"$2"*) ;; *) fail "$3: missing '$2' in: $(clip "$1" 400)" ;; esac; }
expect_absent() { case "$1" in *"$2"*) fail "$3: unexpected '$2'" ;; esac; }
expect_base_headers() {
  [ "$(header cache-control)" = "no-store" ] || fail "$1: Cache-Control is '$(header cache-control)'"
  [ "$(header x-content-type-options)" = "nosniff" ] || fail "$1: X-Content-Type-Options missing"
  if printf '%s\n' "$HEADERS" | grep -qi '^access-control-'; then fail "$1: Access-Control-* header present"; fi
  return 0
}

# --- checks ----------------------------------------------------------------------------------------------------------
# a. Unauthenticated MCP request → 401 with the RFC 9728 challenge (the allowlist admits 127.0.0.1).
request POST /mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
expect_status 401 "POST /mcp without a token"
challenge="$(header www-authenticate)"
expect_contains "$challenge" "Bearer " "WWW-Authenticate"
# wrangler dev's proxy rewrites the upstream origin (https://$HOST) in response HEADERS to its own local address;
# the Worker itself emits $ORIGIN (asserted exactly by test/e2e/mcp.test.ts). Bodies are not rewritten (see b.).
case "$challenge" in
  *"resource_metadata=\"$ORIGIN/.well-known/oauth-protected-resource/mcp\""*) ;;
  *"resource_metadata=\"$BASE/.well-known/oauth-protected-resource/mcp\""*) ;;
  *) fail "WWW-Authenticate lacks the resource_metadata challenge: $challenge" ;;
esac
expect_base_headers "POST /mcp"

# b. Both well-known metadata documents.
request GET /.well-known/oauth-protected-resource/mcp
expect_status 200 "RFC 9728 metadata"
expect_contains "$BODY" "\"resource\":\"$ORIGIN/mcp\"" "RFC 9728 metadata"
expect_base_headers "RFC 9728 metadata"
request GET /.well-known/oauth-authorization-server
expect_status 200 "RFC 8414 metadata"
expect_contains "$BODY" "\"issuer\":\"$ORIGIN\"" "RFC 8414 metadata"
expect_contains "$BODY" "\"token_endpoint\":\"$ORIGIN/token\"" "RFC 8414 metadata"
expect_absent "$BODY" "registration_endpoint" "RFC 8414 metadata (DCR must be off)"
expect_base_headers "RFC 8414 metadata"

# c. The owner login page with the strict CSP (SEC-10).
request GET /owner/login
expect_status 200 "GET /owner/login"
csp="$(header content-security-policy)"
for part in "default-src 'none'" "script-src 'nonce-" "style-src 'nonce-" "connect-src 'self'" "form-action 'self'" "frame-ancestors 'none'" "base-uri 'none'"; do
  expect_contains "$csp" "$part" "owner login CSP"
done
[ "$(header x-frame-options)" = "DENY" ] || fail "owner login: X-Frame-Options is '$(header x-frame-options)'"
expect_contains "$(header content-type)" "text/html" "owner login content type"
expect_base_headers "GET /owner/login"

# d. A few edge rules on the real runtime: OPTIONS → 405, /mcp/<x> → 404, a foreign Origin on /token → 403, /setup page.
request OPTIONS /mcp -H 'Origin: https://evil.example'
expect_status 405 "OPTIONS /mcp"
request POST /mcp/x
expect_status 404 "POST /mcp/x"
request POST /token -H 'Origin: https://evil.example' -H 'Content-Type: application/x-www-form-urlencoded' --data 'grant_type=refresh_token'
expect_status 403 "POST /token with a foreign Origin"
request GET /setup
expect_status 200 "GET /setup"

# e. No startup or request-time exception anywhere in the log (global-scope work is reported here).
sleep 0.5
if startup_errors > /dev/null; then
  fail "the wrangler log reports an exception:"
  startup_errors >&2 || true
fi
if grep -q "$token" "$LOG"; then fail "the setup token appears in the wrangler log"; fi

if [ "$FAILURES" -gt 0 ]; then
  dump_log
  echo "boot-smoke: $FAILURES check(s) failed" >&2
  exit 1
fi
echo "boot-smoke: OK — the Worker booted under wrangler dev and answered every check (port $PORT, host $HOST)"
