#!/usr/bin/env bash
# Rollback rehearsal for a deploy step, with REAL Worker builds (`pnpm run test:rehearsal`; GATEWAY-DESIGN §13.3, SEC-91).
# One persisted local store is opened in turn by the previous deploy step (S1a, commit 6ed6358, schema v6) and by this tree (S2,
# schema v6 too: S2 CHANGES NO SCHEMA and adds no Durable Object method, it only gives S1a's ten methods their callers), each under
# `wrangler dev --local`:
#
#   1/5  S1a on an empty store                 builds schema v6 (min_reader 3, the v6 tables empty); a passkey challenge key, the
#                                             WebAuthn user id and a setup lockout are stored. The BASELINE is recorded: S1a's
#                                             `tools/list` and its `accounts_list` (one iCloud account)
#   2/5  S2 opens the S1a store                nothing is stored for the panel yet, so nothing a client sees changes: S2's
#                                             `tools/list` is the baseline exactly and its `accounts_list` lists no panel account;
#                                             no schema definition changed. THEN, while no Worker runs, the script seeds what
#                                             the owner's panel would have written, with node:sqlite: ONE settings revision (a
#                                             Microsoft app and an account that uses it, read-only), the app's sealed client
#                                             secret under its `app:<id>:<12 hex>` name and the account's `links` row; and the
#                                             owner's non-default `control.mail_remove_to` = 'trash'; and snapshots the WHOLE
#                                             control row and the three seeded row sets
#   3/5  S2 with the seeded rows               the panel account appears in `accounts_list` (the tool list never names an
#                                             account, so `tools/list` is still the baseline); the settings head, the secret
#                                             name and the link read back through S2's own Durable Object methods; the store is
#                                             byte-identical to the snapshots
#   4/5  S1a reopens the store (the rollback)  it boots (the same lockout answers, the same schema); `tools/list` equals the S1a
#                                             baseline and `accounts_list` equals the baseline (the panel account is gone from
#                                             Claude's side); the seeded settings revision, secret and link are INTACT, read
#                                             through S1a's own methods and byte-identical in the file; no table definition and
#                                             no column of the control row changed
#   5/5  S2 again                              the roll-forward: the panel account returns in `accounts_list`, `tools/list` is
#                                             the baseline, the rows read back, the whole control row, 'trash' included, is
#                                             still the snapshot
#
# WHAT IT CANNOT DO. The real MCP route needs an OAuth token, which needs the owner's passkey (a WebAuthn assertion a shell
# cannot make), so the front cannot be driven, and no upstream (iCloud, Microsoft, Google) exists here: no sign-in, no token
# refresh, no mail call, and no panel page or settings change through the browser. Instead each tree's OWN MCP handler is
# driven from a Worker entry the script generates in the throwaway directory (write_entry), below the OAuth front, with the
# request context the provider would have handed it: `tools/list` and a `tools/call` of accounts_list, over the real Durable Object
# and the real persisted store (so S2 really reads the stored settings, applies the overlay and lists the account). NOT covered
# here: a tool call that reaches a provider, the sealed values (the seeded ones are placeholders of the stored form that nothing
# opens, so no key is exercised), the owner panel's pages and the change flow. Those are covered by the unit, end-to-end and browser
# suites (test/e2e/linked.test.ts, test/browser/owner-flows.mjs). Rolling back to S1a is also expected to make S1a's tighter and
# looser defaults apply (see the plan's section 6): that is a configuration difference between the two trees' variables, not a
# storage one, and is not asserted here.
#
# What each step expects lives in the constants at the top of the script (the labels, the previous commit, the expected
# schema_meta, the column of the v5 step, the queries and seeded values), so the next step changes only those constants.
#
# The rows are written with node:sqlite, the same read-write-capable module the script already uses (read-only) to read the
# persisted store, while no Worker runs: no sqlite3 binary or other new tool is needed on the owner's machine. The statements are
# the ones the Worker's own methods run (settingsApply, secretPut, linkPut, setMailRemoveDefault), with fixed placeholder values.
#
# After each start it calls two unauthenticated routes that construct the Durable Object and read its state:
# POST /setup/options (lockout rows; the setup lockout written in step 1 must answer 429 'locked' in every later step) and
# POST /owner/login/options (lockout rows and the stored challenge key). After each stop it reads `schema_meta`, the
# control row, the table list and every table definition straight from the persisted SQLite file (node:sqlite, read-only).
#
# Nothing is written to the repository or its git metadata: the previous tree is `git archive`d into a throwaway
# directory outside the repository (with a symlink to this repository's node_modules), the wrangler configurations, the
# secrets file, wrangler's own `.wrangler/` directory and the shared --persist-to store live there too, and everything
# is removed on exit.
#
#   pnpm run test:rehearsal                                # or: bash test/e2e/rollback-rehearsal.sh
#   REHEARSAL_KEEP=1 pnpm run test:rehearsal               # keep the throwaway directory (logs, store) for inspection
#   REHEARSAL_PREVIOUS_REF=<commit> pnpm run test:rehearsal   # rehearse against another previous commit (default 6ed6358)
#   REHEARSAL_CURRENT_TREE=<abs dir> pnpm run test:rehearsal  # rehearse another "current" tree (default: this checkout)
#
# Portable: bash 3.2 (macOS /bin/bash) and bash 5.x, BSD or GNU userlands. Unlike boot-smoke.sh it does not depend on a
# backgrounded subshell's `$!` naming the Worker (`( cd …; exec node … ) &`): the shells some Linux sandboxes install as
# /bin/bash run `exec` and `( … )` differently, so `$!` is not the Worker there and a liveness check on it reports a
# false "exited during startup". Here the Worker is started as a plain background command and found, and stopped,
# through its own private configuration path with `ps`; signals go through the external `kill` (via `env`).
#
# Exits non-zero on the first failing step, naming it, and prints that step's wrangler log.
set -eu
set -o pipefail


# --- what this step expects (change only these at the next step) -------------------------------------------------------------
PREVIOUS_LABEL="S1a"                     # the deploy step a one-step rollback returns to
CURRENT_LABEL="S2"                       # this tree
PREVIOUS_DEFAULT_REF="6ed6358"           # the previous deploy step's commit (S1a "panel pages and settings storage")
PREVIOUS_SCHEMA="v6"
CURRENT_SCHEMA="v6"                      # S2 changes no schema: both sides run schema 6
# schema_meta as either code leaves a store (min_reader stays 3): the same on both sides.
PREVIOUS_META='[{"k":"min_reader","v":3},{"k":"version","v":6}]'
CURRENT_META='[{"k":"min_reader","v":3},{"k":"version","v":6}]'
# The column the v5 schema step added: its exact shape (present on both sides: neither S1a nor S2 adds a column), its default, and
# the NON-default value step 2 writes (the owner's choice on the owner page).
ADDED_Q="SELECT name, type, \"notnull\" AS nn, dflt_value AS d FROM pragma_table_info('control') WHERE name = 'mail_remove_to'"
ADDED_PREVIOUS='[{"name":"mail_remove_to","type":"TEXT","nn":1,"d":"'"'archive'"'"}]'
ADDED_CURRENT='[{"name":"mail_remove_to","type":"TEXT","nn":1,"d":"'"'archive'"'"}]'
ADDED_VALUE_Q="SELECT mail_remove_to FROM control"
ADDED_VALUE='[{"mail_remove_to":"archive"}]'
ADDED_TEXT="mail_remove_to = 'archive'"
ADDED_PREVIOUS_TEXT="mail_remove_to = 'archive' (the column already exists)"   # for the step 1 message
WRITE_STATEMENT="UPDATE control SET mail_remove_to = ? WHERE id = 1"   # what the Worker's own setter runs
WRITE_VALUE="trash"                                                   # a value the default never is
WRITTEN_VALUE='[{"mail_remove_to":"trash"}]'
WRITTEN_TEXT="mail_remove_to = 'trash' (written after step 2)"
CONTROL_ROW_Q="SELECT * FROM control"                                # the WHOLE control row, every column
V6_TABLES_Q="SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('settings_revs','sealed_secrets') ORDER BY name"
V6_TABLES='[{"name":"sealed_secrets"},{"name":"settings_revs"}]'
REVS_Q="SELECT rev, at, doc, summary, undo_of FROM settings_revs ORDER BY rev"   # the settings revisions (seeded in step 2)
SECRETS_Q="SELECT name, sealed, at FROM sealed_secrets ORDER BY name"            # the sealed `app:` secret (seeded in step 2)
# The panel rows seeded in step 2 (seed_store): a Microsoft app, an account that uses it, and the account's link. Fixed inputs, so
# the stored rows are predictable. Nothing here is a real client id, account or secret.
PANEL_ACCOUNT="rehearsal-work"
PANEL_APP="ms"
PANEL_CLIENT_ID="11111111-2222-3333-4444-555555555555"
# -------------------------------------------------------------------------------------------------------------------------

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PREVIOUS_REF="${REHEARSAL_PREVIOUS_REF:-$PREVIOUS_DEFAULT_REF}"
CURRENT_TREE="${REHEARSAL_CURRENT_TREE:-$ROOT}"
HOST="${REHEARSAL_HOST:-rehearsal.example.com}"
ORIGIN="https://$HOST"
WRANGLER="$ROOT/node_modules/wrangler/bin/wrangler.js"
READY_TIMEOUT="${REHEARSAL_READY_TIMEOUT:-120}"

NOT_SAFE="rehearsal: it is NOT safe to deploy $CURRENT_LABEL (schema $CURRENT_SCHEMA) until this rehearsal passes: a one-step rollback to $PREVIOUS_LABEL might not open its store."
TRAPPED=0        # 1 once the cleanup trap is installed (it then prints the NOT_SAFE line as the very last output)
INTERRUPTED=0    # set by the INT / TERM trap

say() { echo "rehearsal: $*"; }
die() {
  echo "rehearsal: $*" >&2
  [ "$TRAPPED" = 1 ] || echo "$NOT_SAFE" >&2
  exit 2
}

[ -f "$WRANGLER" ] || die "$WRANGLER not found (run pnpm install)"
for tool in node curl openssl ps awk sed grep tr git tar env; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done
[ -f "$CURRENT_TREE/src/index.ts" ] && [ -f "$CURRENT_TREE/wrangler.jsonc" ] || die "REHEARSAL_CURRENT_TREE ($CURRENT_TREE) is not a Worker tree"
git -C "$ROOT" rev-parse --verify --quiet "$PREVIOUS_REF^{commit}" >/dev/null || die "unknown commit $PREVIOUS_REF"
# node:sqlite reads the persisted store (unflagged from Node 22.13; earlier 22.x needs --experimental-sqlite).
SQLITE_FLAG=""
if ! node --no-warnings -e 'require("node:sqlite")' >/dev/null 2>&1; then
  node --no-warnings --experimental-sqlite -e 'require("node:sqlite")' >/dev/null 2>&1 || die "node:sqlite is required (Node 22.13 or later)"
  SQLITE_FLAG="--experimental-sqlite"
fi

WORK=""
HAD_DOT_WRANGLER=1   # until measured below: cleanup never removes a .wrangler it has not seen being absent
CONFIG=""
LOG=""
STEP=""
CLEANED=0

# --- process handling --------------------------------------------------------------------------------------------------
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
# The wrangler processes of the current step: the only ones whose command line names this step's private config.
wrangler_pids() {
  [ -n "$CONFIG" ] || return 0
  ps -A -o pid= -o args= 2>/dev/null | awk -v cfg="$CONFIG" 'index($0, cfg) > 0 && index($0, "awk") == 0 { print $1 }'
}
# Every process of the current step: wrangler and everything under it (workerd).
worker_tree() {
  for p in $(wrangler_pids); do echo "$p"; descendants "$p"; done
}
alive() {
  for p in "$@"; do
    case "$(ps -p "$p" -o stat= 2>/dev/null || true)" in '' | *Z*) ;; *) return 0 ;; esac
  done
  return 1
}
stop_worker() {
  [ -n "$CONFIG" ] || return 0
  tree="$(worker_tree | tr '\n' ' ')"
  if [ -n "${tree// /}" ]; then
    for p in $tree; do env kill -s TERM "$p" 2>/dev/null || true; done
    n=0
    # shellcheck disable=SC2086
    while [ "$n" -lt 50 ] && alive $tree; do sleep 0.1; n=$((n + 1)); done
    for p in $tree; do env kill -s KILL "$p" 2>/dev/null || true; done
  fi
  # Anything of this step still around names its private config path.
  if command -v pkill >/dev/null 2>&1; then pkill -KILL -f "$CONFIG" 2>/dev/null || true; fi
  n=0
  while [ "$n" -lt 50 ] && [ -n "$(wrangler_pids)" ]; do sleep 0.1; n=$((n + 1)); done
  [ -z "$(wrangler_pids)" ] || echo "rehearsal: WARNING: processes of $CONFIG survived" >&2
  CONFIG=""
}

cleanup() {
  code=$?
  [ "$CLEANED" = 1 ] && exit "$code"
  CLEANED=1
  stop_worker
  if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then
    echo "rehearsal: FAIL: wrangler created $ROOT/.wrangler; removing it" >&2
    rm -rf "$ROOT/.wrangler"
    code=1
  fi
  if [ -z "$WORK" ]; then :
  elif [ "${REHEARSAL_KEEP:-0}" = 1 ]; then echo "rehearsal: kept $WORK" >&2
  else rm -rf "$WORK"; fi
  [ "$INTERRUPTED" = 1 ] && echo "rehearsal: interrupted" >&2
  # Every failure, an interruption included, ends with this line.
  [ "$code" = 0 ] || echo "$NOT_SAFE" >&2
  exit "$code"
}
# The trap comes before the temporary directory exists, so no exit path after mktemp can leave it behind.
trap cleanup EXIT
TRAPPED=1
# An interrupt is reported as such (not as a failed step) and ends with the conventional status 128 + signal number.
trap 'INTERRUPTED=1; exit 130' INT
trap 'INTERRUPTED=1; exit 143' TERM

# The throwaway directory. WORK is set only once mktemp has succeeded; the trap removes it from then on.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pyramid-rehearsal.XXXXXX")"
WORK_REAL="$(cd "$WORK" && pwd -P)"
chmod 700 "$WORK"
WORK="$WORK_REAL"
case "$WORK/" in "$(cd "$ROOT" && pwd -P)/"*) die "the throwaway directory $WORK is inside the repository; set TMPDIR elsewhere" ;; esac
PREV="$WORK/previous"
PERSIST="$WORK/state"
if [ -e "$ROOT/.wrangler" ]; then HAD_DOT_WRANGLER=1; else HAD_DOT_WRANGLER=0; fi

STARTUP_ERRORS='Uncaught|\[(\[[0-9;]*m)?ERROR|Disallowed operation|global scope|Failed to start'
startup_errors() { tr -d '\033' < "$LOG" | grep -Ei "$STARTUP_ERRORS"; }
dump_log() {
  echo "----- wrangler log of step $STEP ($LOG) -----" >&2
  cat "$LOG" >&2 || true
  echo "----- end of wrangler log -----" >&2
}
# The first failure ends the run, naming the step.
fail() {
  echo "rehearsal: FAIL in step $STEP: $*" >&2
  [ -n "$LOG" ] && [ -f "$LOG" ] && dump_log
  exit 1
}

# --- the two trees -----------------------------------------------------------------------------------------------------
mkdir "$PREV"
git -C "$ROOT" archive "$PREVIOUS_REF" | tar -x -C "$PREV"
ln -s "$ROOT/node_modules" "$PREV/node_modules"
say "previous tree: $PREVIOUS_REF ($(git -C "$ROOT" rev-parse --short "$PREVIOUS_REF^{commit}")) in $PREV; current tree: $CURRENT_TREE"

# Secrets and test settings outside the repository (as boot-smoke.sh). The setup token must be STRONG.
token="$(openssl rand -base64 96 | tr -dc 'A-Za-z0-9' | cut -c1-48)"
distinct="$(printf '%s' "$token" | fold -w1 | sort -u | awk 'END { print NR }')"
if [ "${#token}" -lt 32 ] || [ "$distinct" -lt 12 ]; then die "generated setup token is not strong enough, run again"; fi
{
  echo "SETUP_TOKEN=$token"
  echo "APPLE_APP_PASSWORD=aaaa-bbbb-cccc-dddd"
  echo "PUBLIC_HOSTNAME=$HOST"
  echo "MAIL_ADDRESS=rehearsal@icloud.com"
  echo "DAV_USERNAME=rehearsal@icloud.com"
  echo "OUTBOUND_ALLOWLIST="
  echo "IP_ALLOWLIST_MODE=enforce"
  echo "IP_ALLOWLIST_EXTRA=127.0.0.1/32"
  # S2: a panel account needs the sealing key (a fresh random one per run; both trees accept the variable), and the rehearsal's
  # own MCP route (write_entry) needs a client id the handler accepts without a stored OAuth client: CIMD mode names one and
  # touches nothing in the store.
  echo "LINKED_TOKEN_KEY=$(openssl rand -base64 36)"
  echo "OAUTH_CLIENT_MODE=cimd"
} > "$WORK/rehearsal.env"
chmod 600 "$WORK/rehearsal.env"

CI=1
WRANGLER_SEND_METRICS=false
NO_COLOR=1
FORCE_COLOR=0
WRANGLER_LOG_PATH="$WORK/logs"
export CI WRANGLER_SEND_METRICS NO_COLOR FORCE_COLOR WRANGLER_LOG_PATH
# wrangler writes its `.wrangler/` directory in the working directory: keep it in the throwaway directory.
cd "$WORK"

# write_entry KIND TREE OUT: the Worker entry of one step, in the throwaway directory (never in the repository). It re-exports
# the tree's own Durable Object class and hands every request to the tree's own Worker, except the two /__rehearsal/ routes below.
# WHY: the real MCP route needs an OAuth token, which needs the owner's passkey (a WebAuthn assertion this script cannot make), so
# the tool layer cannot be reached through the front from a shell. /__rehearsal/mcp therefore runs each tree's OWN production code
# below the front: its composition root's makeDeps (config, egress, state), its createMcpApiHandler (which, in S2, reads the stored
# settings once per request and overlays them on the configuration) and the MCP library, over the shared real store, with the
# request context the OAuth provider would have handed it (a client id the CIMD mode accepts, see the env file). What it does NOT run
# is the OAuth front, a service call or an upstream. /__rehearsal/rows reads the three v6 row sets through the tree's own Durable
# Object methods. The two trees get the SAME entry (the S1a code has every method the routes use). Nothing here is reachable in a
# deployment: the file exists only under $WORK. KIND is unused (kept so the call sites read as before).
write_entry() {
  tree="$2"
  out="$3"
  tree_ts="$(printf '%s' "$tree" | sed -e 's/[\\&#]/\\&/g')"
  cat > "$out.tpl" <<'RH_ENTRY'
// Rehearsal Worker entry (generated; lives in the throwaway directory only). The real Worker of @TREE@ (default export,
// OAuth front, MCP handler, BridgeState Durable Object) answers every request except POST /__rehearsal/mcp and
// /__rehearsal/rows, which run that tree's OWN code over the shared store.
import app from '@TREE@/src/index';
export { BridgeState } from '@TREE@/src/state/bridge-state';
import { makeDeps } from '@TREE@/src/app';
import { getConfig } from '@TREE@/src/core/config';
import { createRequestScope } from '@TREE@/src/core/context';
import { getState } from '@TREE@/src/core/state';
import { createMcpApiHandler } from '@TREE@/src/mcp/handler';

const MODERN = '2026-07-28';
const json = (v: unknown, status = 200): Response => new Response(JSON.stringify(v), { status, headers: { 'content-type': 'application/json' } });

export default {
  async fetch(req: Request, env: unknown, ctx: unknown): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname !== '/__rehearsal/mcp' && url.pathname !== '/__rehearsal/rows') {
      return (app as unknown as { fetch: (r: Request, e: unknown, c: unknown) => Promise<Response> }).fetch(req, env, ctx);
    }
    if (url.pathname === '/__rehearsal/rows') {
      // The settings head, the sealed-secret NAMES (never a value) and the links (never the sealed token), as this tree's own methods read them.
      const state = getState(env as never) as unknown as {
        settingsGet(k: number): Promise<{ rev: number; at?: number; doc?: string }>;
        secretList(): Promise<{ name: string }[]>;
        linkList(): Promise<{ account: string; provider: string; scopes: string[] }[]>;
      };
      const head = await state.settingsGet(-1);
      const secrets = await state.secretList();
      const links = await state.linkList();
      return json({
        settings: { rev: head.rev, doc: head.doc ?? '' }, secrets: secrets.map((s) => s.name),
        links: links.map((l) => ({ account: l.account, provider: l.provider, scopes: l.scopes })),
      });
    }
    const b = (await req.json()) as { method: string; name?: string };
    const cfg = getConfig(env as never);
    const deps = makeDeps(env as never, cfg);
    const scope = createRequestScope(req);
    const handler = createMcpApiHandler(deps, scope);
    const params: Record<string, unknown> = {
      ...(b.method === 'tools/call' ? { name: b.name, arguments: {} } : {}),
      _meta: {
        'io.modelcontextprotocol/protocolVersion': MODERN,
        'io.modelcontextprotocol/clientCapabilities': {},
        'io.modelcontextprotocol/clientInfo': { name: 'rehearsal-client', version: '1' },
      },
    };
    const headers: Record<string, string> = {
      'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': MODERN, 'mcp-method': b.method,
    };
    if (b.method === 'tools/call' && typeof b.name === 'string') headers['mcp-name'] = b.name;
    const request = new Request(`https://${cfg.hostname}/mcp`, { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: b.method, params }) });
    // What the OAuth provider hands the handler after it validated a token: props and the verified auth (CIMD mode: a listed client id).
    const authed = {
      props: { v: 1, grantedAt: 1 },
      auth: { token: 'rehearsal-token', audience: `https://${cfg.hostname}/mcp`, expiresAt: Math.floor(Date.now() / 1000) + 900, scope: ['mcp'], userId: 'owner', clientId: cfg.oauth.cimdClientIds[0] },
    };
    const res = await (handler as unknown as { fetch: (r: Request, e: unknown, c: unknown) => Promise<Response> }).fetch(request, env, authed);
    const text = await res.text();
    // A reply is one JSON body or a single event: answer the JSON-RPC message itself.
    const event = /^data: (.*)$/m.exec(text);
    return new Response(res.headers.get('content-type')?.includes('text/event-stream') && event !== null ? event[1] : text, {
      status: res.status, headers: { 'content-type': 'application/json' },
    });
  },
};
RH_ENTRY
  sed -e "s#@TREE@#$tree_ts#g" "$out.tpl" > "$out"
  rm -f "$out.tpl"
}

# start_worker NAME TREE KIND: `wrangler dev` of TREE (through its rehearsal entry, see write_entry) against the shared store; waits until it answers.
start_worker() {
  name="$1"
  tree="$2"
  entry="$WORK/$name.entry.ts"
  CONFIG="$WORK/$name.wrangler.jsonc"
  LOG="$WORK/$name.log"
  # The paths go into a JSON string (and a process-name match): a double quote, a backslash or a newline cannot be written
  # there safely, so such a path is refused. `&`, `#` (the delimiter) and any other character special in a sed
  # replacement are escaped.
  for v in "$tree" "$WORK" "$HOST"; do
    case "$v" in
      *"'"* | *'"'* | *'\'* | *$'\n'*) fail "the path or host name '$v' contains a quote, a backslash or a newline; use a plain directory (set TMPDIR / REHEARSAL_CURRENT_TREE)" ;;
    esac
  done
  write_entry "$3" "$tree" "$entry"
  entry_sed="$(printf '%s' "$entry" | sed -e 's/[\\&#]/\\&/g')"
  host_sed="$(printf '%s' "$HOST" | sed -e 's/[\\&#]/\\&/g')"
  # `main` is the rehearsal entry (which imports the tree's own src/index.ts); everything else is the tree's own configuration.
  sed -E -e "s#\"main\": *\"src/index.ts\"#\"main\": \"$entry_sed\"#" \
      -e "s#\"pattern\": *\"[^\"]*\"#\"pattern\": \"$host_sed\"#" \
      -e '/"\$schema"/d' "$tree/wrangler.jsonc" > "$CONFIG"
  grep -qF -- "\"main\": \"$entry\"" "$CONFIG" || fail "could not rewrite main in $tree/wrangler.jsonc"
  PORT="$(node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close();});')"
  BASE="http://127.0.0.1:$PORT"
  node "$WRANGLER" dev --config "$CONFIG" --local \
    --ip 127.0.0.1 --port "$PORT" \
    --local-upstream "$HOST" --upstream-protocol https \
    --env-file "$WORK/rehearsal.env" --persist-to "$PERSIST" \
    --inspector-port 0 --show-interactive-dev-session=false > "$LOG" 2>&1 < /dev/null &
  tries=0
  seen=0
  while [ "$tries" -lt "$((READY_TIMEOUT * 4))" ]; do
    tries=$((tries + 1))
    if [ -n "$(wrangler_pids)" ]; then seen=1; elif [ "$seen" = 1 ] || [ "$tries" -gt 40 ]; then fail "wrangler dev exited during startup"; fi
    if startup_errors > /dev/null; then fail "the Worker threw during startup"; fi
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$BASE/owner/login" || true)"
    if [ -n "$code" ] && [ "$code" != "000" ]; then return 0; fi
    sleep 0.25
  done
  fail "the Worker did not answer within ${READY_TIMEOUT}s"
}

# post PATH JSON → STATUS, BODY (same-origin JSON POST, as the owner's browser sends it).
post() {
  STATUS="$(curl -s -o "$WORK/body.txt" -w '%{http_code}' --max-time 20 -X POST -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
    --data "$2" "$BASE$1" || echo 000)"
  BODY="$(cat "$WORK/body.txt")"
}
expect_post() {
  post "$1" "$2"
  [ "$STATUS" = "$3" ] || fail "POST $1: status $STATUS, expected $3 (body: $(printf '%s' "$BODY" | cut -c1-300))"
  case "$BODY" in *"$4"*) ;; *) fail "POST $1: body lacks '$4': $(printf '%s' "$BODY" | cut -c1-300)" ;; esac
}

# jget JSON PATH → the value at the dotted PATH (strings as they are, anything else as JSON; "undefined" when absent).
jget() {
  node -e '
    let v = JSON.parse(process.argv[1]);
    for (const k of process.argv[2].split(".")) v = v === null || v === undefined ? undefined : v[k];
    process.stdout.write(typeof v === "string" ? v : JSON.stringify(v) ?? "undefined");' "$1" "$2"
}
# rpc ROUTE JSON → BODY (a rehearsal entry route, see write_entry; must answer 200).
rpc() {
  post "$1" "$2"
  [ "$STATUS" = "200" ] || fail "POST $1: status $STATUS (body: $(printf '%s' "$BODY" | cut -c1-300))"
}
expect_jget() {
  got="$(jget "$BODY" "$1")"
  [ "$got" = "$2" ] || fail "$3: $1 is '$(printf '%s' "$got" | cut -c1-200)', expected '$2'"
}

# --- the persisted store -----------------------------------------------------------------------------------------------
# The Durable Object's SQLite file (the store holds exactly one object; miniflare keeps its own metadata.sqlite beside it).
db_file() {
  found="$(find "$PERSIST" -type f -name '*.sqlite' ! -name 'metadata.sqlite' -path '*BridgeState*' 2>/dev/null)"
  [ "$(printf '%s\n' "$found" | grep -c .)" = 1 ] || fail "expected exactly one BridgeState SQLite file under $PERSIST, found: ${found:-none}"
  printf '%s' "$found"
}
# sql QUERY → the rows as JSON (read-only).
sql() {
  # shellcheck disable=SC2086
  node --no-warnings $SQLITE_FLAG -e '
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(process.argv[1], { readOnly: true });
    process.stdout.write(JSON.stringify(db.prepare(process.argv[2]).all()));
    db.close();' "$(db_file)" "$1" || fail "could not read the persisted store ($1)"
}
expect_sql() {
  got="$(sql "$1")"
  [ "$got" = "$2" ] || fail "persisted store: $1 → $got, expected $2"
}
# write_sql STATEMENT VALUE: runs one parameterised write against the persisted store (no Worker is running) and checks
# that exactly one row changed. The same module as `sql`, opened read-write.
write_sql() {
  # shellcheck disable=SC2086
  node --no-warnings $SQLITE_FLAG -e '
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(process.argv[1]);
    const r = db.prepare(process.argv[2]).run(process.argv[3]);
    db.close();
    if (Number(r.changes) !== 1) { console.error("changed " + r.changes + " rows, expected 1"); process.exit(1); }' "$(db_file)" "$1" "$2" || fail "could not write to the persisted store ($1)"
}

V4_TABLES='[{"name":"card_index2"},{"name":"circuits"},{"name":"cursors"},{"name":"grant_views"},{"name":"links"}]'
NEW_TABLES_Q="SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('circuits','links','card_index2','cursors','grant_views') ORDER BY name"
ACCOUNT_COLS_Q="SELECT count(*) AS n FROM pragma_table_info('audit') WHERE name = 'account' UNION ALL SELECT count(*) FROM pragma_table_info('backups') WHERE name = 'account'"
CONTROL_Q="SELECT webauthn_user_id IS NOT NULL AS u, challenge_key IS NOT NULL AS k, webauthn_user_id || '/' || challenge_key AS v FROM control"
LOCK_Q="SELECT scope, locked_until > 0 AS locked FROM lockouts ORDER BY scope, ip_key"
META_Q="SELECT k, v FROM schema_meta ORDER BY k"
# Every table and index definition (SQLite's own and Cloudflare's internal tables excluded): a schema change by either
# side after step 2 shows up here.
SCHEMA_Q="SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY type, name"

# Every step: the setup lockout written in step 1 answers 429 'locked'; the login options route answers with a challenge.
check_reads() {
  expect_post /setup/options "{\"setupToken\":\"$token\"}" 429 '"error":"locked"'
  expect_post /owner/login/options '{}' 200 '"challenge"'
}

# The rows S2 reads and the previous code is blind to, as each side reads them through its OWN Durable Object methods
# (/__rehearsal/rows, see write_entry): the settings head, the sealed-secret names, the links.
LINKS_Q="SELECT account, provider, address, sealed, link_id, scopes, linked_at, updated_at FROM links ORDER BY account"

# seed_store: writes the rows the owner's panel would have written under S2, with node:sqlite, while no Worker runs: ONE settings
# revision (a Microsoft app and an account that uses it, read-only), the app's sealed client secret under its `app:` name (the
# first 12 hex characters of sha256(client id), as secretRefOf computes them) and the account's `links` row. The sealed values are
# placeholders of the stored form (`s1.` + 16 + `.` + 24 characters): nothing here opens them, and no real secret exists in this
# script. Prints the secret's name.
seed_store() {
  # shellcheck disable=SC2086
  node --no-warnings $SQLITE_FLAG -e '
    const { DatabaseSync } = require("node:sqlite");
    const crypto = require("node:crypto");
    const [file, account, appId, clientId] = process.argv.slice(1);
    const at = 1700000000000;
    const name = "app:" + appId + ":" + crypto.createHash("sha256").update(clientId).digest("hex").slice(0, 12);
    const doc = JSON.stringify({ v: 1, sections: {
      apps: { minReader: 1, items: { [appId]: { provider: "microsoft", label: "Rehearsal Microsoft app", clientId, authority: "common", secretRef: name } } },
      accounts: { minReader: 1, items: [{ id: account, label: "Rehearsal work", app: appId, enabled: true, ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: false }] },
    } });
    const scopes = JSON.stringify(["https://graph.microsoft.com/Mail.Read", "https://graph.microsoft.com/User.Read", "offline_access", "openid", "profile"]);
    const db = new DatabaseSync(file);
    db.exec("BEGIN");
    db.prepare("INSERT INTO settings_revs (rev, at, doc, summary, undo_of) VALUES (1, ?, ?, ?, NULL)").run(at, doc, "Rehearsal: a Microsoft app and an account");
    db.prepare("INSERT INTO sealed_secrets (name, sealed, at) VALUES (?, ?, ?)").run(name, "s1.rehearsaliv00001.rehearsalcipher000000001", at);
    db.prepare("INSERT INTO links (account, provider, address, sealed, link_id, scopes, linked_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(account, "microsoft", "rehearsal@work.example", "s1.rehearsaliv00002.rehearsalcipher000000002", "AAAAAAAAAAAAAAAAAAAAAA", scopes, at, at);
    db.exec("COMMIT");
    db.close();
    process.stdout.write(name);' "$(db_file)" "$PANEL_ACCOUNT" "$PANEL_APP" "$PANEL_CLIENT_ID" || fail "could not seed the persisted store"
}

# The store as either code leaves it, after any step: the same schema_meta (S2 changes no schema, so both sides' is the current
# one), the per-account tables and account columns (from v4), the v5 column with its exact shape, the two v6 tables, the control row's
# identity fields and the lockout exactly as step 1 stored them, and (once recorded after step 1) EVERY table and index definition
# unchanged: no schema change by either side. Before the seed the three v6 row sets are empty (neither code writes a row of its own
# while only reading); after it they equal the seeded snapshots, byte for byte, whichever code ran since. Once step 2 has written
# the non-default value (ROW_2 is the snapshot of the WHOLE control row taken right after that write), the added column must still
# hold it and EVERY column of the control row must equal the snapshot; before the write it holds the default.
check_store() {
  expect_sql "$META_Q" "$CURRENT_META"
  expect_sql "$NEW_TABLES_Q" "$V4_TABLES"
  expect_sql "$ACCOUNT_COLS_Q" '[{"n":1},{"n":1}]'
  expect_sql "$ADDED_Q" "$ADDED_CURRENT"
  expect_sql "$V6_TABLES_Q" "$V6_TABLES"
  expect_sql "SELECT count(*) AS n FROM linked_accounts" '[{"n":0}]'
  if [ -n "${ROW_2:-}" ]; then
    expect_sql "$ADDED_VALUE_Q" "$WRITTEN_VALUE"
    expect_sql "$CONTROL_ROW_Q" "$ROW_2"
  else
    expect_sql "$ADDED_VALUE_Q" "$ADDED_VALUE"
  fi
  if [ -n "${CONTROL_1:-}" ]; then expect_sql "$CONTROL_Q" "$CONTROL_1"; expect_sql "$LOCK_Q" "$LOCKS_1"; fi
  if [ -n "${SCHEMA_1:-}" ]; then expect_sql "$SCHEMA_Q" "$SCHEMA_1"; fi
  if [ -n "${SEED_REVS:-}" ]; then
    expect_sql "$REVS_Q" "$SEED_REVS"
    expect_sql "$SECRETS_Q" "$SEED_SECRETS"
    expect_sql "$LINKS_Q" "$SEED_LINKS"
  else
    expect_sql "$REVS_Q" '[]'
    expect_sql "$SECRETS_Q" '[]'
    expect_sql "$LINKS_Q" '[]'
  fi
}

# mcp_list / mcp_accounts: the tools/list and the accounts_list answer of the running tree (its own MCP handler, see write_entry).
mcp_list() { rpc /__rehearsal/mcp '{"method":"tools/list"}'; }
mcp_accounts() { rpc /__rehearsal/mcp '{"method":"tools/call","name":"accounts_list"}'; }
# Every tool answer is wrapped in an untrusted-data envelope whose marker is random per answer (the notice repeats it), so two
# answers of one tree are never byte-equal; the baseline comparison replaces the marker and compares the rest exactly.
norm_envelope() { printf '%s' "$1" | sed -E 's/(⟦untrusted⟧(\\*"?:\\*"?| ))[A-Za-z0-9_-]+/\1MARKER/g'; }

# --- 1/5: the previous code on an empty store ------------------------------------------------------------------------
STEP="1/5 ($PREVIOUS_LABEL on an empty store)"
start_worker previous-first "$PREV" old
expect_post /setup/options "{\"setupToken\":\"$token\"}" 200 '"challenge"'
expect_post /owner/login/options '{}' 200 '"challenge"'
for i in 1 2 3 4 5; do expect_post /setup/options '{"setupToken":"wrong-token"}' 403 'invalid_setup_token'; done
check_reads
# The baseline every later step is held to: the tool list and the account list of the previous code (one iCloud account).
mcp_list
TOOLS_BASE="$BODY"
case "$TOOLS_BASE" in *'"accounts_list"'*'"mail_search"'* | *'"mail_search"'*'"accounts_list"'*) ;; *) fail "the previous code's tool list lacks accounts_list or mail_search: $(printf '%s' "$TOOLS_BASE" | cut -c1-300)" ;; esac
mcp_accounts
ACCTS_BASE="$BODY"
case "$ACCTS_BASE" in *icloud*) ;; *) fail "the previous code's account list names no iCloud account: $(printf '%s' "$ACCTS_BASE" | cut -c1-300)" ;; esac
case "$ACCTS_BASE" in *"$PANEL_ACCOUNT"*) fail "the previous code lists the panel account before it exists" ;; esac
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 0 "the previous code reads a settings revision on an empty store"
expect_jget secrets '[]' "the previous code reads a sealed secret on an empty store"
expect_jget links '[]' "the previous code reads a link on an empty store"
stop_worker
expect_sql "$META_Q" "$PREVIOUS_META"
check_store
CONTROL_1="$(sql "$CONTROL_Q")"
case "$CONTROL_1" in '[{"u":1,"k":1,'*) ;; *) fail "the control row lacks the WebAuthn user id or the challenge key: $CONTROL_1" ;; esac
LOCKS_1="$(sql "$LOCK_Q")"
case "$LOCKS_1" in *'"scope":"setup","locked":1'*) ;; *) fail "no setup lockout was stored: $LOCKS_1" ;; esac
SCHEMA_1="$(sql "$SCHEMA_Q")"
say "step $STEP: OK (schema $PREVIOUS_SCHEMA, min_reader 3, $ADDED_PREVIOUS_TEXT; challenge key, WebAuthn user id and a setup lockout stored; the v6 tables exist and are empty; the baseline tool list and account list recorded)"

# --- 2/5: this code opens the previous code's store; then the owner's panel rows are seeded -------------------------------
STEP="2/5 ($CURRENT_LABEL opens the $PREVIOUS_LABEL store)"
start_worker current-first "$CURRENT_TREE" new
check_reads
# With nothing stored, nothing a client sees changes: the very tool list, and an account list without the panel account.
mcp_list
[ "$BODY" = "$TOOLS_BASE" ] || fail "$CURRENT_LABEL's tool list differs from $PREVIOUS_LABEL's on an empty store: $(printf '%s' "$BODY" | cut -c1-300)"
mcp_accounts
case "$BODY" in *icloud*) ;; *) fail "$CURRENT_LABEL's account list names no iCloud account: $(printf '%s' "$BODY" | cut -c1-300)" ;; esac
case "$BODY" in *"$PANEL_ACCOUNT"*) fail "$CURRENT_LABEL lists the panel account before it exists" ;; esac
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 0 "$CURRENT_LABEL reads a settings revision on an empty store"
stop_worker
check_store
# Neither code changes a schema: every table and index definition is what $PREVIOUS_LABEL left (SCHEMA_1, checked by check_store).
# The rows the owner's panel writes under $CURRENT_LABEL, written with node:sqlite while no Worker runs.
SECRET_NAME="$(seed_store)"
case "$SECRET_NAME" in app:"$PANEL_APP":????????????) ;; *) fail "the seeded secret's name is not app:<id>:<12 hex>: $SECRET_NAME" ;; esac
SEED_REVS="$(sql "$REVS_Q")"
case "$SEED_REVS" in '[{"rev":1,"at":1700000000000,"doc":"{'*'"summary":"Rehearsal: a Microsoft app and an account","undo_of":null}]') ;; *) fail "the seeded settings revision is not the expected one: $SEED_REVS" ;; esac
SEED_SECRETS="$(sql "$SECRETS_Q")"
case "$SEED_SECRETS" in '[{"name":"'"$SECRET_NAME"'","sealed":"s1.rehearsaliv00001.rehearsalcipher000000001","at":1700000000000}]') ;; *) fail "the seeded secret is not the expected one: $SEED_SECRETS" ;; esac
SEED_LINKS="$(sql "$LINKS_Q")"
case "$SEED_LINKS" in '[{"account":"'"$PANEL_ACCOUNT"'","provider":"microsoft",'*) ;; *) fail "the seeded link is not the expected one: $SEED_LINKS" ;; esac
# The owner's choice, as the owner page stores it: a non-default value, written while no Worker runs; then the whole row.
ROW_BEFORE_WRITE="$(sql "$CONTROL_ROW_Q")"
write_sql "$WRITE_STATEMENT" "$WRITE_VALUE"
expect_sql "$ADDED_VALUE_Q" "$WRITTEN_VALUE"
ROW_2="$(sql "$CONTROL_ROW_Q")"
[ "$ROW_2" != "$ROW_BEFORE_WRITE" ] || fail "writing $WRITE_VALUE left the control row unchanged: $ROW_2"
check_store
say "step $STEP: OK (schema $CURRENT_SCHEMA unchanged, min_reader 3, no schema definition changed; the $PREVIOUS_LABEL rows read back unchanged; the tool list is $PREVIOUS_LABEL's and no panel account is listed; then one settings revision, the app's sealed secret $SECRET_NAME and the account's link seeded, and $WRITTEN_TEXT)"

# --- 3/5: this code sees the stored panel account ----------------------------------------------------------------------
STEP="3/5 ($CURRENT_LABEL with the seeded settings, secret and link)"
start_worker current-second "$CURRENT_TREE" new
check_reads
# The panel account is listed (accounts_list; the tool list itself never names an account, so it is still $PREVIOUS_LABEL's exactly).
mcp_accounts
case "$BODY" in *"$PANEL_ACCOUNT"*) ;; *) fail "$CURRENT_LABEL does not list the stored panel account $PANEL_ACCOUNT: $(printf '%s' "$BODY" | cut -c1-400)" ;; esac
case "$BODY" in *icloud*) ;; *) fail "$CURRENT_LABEL no longer lists the iCloud account: $(printf '%s' "$BODY" | cut -c1-300)" ;; esac
mcp_list
[ "$BODY" = "$TOOLS_BASE" ] || fail "$CURRENT_LABEL's tool list changed with a stored panel account (it must not name an account): $(printf '%s' "$BODY" | cut -c1-300)"
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 1 "$CURRENT_LABEL does not read the seeded settings revision"
case "$(jget "$BODY" settings.doc)" in *"\"id\":\"$PANEL_ACCOUNT\""*) ;; *) fail "$CURRENT_LABEL reads another settings document: $(jget "$BODY" settings.doc)" ;; esac
expect_jget secrets "[\"$SECRET_NAME\"]" "$CURRENT_LABEL does not list the seeded secret"
expect_jget links.0.account "$PANEL_ACCOUNT" "$CURRENT_LABEL does not read the seeded link"
stop_worker
check_store
say "step $STEP: OK (the stored account is listed, the tool list is unchanged, the settings revision, the secret name and the link read back; nothing in the store changed)"

# --- 4/5: the one-step rollback ----------------------------------------------------------------------------------------
STEP="4/5 ($PREVIOUS_LABEL reopens the store: the one-step rollback)"
start_worker previous-rollback "$PREV" old
check_reads
expect_post /setup/options '{"setupToken":"wrong-token"}' 429 '"error":"locked"'
# It boots, its tool list and account list are exactly its own baseline (the panel account is gone from Claude's side)...
mcp_list
[ "$BODY" = "$TOOLS_BASE" ] || fail "$PREVIOUS_LABEL's tool list after the rollback differs from its baseline: $(printf '%s' "$BODY" | cut -c1-300)"
mcp_accounts
[ "$(norm_envelope "$BODY")" = "$(norm_envelope "$ACCTS_BASE")" ] || fail "$PREVIOUS_LABEL's account list after the rollback differs from its baseline (the panel account must vanish): $(printf '%s' "$BODY" | cut -c1-400)"
# ...and the rows $CURRENT_LABEL left still read through ITS Durable Object methods (nothing stored is deleted by a rollback).
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 1 "$PREVIOUS_LABEL does not read the settings revision after the rollback"
expect_jget secrets "[\"$SECRET_NAME\"]" "$PREVIOUS_LABEL does not list the sealed secret after the rollback"
expect_jget links.0.account "$PANEL_ACCOUNT" "$PREVIOUS_LABEL does not read the link after the rollback"
stop_worker
check_store
say "step $STEP: OK (opened; the tool list and the account list equal the $PREVIOUS_LABEL baseline; the seeded settings revision, sealed secret and link are intact and read through $PREVIOUS_LABEL's own methods; no schema definition changed, every column of the control row unchanged, $WRITTEN_TEXT kept)"

# --- 5/5: roll forward again -------------------------------------------------------------------------------------------
STEP="5/5 ($CURRENT_LABEL reopens the store: roll forward again)"
start_worker current-again "$CURRENT_TREE" new
check_reads
mcp_accounts
case "$BODY" in *"$PANEL_ACCOUNT"*) ;; *) fail "$CURRENT_LABEL does not list the panel account again after the rollback: $(printf '%s' "$BODY" | cut -c1-400)" ;; esac
mcp_list
[ "$BODY" = "$TOOLS_BASE" ] || fail "$CURRENT_LABEL's tool list differs from the baseline after the roll-forward: $(printf '%s' "$BODY" | cut -c1-300)"
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 1 "$CURRENT_LABEL does not read the settings revision after the roll-forward"
expect_jget secrets "[\"$SECRET_NAME\"]" "$CURRENT_LABEL does not list the sealed secret after the roll-forward"
expect_jget links.0.account "$PANEL_ACCOUNT" "$CURRENT_LABEL does not read the link after the roll-forward"
stop_worker
check_store
say "step $STEP: OK (the account returns: listed again, the settings revision, secret and link read back; nothing re-ran, nothing lost: the whole control row is still the snapshot)"

STEP="end"
if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then fail "wrangler created $ROOT/.wrangler"; fi
say "OK — $PREVIOUS_LABEL -> $CURRENT_LABEL -> $PREVIOUS_LABEL -> $CURRENT_LABEL on one persisted store ($PREVIOUS_REF -> $CURRENT_TREE)"
