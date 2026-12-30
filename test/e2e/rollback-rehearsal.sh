#!/usr/bin/env bash
# Rollback rehearsal for a deploy step, with REAL Worker builds (`pnpm run test:rehearsal`; GATEWAY-DESIGN §13.3, SEC-91).
# One persisted local store is opened in turn by the previous deploy step (S2, commit 068b221, schema v6) and by this tree (S3,
# schema v6 too: S3 CHANGES NO SCHEMA, it adds ONE Durable Object method, `auditQuery`, and widens the quota key grammar by the
# `web-calls` and `web-minute` forms), each under `wrangler dev --local`:
#
#   1/5  S2 on an empty store                  builds schema v6 (min_reader 3, the v6 tables empty); a passkey challenge key, the
#                                             WebAuthn user id and a setup lockout are stored. The BASELINE is recorded: S2's
#                                             `tools/list` (its 20 tools) and its `accounts_list` (one iCloud account). S2 counts
#                                             one use of its own `drafts` quota (a bare daily key) in the store
#   2/5  S3 opens the S2 store                 nothing is stored for the tool surface yet, so nothing a client sees changes except the
#                                             one declared text: S3's `tools/list` is the baseline tool for tool (the same 20 names in
#                                             the same order, every tool byte-equal) except that `accounts_list` has the same shape and
#                                             a longer description (it now names the `app_credentials_rejected` status), and the
#                                             server identity every result carries adds the site icon's `websiteUrl` and `icons`
#                                             (merged from main with S3; checked exactly on the `accounts_list` answer); no schema
#                                             definition changed. THEN S3 writes, through its own Durable Object methods, what the
#                                             owner's Tools page would have stored: ONE settings revision whose document holds a `tools`
#                                             section (a rename, `mail_search` -> `search_mail`; a hidden `mail_send`; and a preset,
#                                             `send_to_accountant`, based on `mail_send` with its `to` fixed and `cc`/`bcc` removed), and
#                                             a `web-calls@g` quota row (the key form S3 accepts one deploy before S4 writes it). The
#                                             customised `tools/list` is shown at once. Afterwards, while no Worker runs, the script
#                                             writes the owner's non-default `control.mail_remove_to` = 'trash' and snapshots the WHOLE
#                                             control row and the settings, quota and secret rows
#   3/5  S3 with the stored tools section      the customised list again after a restart (the section is read from the persisted store, not
#                                             remembered); the old name `mail_search` answers `tool_renamed`; the store is
#                                             byte-identical to the snapshots
#   4/5  S2 reopens the store (the rollback)   it boots (the same lockout answers, the same schema); its `tools/list` is the baseline
#                                             exactly, 20 tools: the hidden `mail_send` is listed again, the rename is gone and the preset
#                                             has disappeared (the DECLARED loosening of a rollback, plan section 6); its `accounts_list`
#                                             equals the baseline; the settings revision S3 wrote is INTACT and readable through S2's own
#                                             methods, the `web-calls@g` row is byte-identical in the file, and S2's own quota still counts
#                                             (a second `drafts` use makes 2); no table definition and no column of the control row changed
#   5/5  S3 again                              the roll-forward: the customised list returns, byte-equal to step 3's; the `web-calls@g`
#                                             counter continues from where it was (3 -> 4), `drafts` counts on (3), the whole control row,
#                                             'trash' included, is still the snapshot
#
# WHAT IT CANNOT DO. The real MCP route needs an OAuth token, which needs the owner's passkey (a WebAuthn assertion a shell
# cannot make), so the front cannot be driven, and no upstream (iCloud, Microsoft, Google) exists here: no sign-in, no token
# refresh, no mail call, and no panel page or settings change through the browser (so the settings revision is written with
# the Durable Object's own settingsApply, not through the planner and the passkey step-up). Instead each tree's OWN MCP handler is
# driven from a Worker entry the script generates in the throwaway directory (write_entry), below the OAuth front, with the
# request context the provider would have handed it: `tools/list` and a `tools/call`, over the real Durable Object and the real
# persisted store (so S3 really reads the stored settings, validates the `tools` section and builds its tool surface). NOT covered
# here: a tool call that reaches a provider (so a preset's call is not made), the owner panel's pages and the change flow. Those are
# covered by the unit, end-to-end and browser suites (test/e2e/linked.test.ts, test/browser/owner-flows.mjs). Rolling back to S2 is
# expected to LOOSEN what Claude can do (hidden tools are listed and callable again, presets vanish, renamed tools return to their
# default names; plan section 6): that is the declared cost of a rollback and is asserted here as the baseline list, not hidden.
#
# What each step expects lives in the constants at the top of the script (the labels, the previous commit, the expected
# schema_meta, the column of the v5 step, the queries and the values S3 writes), so the next step changes only those constants.
#
# The control row's `mail_remove_to` is written with node:sqlite, the same read-write-capable module the script already uses
# (read-only) to read the persisted store, while no Worker runs: no sqlite3 binary or other new tool is needed on the owner's
# machine. The statement is the one the Worker's own setter runs, with a fixed value.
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
# One timing caveat: the two quota counters are per UTC day. A run that crosses 00:00 UTC between its first and last step sees
# a counter restart and fails its quota assertions; run it again.
#
#   pnpm run test:rehearsal                                # or: bash test/e2e/rollback-rehearsal.sh
#   REHEARSAL_KEEP=1 pnpm run test:rehearsal               # keep the throwaway directory (logs, store) for inspection
#   REHEARSAL_PREVIOUS_REF=<commit> pnpm run test:rehearsal   # rehearse against another previous commit (default 068b221)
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
PREVIOUS_LABEL="S2"                      # the deploy step a one-step rollback returns to
CURRENT_LABEL="S3"                       # this tree
PREVIOUS_DEFAULT_REF="068b221"           # the previous deploy step's commit (S2 "sign-in for Google and Microsoft mail, and a panel that manages settings")
PREVIOUS_SCHEMA="v6"
CURRENT_SCHEMA="v6"                      # S3 changes no schema: both sides run schema 6
# schema_meta as either code leaves a store (min_reader stays 3): the same on both sides.
PREVIOUS_META='[{"k":"min_reader","v":3},{"k":"version","v":6}]'
CURRENT_META='[{"k":"min_reader","v":3},{"k":"version","v":6}]'
# The column the v5 schema step added: its exact shape (present on both sides: neither S2 nor S3 adds a column), its default, and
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
REVS_Q="SELECT rev, at, doc, summary, undo_of FROM settings_revs ORDER BY rev"   # the settings revisions (S3 writes one in step 2)
SECRETS_Q="SELECT name, sealed, at FROM sealed_secrets ORDER BY name"            # no sealed secret exists in this rehearsal
# What S2 and S3 count in the quotas table. DRAFTS: S2's own bare daily key (`drafts`, one use per consume). WEB: the key form S3 adds
# to the grammar (`web-calls@g`, global web calls per UTC day), written by S3 only; S2's Durable Object does not accept the key, so it
# can only leave the row alone.
DRAFTS_KEY="drafts"
DRAFTS_Q="SELECT used FROM quotas WHERE key = 'drafts' AND win = 'utc-day'"
WEB_QUOTA_KEY="web-calls@g"
WEB_QUOTA_AMOUNT=3                       # S3 writes 3 in step 2 and 1 more in step 5
WEB_ROW_Q="SELECT key, win, win_id, used, expires_at FROM quotas WHERE key LIKE 'web-%' ORDER BY key, win, win_id"
QUOTA_KEYS_Q="SELECT key FROM quotas ORDER BY key"
# The tools section S3 writes in step 2 (what the owner's Tools page would store): rename mail_search, hide mail_send, and a preset
# of mail_send with its recipient fixed (cc and bcc removed). Fixed inputs; nothing here is a real address (example.com is reserved).
BASELINE_TOOL_COUNT=20                   # S2's tools/list: 2 core tools + 18 category tools, one iCloud account
TOOL_RENAMED_FROM="mail_search"
TOOL_RENAMED_TO="search_mail"
TOOL_HIDDEN="mail_send"
TOOL_PRESET="send_to_accountant"
TOOLS_ITEMS='{"builtin":{"mail_search":{"name":"search_mail"},"mail_send":{"hidden":true}},"presets":{"send_to_accountant":{"base":"mail_send","description":"Send an email to the accountant. The recipient is fixed by the owner.","fixed":{"to":["accountant@rehearsal.example.com"]},"blocked":["cc","bcc"]}}}'
TOOLS_REVS_CHECK_Q="SELECT json_extract(doc, '\$.sections.tools.items.presets.send_to_accountant.base') AS b, json_extract(doc, '\$.sections.tools.minReader') AS m FROM settings_revs WHERE rev = 1"
TOOLS_REVS_CHECK='[{"b":"mail_send","m":1}]'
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
# the tree's own Durable Object class and hands every request to the tree's own Worker, except the four /__rehearsal/ routes below.
# WHY: the real MCP route needs an OAuth token, which needs the owner's passkey (a WebAuthn assertion this script cannot make), so
# the tool layer cannot be reached through the front from a shell. /__rehearsal/mcp therefore runs each tree's OWN production code
# below the front: its composition root's makeDeps (config, egress, state), its createMcpApiHandler (which reads the stored
# settings once per request, overlays them on the configuration and, from S3, builds the tool surface from the stored `tools`
# section) and the MCP library, over the shared real store, with the request context the OAuth provider would have handed it (a
# client id the CIMD mode accepts, see the env file). What it does NOT run is the OAuth front, a service call or an upstream.
# /__rehearsal/rows reads the settings head, the sealed-secret names and the links through the tree's own Durable Object methods;
# /__rehearsal/quota calls the tree's own consumeQuota; /__rehearsal/settings-put calls the tree's own settingsApply with a
# document holding only a `tools` section (what the panel's apply would have stored). The two trees get the SAME entry (the S2
# code has every method the routes use; its quota grammar refuses the web key, which is why only S3 is asked to write it).
# Nothing here is reachable in a deployment: the file exists only under $WORK. KIND is unused (kept so the call sites read as before).
write_entry() {
  tree="$2"
  out="$3"
  tree_ts="$(printf '%s' "$tree" | sed -e 's/[\\&#]/\\&/g')"
  cat > "$out.tpl" <<'RH_ENTRY'
// Rehearsal Worker entry (generated; lives in the throwaway directory only). The real Worker of @TREE@ (default export,
// OAuth front, MCP handler, BridgeState Durable Object) answers every request except POST /__rehearsal/mcp, /__rehearsal/rows,
// /__rehearsal/quota and /__rehearsal/settings-put, which run that tree's OWN code over the shared store.
import app from '@TREE@/src/index';
export { BridgeState } from '@TREE@/src/state/bridge-state';
import { makeDeps } from '@TREE@/src/app';
import { getConfig } from '@TREE@/src/core/config';
import { createRequestScope } from '@TREE@/src/core/context';
import { getState } from '@TREE@/src/core/state';
import { createMcpApiHandler } from '@TREE@/src/mcp/handler';

const MODERN = '2026-07-28';
const json = (v: unknown, status = 200): Response => new Response(JSON.stringify(v), { status, headers: { 'content-type': 'application/json' } });
const ROUTES = ['/__rehearsal/mcp', '/__rehearsal/rows', '/__rehearsal/quota', '/__rehearsal/settings-put'];

export default {
  async fetch(req: Request, env: unknown, ctx: unknown): Promise<Response> {
    const url = new URL(req.url);
    if (!ROUTES.includes(url.pathname)) {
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
    if (url.pathname === '/__rehearsal/quota') {
      // One consume of this tree's own counter, as the tree's own Durable Object method answers it (a key its grammar refuses is an error).
      const q = (await req.json()) as { key: string; amount: number; limit: number };
      const state = getState(env as never) as unknown as { consumeQuota(k: string, a: number, l: number, w: 'utc-day' | 'minute'): Promise<unknown> };
      return json(await state.consumeQuota(q.key, q.amount, q.limit, 'utc-day'));
    }
    if (url.pathname === '/__rehearsal/settings-put') {
      // Stores revision head + 1 whose document holds only the given `tools` items, through this tree's own settingsApply.
      const q = (await req.json()) as { items: unknown };
      const state = getState(env as never) as unknown as {
        settingsGet(k: number): Promise<{ rev: number }>;
        settingsApply(expect: number, doc: string, summary: string, undoOf: number | null): Promise<unknown>;
      };
      const head = await state.settingsGet(-1);
      const doc = JSON.stringify({ v: 1, sections: { tools: { minReader: 1, items: q.items } } });
      return json(await state.settingsApply(head.rev, doc, 'Rehearsal: tools', null));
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

# The rows the previous code is blind to, as each side reads them through its OWN Durable Object methods (/__rehearsal/rows, see
# write_entry): the settings head, the sealed-secret names, the links. (No secret and no link exists in this rehearsal.)
LINKS_Q="SELECT account, provider, address, sealed, link_id, scopes, linked_at, updated_at FROM links ORDER BY account"

# The store as either code leaves it, after any step: the same schema_meta (S3 changes no schema, so both sides' is the current
# one), the per-account tables and account columns (from v4), the v5 column with its exact shape, the two v6 tables, the control row's
# identity fields and the lockout exactly as step 1 stored them, and (once recorded after step 1) EVERY table and index definition
# unchanged: no schema change by either side. Before step 2 the settings revisions are empty; afterwards they equal the snapshot of
# the one revision S3 wrote (TOOLS_REVS), byte for byte, whichever code ran since. No secret and no link ever exists. The quotas
# table holds exactly S2's `drafts` row (DRAFTS_USED uses, once step 1 counted) and, once S3 wrote it in step 2, the one
# `web-calls@g` row (WEB_ROW, the snapshot of its whole row), which S2 must leave untouched. Once step 2 has written the non-default
# value (ROW_2 is the snapshot of the WHOLE control row taken right after that write), the added column must still hold it and EVERY
# column of the control row must equal the snapshot; before the write it holds the default.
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
  if [ -n "${TOOLS_REVS:-}" ]; then expect_sql "$REVS_Q" "$TOOLS_REVS"; else expect_sql "$REVS_Q" '[]'; fi
  expect_sql "$SECRETS_Q" '[]'
  expect_sql "$LINKS_Q" '[]'
  if [ -n "${DRAFTS_USED:-}" ]; then expect_sql "$DRAFTS_Q" "[{\"used\":$DRAFTS_USED}]"; fi
  if [ -n "${WEB_ROW:-}" ]; then
    expect_sql "$WEB_ROW_Q" "$WEB_ROW"
    expect_sql "$QUOTA_KEYS_Q" "[{\"key\":\"$DRAFTS_KEY\"},{\"key\":\"$WEB_QUOTA_KEY\"}]"
  elif [ -n "${DRAFTS_USED:-}" ]; then
    expect_sql "$WEB_ROW_Q" '[]'
    expect_sql "$QUOTA_KEYS_Q" "[{\"key\":\"$DRAFTS_KEY\"}]"
  fi
}

# mcp_list / mcp_accounts / mcp_call: the tools/list, the accounts_list and the tools/call answer of the running tree (its own MCP handler, see write_entry).
mcp_list() { rpc /__rehearsal/mcp '{"method":"tools/list"}'; }
mcp_accounts() { rpc /__rehearsal/mcp '{"method":"tools/call","name":"accounts_list"}'; }
mcp_call() { rpc /__rehearsal/mcp "{\"method\":\"tools/call\",\"name\":\"$1\"}"; }
# Every tool answer is wrapped in an untrusted-data envelope whose marker is random per answer (the notice repeats it), so two
# answers of one tree are never byte-equal; the baseline comparison replaces the marker and compares the rest exactly.
norm_envelope() { printf '%s' "$1" | sed -E 's/(⟦untrusted⟧(\\*"?:\\*"?| ))[A-Za-z0-9_-]+/\1MARKER/g'; }

# tool_names BODY → the listed tool names, in order, separated by spaces.
tool_names() {
  node -e 'process.stdout.write(JSON.parse(process.argv[1]).result.tools.map((t) => t.name).join(" "));' "$1" || fail "could not read the tool list"
}
# tool_count BODY → how many tools are listed.
tool_count() {
  node -e 'process.stdout.write(String(JSON.parse(process.argv[1]).result.tools.length));' "$1" || fail "could not read the tool list"
}
# declared_diff_only BASE NEW → "OK" when NEW is BASE tool for tool: the same names in the same order, every tool byte-equal except
# accounts_list, which keeps its whole shape and has a different description that names `app_credentials_rejected` (S3's one declared
# change on an unchanged store); otherwise the first difference.
declared_diff_only() {
  node -e '
    const a = JSON.parse(process.argv[1]).result.tools, b = JSON.parse(process.argv[2]).result.tools;
    const say = (s) => { process.stdout.write(s); process.exit(0); };
    if (a.length !== b.length) say("the tool count is " + b.length + ", the baseline " + a.length);
    for (let i = 0; i < a.length; i++) {
      if (a[i].name !== b[i].name) say("tool " + i + " is " + b[i].name + ", the baseline " + a[i].name);
      if (a[i].name === "accounts_list") {
        const { description: da, ...ra } = a[i];
        const { description: db, ...rb } = b[i];
        if (JSON.stringify(ra) !== JSON.stringify(rb)) say("accounts_list differs beyond its description");
        if (da === db || typeof db !== "string" || !db.includes("app_credentials_rejected")) say("accounts_list description is not the declared S3 text");
      } else if (JSON.stringify(a[i]) !== JSON.stringify(b[i])) say(a[i].name + " differs from the baseline");
    }
    say("OK");' "$1" "$2" || fail "could not compare the tool lists"
}
# declared_identity_diff_only BASE NEW ORIGIN → "OK" when the tool answer NEW is BASE byte for byte (both with the envelope marker
# replaced) except the server identity the MCP library stamps on every result (`_meta`): NEW's adds exactly `websiteUrl` and the two
# site `icons` on ORIGIN (the site icon, merged from main with S3; S2 has neither); otherwise what differs.
declared_identity_diff_only() {
  node -e '
    const [base, body, origin] = process.argv.slice(1);
    const say = (s) => { process.stdout.write(s); process.exit(0); };
    const KEY = "io.modelcontextprotocol/serverInfo";
    const b = JSON.parse(body);
    const info = b.result && b.result._meta && b.result._meta[KEY];
    if (info === undefined) say("the answer carries no server identity");
    const { websiteUrl, icons, ...rest } = info;
    if (websiteUrl !== origin + "/") say("websiteUrl is " + JSON.stringify(websiteUrl));
    const want = [
      { src: origin + "/favicon.svg", mimeType: "image/svg+xml", sizes: ["any"] },
      { src: origin + "/icon-192.png", mimeType: "image/png", sizes: ["192x192"] },
    ];
    if (JSON.stringify(icons) !== JSON.stringify(want)) say("the icons are " + JSON.stringify(icons));
    b.result._meta[KEY] = rest;
    if (JSON.stringify(b) !== JSON.stringify(JSON.parse(base))) say("it differs beyond the declared website and icons");
    say("OK");' "$1" "$2" "$3" || fail "could not compare the account lists"
}
# customised_ok BASE NEW HIDDEN FROM TO PRESET → "OK" when NEW lists BASE's names with FROM renamed to TO in place, HIDDEN removed and
# the preset last (presets follow the built-ins), the preset's schema lacks the fixed `to` and the blocked `cc` and `bcc` but keeps its
# other arguments, its text carries the owner's description, and the renamed tool kept its schema and description; otherwise the
# first difference.
customised_ok() {
  node -e '
    const [baseBody, newBody, hidden, from, to, preset] = process.argv.slice(1);
    const a = JSON.parse(baseBody).result.tools, b = JSON.parse(newBody).result.tools;
    const say = (s) => { process.stdout.write(s); process.exit(0); };
    const want = a.map((t) => t.name).filter((n) => n !== hidden).map((n) => (n === from ? to : n)).concat([preset]);
    const got = b.map((t) => t.name);
    if (JSON.stringify(want) !== JSON.stringify(got)) say("the tools are [" + got.join(" ") + "], expected [" + want.join(" ") + "]");
    const p = b[b.length - 1];
    const props = Object.keys((p.inputSchema && p.inputSchema.properties) || {});
    for (const k of ["to", "cc", "bcc"]) if (props.includes(k)) say("the preset still offers " + k);
    if (!props.includes("subject")) say("the preset lost its other arguments (" + props.join(",") + ")");
    if (typeof p.description !== "string" || !p.description.includes("Send an email to the accountant.")) say("the preset lacks the owner description");
    const r = b.find((t) => t.name === to);
    if (r.inputSchema === undefined || typeof r.description !== "string") say(to + " lost its schema or description");
    say("OK");' "$1" "$2" "$3" "$4" "$5" "$6" || fail "could not check the customised tool list"
}
# quota_consume KEY AMOUNT LIMIT → BODY (the tree's own consumeQuota, per UTC day); must be allowed.
quota_consume() {
  rpc /__rehearsal/quota "{\"key\":\"$1\",\"amount\":$2,\"limit\":$3}"
  expect_jget allowed true "consumeQuota of $1 was refused"
}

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
[ "$(tool_count "$TOOLS_BASE")" = "$BASELINE_TOOL_COUNT" ] || fail "the previous code lists $(tool_count "$TOOLS_BASE") tools, expected $BASELINE_TOOL_COUNT"
case " $(tool_names "$TOOLS_BASE") " in *" $TOOL_HIDDEN "*) ;; *) fail "the previous code's tool list lacks $TOOL_HIDDEN" ;; esac
case " $(tool_names "$TOOLS_BASE") " in *" $TOOL_RENAMED_FROM "*) ;; *) fail "the previous code's tool list lacks $TOOL_RENAMED_FROM" ;; esac
case " $(tool_names "$TOOLS_BASE") " in *" $TOOL_PRESET "* | *" $TOOL_RENAMED_TO "*) fail "the previous code lists $TOOL_PRESET or $TOOL_RENAMED_TO before they exist" ;; esac
mcp_accounts
ACCTS_BASE="$BODY"
case "$ACCTS_BASE" in *icloud*) ;; *) fail "the previous code's account list names no iCloud account: $(printf '%s' "$ACCTS_BASE" | cut -c1-300)" ;; esac
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 0 "the previous code reads a settings revision on an empty store"
expect_jget secrets '[]' "the previous code reads a sealed secret on an empty store"
expect_jget links '[]' "the previous code reads a link on an empty store"
# The previous code counts one use of its own quota (a bare daily key), so that step 4 can show the counter still counting.
quota_consume "$DRAFTS_KEY" 1 100
expect_jget used 1 "the previous code's first $DRAFTS_KEY use"
stop_worker
expect_sql "$META_Q" "$PREVIOUS_META"
DRAFTS_USED=1
check_store
CONTROL_1="$(sql "$CONTROL_Q")"
case "$CONTROL_1" in '[{"u":1,"k":1,'*) ;; *) fail "the control row lacks the WebAuthn user id or the challenge key: $CONTROL_1" ;; esac
LOCKS_1="$(sql "$LOCK_Q")"
case "$LOCKS_1" in *'"scope":"setup","locked":1'*) ;; *) fail "no setup lockout was stored: $LOCKS_1" ;; esac
SCHEMA_1="$(sql "$SCHEMA_Q")"
say "step $STEP: OK (schema $PREVIOUS_SCHEMA, min_reader 3, $ADDED_PREVIOUS_TEXT; challenge key, WebAuthn user id and a setup lockout stored; the v6 tables exist and are empty; the baseline tool list ($BASELINE_TOOL_COUNT tools) and account list recorded; one $DRAFTS_KEY use counted)"

# --- 2/5: this code opens the previous code's store; then it writes the tools section and a web quota row ----------------
STEP="2/5 ($CURRENT_LABEL opens the $PREVIOUS_LABEL store)"
start_worker current-first "$CURRENT_TREE" new
check_reads
# With nothing stored, nothing a client sees changes: every tool as the baseline, except accounts_list's declared longer description;
# and the account list is the baseline's, except the declared website and icons in the server identity every result carries.
mcp_list
got="$(declared_diff_only "$TOOLS_BASE" "$BODY")"
[ "$got" = "OK" ] || fail "$CURRENT_LABEL's tool list differs from $PREVIOUS_LABEL's on an unchanged store beyond the declared accounts_list text: $got"
mcp_accounts
case "$BODY" in *icloud*) ;; *) fail "$CURRENT_LABEL's account list names no iCloud account: $(printf '%s' "$BODY" | cut -c1-300)" ;; esac
got="$(declared_identity_diff_only "$(norm_envelope "$ACCTS_BASE")" "$(norm_envelope "$BODY")" "$ORIGIN")"
[ "$got" = "OK" ] || fail "$CURRENT_LABEL's account list differs from $PREVIOUS_LABEL's on an unchanged store beyond the declared server identity: $got: $(printf '%s' "$BODY" | cut -c1-400)"
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 0 "$CURRENT_LABEL reads a settings revision on an empty store"
# S3 writes, through its own Durable Object methods, what the Tools page would store (see the header): the settings revision with the
# tools section, and the web quota row (the key form its grammar adds one deploy before anything writes it in production).
rpc /__rehearsal/settings-put "{\"items\":$TOOLS_ITEMS}"
expect_jget ok true "$CURRENT_LABEL refused to store the tools settings revision"
expect_jget rev 1 "$CURRENT_LABEL stored the tools settings revision as another number"
quota_consume "$WEB_QUOTA_KEY" "$WEB_QUOTA_AMOUNT" 1000
expect_jget used "$WEB_QUOTA_AMOUNT" "$CURRENT_LABEL's first $WEB_QUOTA_KEY use"
# The customised list is shown at once (the request reads the stored head again), and equals itself after a restart (step 3).
mcp_list
TOOLS_S3="$BODY"
got="$(customised_ok "$TOOLS_BASE" "$TOOLS_S3" "$TOOL_HIDDEN" "$TOOL_RENAMED_FROM" "$TOOL_RENAMED_TO" "$TOOL_PRESET")"
[ "$got" = "OK" ] || fail "$CURRENT_LABEL's customised tool list is not what the stored tools section describes: $got"
stop_worker
# The persisted rows: the one revision S3 wrote (holding the section), no other, and the web row beside S2's drafts row.
TOOLS_REVS="$(sql "$REVS_Q")"
case "$TOOLS_REVS" in '[{"rev":1,"at":'*'"summary":"Rehearsal: tools","undo_of":null}]') ;; *) fail "the stored settings revision is not the expected one: $TOOLS_REVS" ;; esac
expect_sql "$TOOLS_REVS_CHECK_Q" "$TOOLS_REVS_CHECK"
WEB_ROW="$(sql "$WEB_ROW_Q")"
case "$WEB_ROW" in '[{"key":"'"$WEB_QUOTA_KEY"'","win":"utc-day","win_id":'*',"used":'"$WEB_QUOTA_AMOUNT"',"expires_at":'*'}]') ;; *) fail "the stored $WEB_QUOTA_KEY row is not the expected one: $WEB_ROW" ;; esac
# The owner's choice, as the owner page stores it: a non-default value, written while no Worker runs; then the whole row.
ROW_BEFORE_WRITE="$(sql "$CONTROL_ROW_Q")"
write_sql "$WRITE_STATEMENT" "$WRITE_VALUE"
expect_sql "$ADDED_VALUE_Q" "$WRITTEN_VALUE"
ROW_2="$(sql "$CONTROL_ROW_Q")"
[ "$ROW_2" != "$ROW_BEFORE_WRITE" ] || fail "writing $WRITE_VALUE left the control row unchanged: $ROW_2"
check_store
say "step $STEP: OK (schema $CURRENT_SCHEMA unchanged, min_reader 3, no schema definition changed; the $PREVIOUS_LABEL rows read back unchanged; the tool list is $PREVIOUS_LABEL's except the declared accounts_list text; then one settings revision holding a tools section ($TOOL_RENAMED_FROM renamed to $TOOL_RENAMED_TO, $TOOL_HIDDEN hidden, preset $TOOL_PRESET) and a $WEB_QUOTA_KEY row of $WEB_QUOTA_AMOUNT stored through $CURRENT_LABEL's own methods, the customised list shown, and $WRITTEN_TEXT)"

# --- 3/5: this code reads the stored tools section after a restart -----------------------------------------------------
STEP="3/5 ($CURRENT_LABEL with the stored tools section)"
start_worker current-second "$CURRENT_TREE" new
check_reads
# The customised list again, now read from the persisted store (a fresh process): byte-equal to the list step 2 showed.
mcp_list
[ "$BODY" = "$TOOLS_S3" ] || fail "$CURRENT_LABEL's customised tool list changed across a restart: $(printf '%s' "$BODY" | cut -c1-300)"
# The retired name answers `tool_renamed` and names the new tool (the hidden tool is not listed, see the list check above).
mcp_call "$TOOL_RENAMED_FROM"
case "$BODY" in *tool_renamed*) ;; *) fail "a call under the old name $TOOL_RENAMED_FROM does not answer tool_renamed: $(printf '%s' "$BODY" | cut -c1-400)" ;; esac
case "$BODY" in *"$TOOL_RENAMED_TO"*) ;; *) fail "the tool_renamed answer does not name $TOOL_RENAMED_TO: $(printf '%s' "$BODY" | cut -c1-400)" ;; esac
mcp_accounts
case "$BODY" in *icloud*) ;; *) fail "$CURRENT_LABEL no longer lists the iCloud account: $(printf '%s' "$BODY" | cut -c1-300)" ;; esac
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 1 "$CURRENT_LABEL does not read the stored settings revision"
case "$(jget "$BODY" settings.doc)" in *"\"$TOOL_PRESET\""*) ;; *) fail "$CURRENT_LABEL reads another settings document: $(jget "$BODY" settings.doc)" ;; esac
expect_jget secrets '[]' "$CURRENT_LABEL reads a sealed secret that was never stored"
expect_jget links '[]' "$CURRENT_LABEL reads a link that was never stored"
stop_worker
check_store
say "step $STEP: OK (the customised list is shown from the persisted store and is byte-equal to step 2's, the old name answers tool_renamed, the settings revision reads back; nothing in the store changed)"

# --- 4/5: the one-step rollback ----------------------------------------------------------------------------------------
STEP="4/5 ($PREVIOUS_LABEL reopens the store: the one-step rollback)"
start_worker previous-rollback "$PREV" old
check_reads
expect_post /setup/options '{"setupToken":"wrong-token"}' 429 '"error":"locked"'
# It boots, and its tool list is exactly its own baseline: all $BASELINE_TOOL_COUNT tools, the hidden one listed again, the rename gone and
# the preset gone. This is the DECLARED loosening of a rollback (plan section 6): S2 keeps the stored section and ignores it.
mcp_list
[ "$BODY" = "$TOOLS_BASE" ] || fail "$PREVIOUS_LABEL's tool list after the rollback differs from its baseline: $(printf '%s' "$BODY" | cut -c1-300)"
[ "$(tool_count "$BODY")" = "$BASELINE_TOOL_COUNT" ] || fail "$PREVIOUS_LABEL lists $(tool_count "$BODY") tools after the rollback, expected $BASELINE_TOOL_COUNT"
case " $(tool_names "$BODY") " in *" $TOOL_HIDDEN "*) ;; *) fail "$PREVIOUS_LABEL does not list $TOOL_HIDDEN after the rollback (the declared loosening)" ;; esac
case " $(tool_names "$BODY") " in *" $TOOL_PRESET "* | *" $TOOL_RENAMED_TO "*) fail "$PREVIOUS_LABEL lists $TOOL_PRESET or $TOOL_RENAMED_TO after the rollback" ;; esac
mcp_accounts
[ "$(norm_envelope "$BODY")" = "$(norm_envelope "$ACCTS_BASE")" ] || fail "$PREVIOUS_LABEL's account list after the rollback differs from its baseline: $(printf '%s' "$BODY" | cut -c1-400)"
# ...the settings revision $CURRENT_LABEL wrote still reads through $PREVIOUS_LABEL's own methods (nothing stored is deleted by a rollback)...
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 1 "$PREVIOUS_LABEL does not read the settings revision after the rollback"
case "$(jget "$BODY" settings.doc)" in *"\"$TOOL_PRESET\""*) ;; *) fail "$PREVIOUS_LABEL reads another settings document after the rollback: $(jget "$BODY" settings.doc)" ;; esac
expect_jget secrets '[]' "$PREVIOUS_LABEL reads a sealed secret after the rollback"
# ...and its own quota still counts: a second use of the bare daily key makes 2.
quota_consume "$DRAFTS_KEY" 1 100
expect_jget used 2 "$PREVIOUS_LABEL's $DRAFTS_KEY counter after the rollback"
stop_worker
DRAFTS_USED=2
# The web row is byte-identical (WEB_ROW, checked by check_store): the previous code neither read, changed nor deleted it.
check_store
say "step $STEP: OK (opened; its tool list is the $PREVIOUS_LABEL baseline exactly, $BASELINE_TOOL_COUNT tools, with $TOOL_HIDDEN listed again and $TOOL_PRESET gone (the declared loosening); the account list equals the baseline; the settings revision with the tools section is intact and read through $PREVIOUS_LABEL's own methods; the $WEB_QUOTA_KEY row is byte-identical in the file; its own $DRAFTS_KEY quota counts on (2); no schema definition changed, every column of the control row unchanged, $WRITTEN_TEXT kept)"

# --- 5/5: roll forward again -------------------------------------------------------------------------------------------
STEP="5/5 ($CURRENT_LABEL reopens the store: roll forward again)"
start_worker current-again "$CURRENT_TREE" new
check_reads
mcp_list
[ "$BODY" = "$TOOLS_S3" ] || fail "$CURRENT_LABEL's customised tool list differs after the roll-forward: $(printf '%s' "$BODY" | cut -c1-300)"
mcp_accounts
case "$BODY" in *icloud*) ;; *) fail "$CURRENT_LABEL no longer lists the iCloud account after the roll-forward: $(printf '%s' "$BODY" | cut -c1-300)" ;; esac
rpc /__rehearsal/rows '{}'
expect_jget settings.rev 1 "$CURRENT_LABEL does not read the settings revision after the roll-forward"
# Both counters continue from where the rollback left them: the web counter 3 -> 4, the bare daily key 2 -> 3.
quota_consume "$WEB_QUOTA_KEY" 1 1000
expect_jget used 4 "$CURRENT_LABEL's $WEB_QUOTA_KEY counter after the roll-forward"
quota_consume "$DRAFTS_KEY" 1 100
expect_jget used 3 "$CURRENT_LABEL's $DRAFTS_KEY counter after the roll-forward"
stop_worker
WEB_ROW="$(sql "$WEB_ROW_Q")"
case "$WEB_ROW" in '[{"key":"'"$WEB_QUOTA_KEY"'","win":"utc-day","win_id":'*',"used":4,"expires_at":'*'}]') ;; *) fail "the stored $WEB_QUOTA_KEY row after the roll-forward is not the expected one: $WEB_ROW" ;; esac
DRAFTS_USED=3
check_store
say "step $STEP: OK (the customised list returns, byte-equal to step 3's; the settings revision reads back; both counters continue ($WEB_QUOTA_KEY 4, $DRAFTS_KEY 3); nothing re-ran, nothing lost: the whole control row is still the snapshot)"

STEP="end"
if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then fail "wrangler created $ROOT/.wrangler"; fi
say "OK — $PREVIOUS_LABEL -> $CURRENT_LABEL -> $PREVIOUS_LABEL -> $CURRENT_LABEL on one persisted store ($PREVIOUS_REF -> $CURRENT_TREE)"
