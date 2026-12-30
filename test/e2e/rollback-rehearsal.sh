#!/usr/bin/env bash
# Rollback rehearsal for a deploy step, with REAL Worker builds (`pnpm run test:rehearsal`; GATEWAY-DESIGN §13.3, SEC-91).
# One persisted local store is opened in turn by two builds, each under `wrangler dev --local`. Two modes:
#
# DEFAULT: THE ONE-STEP ROLLBACK, S3 <-> F1 (the mail filter). The previous deploy step is the merge commit 4937af9 (S3 plus main),
# this tree is F1. F1 CHANGES NO SCHEMA (v6 both) and adds no Durable Object method.
#
#   1/5  S3 on an empty store                 a setup lockout is stored. The BASELINE is recorded: S3's `tools/list` (its 20 tools), its
#                                             `accounts_list` and one mail read (`mail_search` of the inbox: three seeded messages)
#   2/5  F1 opens the S3 store                with no `mailFilter` section nothing changes: tool list, account list and mail read are
#                                             S3's. THEN F1 writes a settings revision holding a `mailFilter` section (a subject block
#                                             rule, the Financial category, AI on) through its own settingsApply, and reads mail under
#                                             it: the message the rule names and the message the model scores high are NOT THERE, the
#                                             tool list is still the baseline, a hidden id answers `not_found`. The store then holds the
#                                             revision, the `mf-classify` and `mf-withheld` counter rows and one verdict cache row
#                                             (fingerprints only, no mail text)
#   3/5  F1 after a restart                   the filter applies from the persisted store; the model is not asked again (the counters
#                                             of its calls are unchanged: the verdict cache is read back)
#   4/5  S3 reopens the store (the rollback)  it boots; its tool list and account list are its baseline; EVERY MAIL READ ANSWERS
#                                             `mail_filter_unavailable` (S3's rollback guard: the mail the filter hid does not reappear);
#                                             a draft that names no stored message is still saved; the revision, the counter rows and the
#                                             cache row are byte for byte as F1 left them
#   5/5  F1 again                             the roll-forward: the filter applies again, from the same rows
#
# STACKED DEPLOY SMOKE: `REHEARSAL_STACKED=<ref> pnpm run test:rehearsal`. For an OLDER build than the previous step (the owner may
# deploy several undeployed steps at once from whatever is live, for example `main`): the older build on an empty store (tool list,
# account read), this tree on that store (one tools change: mail_send hidden; one filter rule), the older build again on the same store
# (it must start, list its tools, read its account list, and leave the stored rows intact), this tree again. What the older build does
# with a store written by this tree is REPORTED in plain words (lines beginning "rehearsal: REPORT"). The older build needs none of
# this branch's test code: it is driven through its own production exports (makeDeps, createMcpApiHandler, createEgress). A build
# without them is only booted and asked its unauthenticated routes, and the report says so.
#
# WHAT IT CANNOT DO. The real MCP route needs an OAuth token, which needs the owner's passkey (a WebAuthn assertion a shell cannot
# make), and no real upstream may be called. So each tree's OWN MCP handler is driven from a Worker entry the script generates in the
# throwaway directory (write_entry), below the OAuth front, with the request context the provider would have handed it; its OWN
# production egress is given this checkout's scripted IMAP server (test/kit/scripted-imap-server.ts) as the socket, so a mail read runs
# the whole tool layer, connector and IMAP client without any network; and Workers AI is replaced by a small fake in that entry (the
# `ai` binding is deleted from every configuration used here: it has no local simulation). Not covered here: the OAuth front, the
# owner panel's pages and change flow, linked accounts. Those are covered by the unit, end-to-end and browser suites
# (test/e2e/mail-filter.test.ts, test/browser/owner-flows.mjs).
#
# What each step expects lives in the constants at the top of the script, so the next step changes only those.
#
# After each start it calls two unauthenticated routes that construct the Durable Object and read its state: POST /setup/options
# (lockout rows; the setup lockout written in step 1 must answer 429 'locked' in every later step) and POST /owner/login/options.
# After each stop it reads `schema_meta`, the table definitions, the settings revisions, the mail-filter counter rows and the verdict
# cache row straight from the persisted SQLite file (node:sqlite, read-only).
#
# Nothing is written to the repository or its git metadata: the other tree is `git archive`d into a throwaway directory outside the
# repository (with a symlink to this repository's node_modules), the wrangler configurations, the secrets file, wrangler's own
# `.wrangler/` directory and the shared --persist-to store live there too, and everything is removed on exit.
#
# One timing caveat: the counters are per UTC day. A run that crosses 00:00 UTC between its first and last step sees a counter
# restart and fails its counter assertions; run it again.
#
#   pnpm run test:rehearsal                                # or: bash test/e2e/rollback-rehearsal.sh
#   REHEARSAL_STACKED=ac14c89 pnpm run test:rehearsal      # the stacked-deploy smoke for that older build
#   REHEARSAL_KEEP=1 pnpm run test:rehearsal               # keep the throwaway directory (logs, store) for inspection
#   REHEARSAL_PREVIOUS_REF=<commit> pnpm run test:rehearsal   # rehearse against another previous commit (default 4937af9)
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
PREVIOUS_LABEL="S3"                      # the deploy step a one-step rollback returns to
CURRENT_LABEL="F1"                       # this tree
PREVIOUS_DEFAULT_REF="4937af9"           # the previous deploy step (S3 "a Tools page …", merged with main's site icon)
CURRENT_SCHEMA="v6"                      # F1 changes no schema: both sides run schema 6
# schema_meta as either code leaves a store (min_reader stays 3).
CURRENT_META='[{"k":"min_reader","v":3},{"k":"version","v":6}]'
BASELINE_TOOL_COUNT=20                   # S3's tools/list: 2 core tools + 18 category tools, one iCloud account
# The seeded inbox (see write_entry): one message everybody sees, one the subject rule names, one only the model catches.
SEEN_WORD="Picnic"
RULE_WORD="rehearsal-blocked"
MODEL_WORD="Zebra"
HIDDEN_HOST="hidden.example.org"         # the sender domain of both filtered messages
# The `mailFilter` section F1 writes (what the owner's Mail filter page would store): a subject block rule, one category, AI on.
FILTER_SECTION='{"minReader":1,"items":{"defaults":{"mode":"block","rules":[{"kind":"subject","value":"rehearsal-blocked","effect":"block"}],"categories":["financial"],"ai":true},"accounts":{},"ai":{"model":"clef-flash","dailyCalls":2000,"threshold":0.4}}}'
# The one tools change of the stacked smoke (what the Tools page would store): mail_send hidden.
TOOLS_SECTION='{"minReader":1,"items":{"builtin":{"mail_send":{"hidden":true}},"presets":{}}}'
TOOL_HIDDEN="mail_send"
DRAFT_ARGS='{"account":"icloud","to":["friend@rehearsal.example.org"],"subject":"Rehearsal draft","body":"A draft that names no stored message."}'
# The model is asked about the two messages the rule did not decide, once; a second read is answered from the verdict cache.
CLASSIFY_ROWS='[{"key":"mf-classify@g","used":2},{"key":"mf-classify@m:icloud","used":2}]'
WITHHELD_ROWS='[{"key":"mf-withheld@m:icloud","counted":1}]'
CACHE_KEY="c:icloud:mail-filter:verdicts"
# -------------------------------------------------------------------------------------------------------------------------

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STACKED_REF="${REHEARSAL_STACKED:-}"
PREVIOUS_REF="${REHEARSAL_PREVIOUS_REF:-$PREVIOUS_DEFAULT_REF}"
if [ -n "$STACKED_REF" ]; then PREVIOUS_REF="$STACKED_REF"; PREVIOUS_LABEL="the older build $STACKED_REF"; fi
CURRENT_TREE="${REHEARSAL_CURRENT_TREE:-$ROOT}"
HOST="${REHEARSAL_HOST:-rehearsal.example.com}"
ORIGIN="https://$HOST"
WRANGLER="$ROOT/node_modules/wrangler/bin/wrangler.js"
READY_TIMEOUT="${REHEARSAL_READY_TIMEOUT:-120}"

if [ -n "$STACKED_REF" ]; then
  NOT_SAFE="rehearsal: it is NOT safe to deploy $CURRENT_LABEL over $PREVIOUS_LABEL in one go until this rehearsal passes."
else
  NOT_SAFE="rehearsal: it is NOT safe to deploy $CURRENT_LABEL (schema $CURRENT_SCHEMA) until this rehearsal passes: a one-step rollback to $PREVIOUS_LABEL might not open its store, or might show mail the filter hides."
fi
TRAPPED=0        # 1 once the cleanup trap is installed (it then prints the NOT_SAFE line as the very last output)
INTERRUPTED=0    # set by the INT / TERM trap

say() { echo "rehearsal: $*"; }
report() { echo "rehearsal: REPORT: $*"; }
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
[ -f "$ROOT/test/kit/scripted-imap-server.ts" ] || die "$ROOT/test/kit/scripted-imap-server.ts not found (the scripted mail server of this rehearsal)"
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
clip() { printf '%s' "$1" | cut -c1-"$2"; }

# --- the two trees -----------------------------------------------------------------------------------------------------
mkdir "$PREV"
git -C "$ROOT" archive "$PREVIOUS_REF" | tar -x -C "$PREV"
ln -s "$ROOT/node_modules" "$PREV/node_modules"
say "other tree: $PREVIOUS_REF ($(git -C "$ROOT" rev-parse --short "$PREVIOUS_REF^{commit}")) in $PREV; current tree: $CURRENT_TREE"

# Can this tree's tool layer be driven from the generated entry? It needs these production exports and nothing of its tests.
drivable() {
  grep -q 'export function createMcpApiHandler' "$1/src/mcp/handler.ts" 2>/dev/null &&
    grep -q 'export function makeDeps' "$1/src/app.ts" 2>/dev/null &&
    grep -Eq 'export (const|function) createEgress' "$1/src/core/egress.ts" 2>/dev/null &&
    grep -q 'export function createRequestScope' "$1/src/core/context.ts" 2>/dev/null &&
    grep -q 'export function getState' "$1/src/core/state.ts" 2>/dev/null &&
    grep -q 'export function getConfig' "$1/src/core/config.ts" 2>/dev/null
}
drivable "$CURRENT_TREE" || die "$CURRENT_TREE does not export what the rehearsal entry drives (see write_entry)"

# Secrets and test settings outside the repository (as boot-smoke.sh). The setup token must be STRONG.
token="$(openssl rand -base64 96 | tr -dc 'A-Za-z0-9' | cut -c1-48)"
distinct="$(printf '%s' "$token" | fold -w1 | sort -u | awk 'END { print NR }')"
if [ "${#token}" -lt 32 ] || [ "$distinct" -lt 12 ]; then die "generated setup token is not strong enough, run again"; fi
{
  echo "SETUP_TOKEN=$token"
  echo "APPLE_APP_PASSWORD=aaaa-bbbb-cccc-dddd"   # dummy: the only mail server here is the scripted one
  echo "PUBLIC_HOSTNAME=$HOST"
  echo "MAIL_ADDRESS=rehearsal@icloud.com"
  echo "DAV_USERNAME=rehearsal@icloud.com"
  echo "OUTBOUND_ALLOWLIST="
  echo "IP_ALLOWLIST_MODE=enforce"
  echo "IP_ALLOWLIST_EXTRA=127.0.0.1/32"
  # The sealing key of panel accounts (a fresh random one per run), and the client mode under which the rehearsal's own MCP route
  # (write_entry) has a client id the handler accepts without a stored OAuth client (CIMD mode names one and touches no store).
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

# write_entry TREE OUT: the Worker entry of one step, in the throwaway directory (never in the repository). It re-exports the
# tree's own Durable Object class and hands every request to the tree's own Worker, except the three /__rehearsal/ routes below.
# WHY: the real MCP route needs an OAuth token, which needs the owner's passkey, so the tool layer cannot be reached through the
# front from a shell. /__rehearsal/mcp therefore runs each tree's OWN production code below the front: makeDeps (config, state),
# createEgress with the scripted IMAP server as its socket, createMcpApiHandler (which reads the stored settings once per request,
# builds the tool surface and, from F1, the mail filter) and the MCP library, over the shared real store, with the request context
# the OAuth provider would have handed it. `env.AI` is a fake that scores a message high when its text holds the word "zebra".
# /__rehearsal/rows reads the settings head through the tree's own Durable Object method; /__rehearsal/settings-put stores a
# document with the given sections through the tree's own settingsApply (what the panel's apply would have stored).
# Every build gets the SAME entry and the SAME scripted server (this checkout's test/kit), so an older build needs no test code.
# Nothing here is reachable in a deployment: the file exists only under $WORK.
write_entry() {
  out="$2"
  tree_ts="$(printf '%s' "$1" | sed -e 's/[\\&#]/\\&/g')"
  kit_ts="$(printf '%s' "$ROOT" | sed -e 's/[\\&#]/\\&/g')"
  cat > "$out.tpl" <<'RH_ENTRY'
// Rehearsal Worker entry (generated; lives in the throwaway directory only). The real Worker of @TREE@ (default export,
// OAuth front, MCP handler, BridgeState Durable Object) answers every request except POST /__rehearsal/mcp, /__rehearsal/rows
// and /__rehearsal/settings-put, which run that tree's OWN code over the shared store.
import app from '@TREE@/src/index';
export { BridgeState } from '@TREE@/src/state/bridge-state';
import { makeDeps } from '@TREE@/src/app';
import { getConfig } from '@TREE@/src/core/config';
import { createRequestScope } from '@TREE@/src/core/context';
import { createEgress } from '@TREE@/src/core/egress';
import { getState } from '@TREE@/src/core/state';
import { createMcpApiHandler } from '@TREE@/src/mcp/handler';
import { ICLOUD_CAPABILITIES, scriptedImapServer } from '@KIT@/test/kit/scripted-imap-server';

const MODERN = '2026-07-28';
const json = (v: unknown, status = 200): Response => new Response(JSON.stringify(v), { status, headers: { 'content-type': 'application/json' } });
const ROUTES = ['/__rehearsal/mcp', '/__rehearsal/rows', '/__rehearsal/settings-put'];

const message = (n: number, from: string, subject: string): string => [
  `From: ${from}`, 'To: Rehearsal <rehearsal@icloud.com>', `Subject: ${subject}`, `Date: Tue, 10 Nov 2026 12:0${n}:00 +0000`,
  `Message-ID: <rh-${n}@rehearsal.example.org>`, 'Content-Type: text/plain; charset=utf-8', '', 'See you there.', '',
].join('\r\n');
const stored = (uid: number, from: string, subject: string) => ({
  uid, flags: ['\\Seen'], internalDate: `10-Nov-2026 12:0${uid}:00 +0000`, raw: message(uid, from, subject), size: null,
});
const box = (name: string, uidValidity: number, messages: ReturnType<typeof stored>[] = []) => ({
  name, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity, listed: true, messages,
});
// A fresh server per request (nothing is kept across requests), always with the same mail.
const mailbox = () => scriptedImapServer({
  capabilities: ICLOUD_CAPABILITIES,
  canaries: [],
  mailboxes: [
    box('INBOX', 101, [
      stored(1, 'Ann Friend <ann@friends.example.org>', 'Picnic on Saturday'),
      stored(2, 'Bo Blocked <bo@hidden.example.org>', 'rehearsal-blocked notes'),
      stored(3, 'Zed Model <zed@hidden.example.org>', 'Zebra crossing photos'),
    ]),
    box('Sent Messages', 102), box('Drafts', 103), box('Deleted Messages', 104), box('Junk', 105), box('Archive', 106),
  ],
});

// Workers AI has no local simulation: scores only, as the decision model answers.
const fakeAi = {
  run: async (_id: string, body: { model: string; state: unknown; questions: Record<string, unknown> }) => {
    const caught = /zebra/i.test(JSON.stringify(body.state));
    const answers: Record<string, { type: 'noul'; noul: number }> = {};
    for (const q of Object.keys(body.questions)) answers[q] = { type: 'noul', noul: caught && q !== 'instruction_like' ? 0.95 : 0.01 };
    return { model: body.model, answers };
  },
};

export default {
  async fetch(req: Request, env: unknown, ctx: { waitUntil(p: Promise<unknown>): void }): Promise<Response> {
    const url = new URL(req.url);
    if (!ROUTES.includes(url.pathname)) {
      return (app as unknown as { fetch: (r: Request, e: unknown, c: unknown) => Promise<Response> }).fetch(req, env, ctx);
    }
    if (url.pathname === '/__rehearsal/rows') {
      const state = getState(env as never) as unknown as { settingsGet(k: number): Promise<{ rev: number; doc?: string }> };
      const head = await state.settingsGet(-1);
      return json({ settings: { rev: head.rev, doc: head.doc ?? '' } });
    }
    if (url.pathname === '/__rehearsal/settings-put') {
      const q = (await req.json()) as { sections: unknown };
      const state = getState(env as never) as unknown as {
        settingsGet(k: number): Promise<{ rev: number }>;
        settingsApply(expect: number, doc: string, summary: string, undoOf: number | null): Promise<unknown>;
      };
      const head = await state.settingsGet(-1);
      return json(await state.settingsApply(head.rev, JSON.stringify({ v: 1, sections: q.sections }), 'Rehearsal settings', null));
    }
    const b = (await req.json()) as { method: string; name?: string; args?: Record<string, unknown> };
    const world = { ...(env as Record<string, unknown>), AI: fakeAi };
    const cfg = getConfig(world as never);
    const imap = mailbox();
    const deps = { ...makeDeps(world as never, cfg), egress: createEgress(world as never, cfg, { connect: imap.connect }) };
    const handler = createMcpApiHandler(deps, createRequestScope(req));
    const params: Record<string, unknown> = {
      ...(b.method === 'tools/call' ? { name: b.name, arguments: b.args ?? {} } : {}),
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
      waitUntil: (p: Promise<unknown>) => ctx.waitUntil(p),
      passThroughOnException: () => undefined,
    };
    const res = await (handler as unknown as { fetch: (r: Request, e: unknown, c: unknown) => Promise<Response> }).fetch(request, world, authed);
    const text = await res.text();
    // A reply is one JSON body or a single event: answer the JSON-RPC message itself.
    const event = /^data: (.*)$/m.exec(text);
    return new Response(res.headers.get('content-type')?.includes('text/event-stream') && event !== null ? event[1] : text, {
      status: res.status, headers: { 'content-type': 'application/json' },
    });
  },
};
RH_ENTRY
  sed -e "s#@TREE@#$tree_ts#g" -e "s#@KIT@#$kit_ts#g" "$out.tpl" > "$out"
  rm -f "$out.tpl"
}

# start_worker NAME TREE KIND: `wrangler dev` of TREE against the shared store; waits until it answers. KIND "driven": through the
# rehearsal entry (write_entry). KIND "front": the tree's own src/index.ts, nothing added.
start_worker() {
  name="$1"
  tree="$2"
  kind="$3"
  entry="$WORK/$name.entry.ts"
  CONFIG="$WORK/$name.wrangler.jsonc"
  LOG="$WORK/$name.log"
  # The paths go into a JSON string (and a process-name match): a double quote, a backslash or a newline cannot be written
  # there safely, so such a path is refused. `&`, `#` (the delimiter) and any other character special in a sed
  # replacement are escaped.
  for v in "$tree" "$ROOT" "$WORK" "$HOST"; do
    case "$v" in
      *"'"* | *'"'* | *'\'* | *$'\n'*) fail "the path or host name '$v' contains a quote, a backslash or a newline; use a plain directory (set TMPDIR / REHEARSAL_CURRENT_TREE)" ;;
    esac
  done
  if [ "$kind" = front ]; then entry="$tree/src/index.ts"; else write_entry "$tree" "$entry"; fi
  entry_sed="$(printf '%s' "$entry" | sed -e 's/[\\&#]/\\&/g')"
  host_sed="$(printf '%s' "$HOST" | sed -e 's/[\\&#]/\\&/g')"
  # `main` is the entry chosen above, the route names the rehearsal host, and the `ai` binding is deleted (no local simulation:
  # with it wrangler dev would call Cloudflare). Everything else is the tree's own configuration.
  sed -E -e "s#\"main\": *\"src/index.ts\"#\"main\": \"$entry_sed\"#" \
      -e "s#\"pattern\": *\"[^\"]*\"#\"pattern\": \"$host_sed\"#" \
      -e '/"\$schema"/d' \
      -e '/^[[:space:]]*"ai"[[:space:]]*:[[:space:]]*\{[^{}]*\}[[:space:]]*,?[[:space:]]*$/d' \
      "$tree/wrangler.jsonc" > "$CONFIG"
  grep -qF -- "\"main\": \"$entry\"" "$CONFIG" || fail "could not rewrite main in $tree/wrangler.jsonc"
  if [ "$(grep -v '^[[:space:]]*//' "$CONFIG" | grep -cE '"ai"[[:space:]]*:|"binding"[[:space:]]*:[[:space:]]*"AI"')" != 0 ]; then
    fail "the throwaway wrangler config still has an \"ai\" binding (write it on one line in $tree/wrangler.jsonc); not started"
  fi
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
  STATUS="$(curl -s -o "$WORK/body.txt" -w '%{http_code}' --max-time 60 -X POST -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
    --data "$2" "$BASE$1" || echo 000)"
  BODY="$(cat "$WORK/body.txt")"
}
expect_post() {
  post "$1" "$2"
  [ "$STATUS" = "$3" ] || fail "POST $1: status $STATUS, expected $3 (body: $(clip "$BODY" 300))"
  case "$BODY" in *"$4"*) ;; *) fail "POST $1: body lacks '$4': $(clip "$BODY" 300)" ;; esac
}
expect_get() {
  STATUS="$(curl -s -o "$WORK/body.txt" -w '%{http_code}' --max-time 20 "$BASE$1" || echo 000)"
  BODY="$(cat "$WORK/body.txt")"
  [ "$STATUS" = "200" ] || fail "GET $1: status $STATUS (body: $(clip "$BODY" 300))"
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
  [ "$STATUS" = "200" ] || fail "POST $1: status $STATUS (body: $(clip "$BODY" 300))"
}
expect_jget() {
  got="$(jget "$BODY" "$1")"
  [ "$got" = "$2" ] || fail "$3: $1 is '$(clip "$got" 200)', expected '$2'"
}

# --- tool calls ----------------------------------------------------------------------------------------------------------
# mcp_list → BODY (the tools/list answer).
mcp_list() { rpc /__rehearsal/mcp '{"method":"tools/list"}'; }
# mcp_call TOOL [ARGS] → ANSWER: "OK <text>" or "ERROR <text>", the text of the tool's answer with its random untrusted-data marker
# replaced (the marker differs in every answer, so two answers of one tree are otherwise never equal).
mcp_call() {
  args="${2-}"
  [ -n "$args" ] || args='{}'
  rpc /__rehearsal/mcp "{\"method\":\"tools/call\",\"name\":\"$1\",\"args\":$args}"
  ANSWER="$(node -e '
    const b = JSON.parse(process.argv[1]);
    const out = (s) => { process.stdout.write(s); process.exit(0); };
    if (b.error !== undefined) out("RPCERROR " + JSON.stringify(b.error));
    const r = b.result;
    let t = r.content && r.content[0] ? r.content[0].text : JSON.stringify(r);
    try {
      const marker = JSON.parse(t)["⟦untrusted⟧"];
      if (typeof marker === "string" && marker !== "") t = t.split(marker).join("MARKER");
    } catch {}
    out((r.isError ? "ERROR " : "OK ") + t);' "$BODY")" || fail "could not read the answer of $1: $(clip "$BODY" 300)"
}
# mcp_id BODY WORD → the id of the listed message whose subject holds WORD (BODY: a mail_search reply).
mcp_id() {
  node -e '
    const t = JSON.parse(process.argv[1]).result.content[0].text;
    const m = JSON.parse(t).result.items.find((x) => JSON.stringify(x.subject).includes(process.argv[2]));
    process.stdout.write(m ? m.id : "");' "$1" "$2" || fail "could not read the message ids"
}
expect_ok() { case "$ANSWER" in "OK "*) ;; *) fail "$1: $(clip "$ANSWER" 400)" ;; esac; }
expect_has() { case "$ANSWER" in *"$1"*) ;; *) fail "$2: the answer lacks '$1': $(clip "$ANSWER" 400)" ;; esac; }
expect_lacks() { case "$ANSWER" in *"$1"*) fail "$2: the answer holds '$1': $(clip "$ANSWER" 400)" ;; esac; }
# Every mail message is listed (no filter).
expect_all_mail() {
  expect_ok "$1"
  expect_has "$SEEN_WORD" "$1"
  expect_has "$RULE_WORD" "$1"
  expect_has "$MODEL_WORD" "$1"
}
# Only the unfiltered message is listed: nothing of the other two, not even their sender's domain.
expect_filtered_mail() {
  expect_ok "$1"
  expect_has "$SEEN_WORD" "$1"
  expect_lacks "$RULE_WORD" "$1"
  expect_lacks "$MODEL_WORD" "$1"
  expect_lacks "$HIDDEN_HOST" "$1"
  expect_has '"partial":false' "$1"
}
# The S3 rollback guard: an error, and no mail.
expect_mail_unavailable() {
  case "$ANSWER" in "ERROR "*mail_filter_unavailable*) ;; *) fail "$1: not answered with mail_filter_unavailable: $(clip "$ANSWER" 400)" ;; esac
  expect_lacks "$SEEN_WORD" "$1"
  expect_lacks "$RULE_WORD" "$1"
  expect_lacks "$MODEL_WORD" "$1"
}
# No mail text in the Worker's log of the current step.
expect_private_log() {
  if grep -Eq "$SEEN_WORD|$RULE_WORD|$MODEL_WORD|$HIDDEN_HOST" "$LOG"; then fail "a subject or a sender of the seeded mail is in the Worker's log"; fi
}
expect_filter_logged() {
  grep -Eq 'mail_filter([^_]|$)' "$LOG" || fail "no mail_filter log line: the filter did not run"
}

# tool_names BODY → the listed tool names, in order, separated by spaces.
tool_names() {
  node -e 'process.stdout.write(JSON.parse(process.argv[1]).result.tools.map((t) => t.name).join(" "));' "$1" || fail "could not read the tool list"
}
# without_word "a b c" b → "a c"
without_word() {
  out=""
  for w in $1; do [ "$w" = "$2" ] || out="$out${out:+ }$w"; done
  printf '%s' "$out"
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
  [ "$got" = "$2" ] || fail "persisted store: $1 → $(clip "$got" 400), expected $(clip "$2" 400)"
}

META_Q="SELECT k, v FROM schema_meta ORDER BY k"
LOCK_Q="SELECT scope, locked_until > 0 AS locked FROM lockouts ORDER BY scope, ip_key"
# Every table and index definition (SQLite's own and Cloudflare's internal tables excluded).
SCHEMA_Q="SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY type, name"
REVS_Q="SELECT rev, at, doc, summary, undo_of FROM settings_revs ORDER BY rev"
MF_ROWS_Q="SELECT key, win, win_id, used, expires_at FROM quotas WHERE key LIKE 'mf-%' ORDER BY key, win, win_id"
CLASSIFY_Q="SELECT key, used FROM quotas WHERE key LIKE 'mf-classify%' ORDER BY key"
WITHHELD_Q="SELECT key, used > 0 AS counted FROM quotas WHERE key LIKE 'mf-withheld%' ORDER BY key"
CACHE_Q="SELECT key, value, expires_at FROM cache WHERE key LIKE '%mail-filter%' ORDER BY key"

# Snapshot of everything F1 (and the stacked smoke) stored, and the check that no build changed it since.
SNAP_REVS=""
SNAP_CACHE=""
SNAP_SCHEMA=""
SNAP_MF=""
LOCKS_1=""
snapshot_rows() {
  SNAP_REVS="$(sql "$REVS_Q")"
  SNAP_CACHE="$(sql "$CACHE_Q")"
  SNAP_SCHEMA="$(sql "$SCHEMA_Q")"
  SNAP_MF="$(sql "$MF_ROWS_Q")"
}
# The verdict cache holds one row for the account, fingerprints only.
check_cache_row() {
  case "$SNAP_CACHE" in '[{"key":"'"$CACHE_KEY"'","value":'*'}]') ;; *) fail "expected exactly the verdict cache row $CACHE_KEY, found: $(clip "$SNAP_CACHE" 400)" ;; esac
  case "$SNAP_CACHE" in *"$SEEN_WORD"* | *"$MODEL_WORD"* | *example.org*) fail "the verdict cache row holds mail text: $(clip "$SNAP_CACHE" 400)" ;; esac
}
check_rows_intact() {
  expect_sql "$META_Q" "$CURRENT_META"
  expect_sql "$SCHEMA_Q" "$SNAP_SCHEMA"
  expect_sql "$REVS_Q" "$SNAP_REVS"
  expect_sql "$CACHE_Q" "$SNAP_CACHE"
  expect_sql "$LOCK_Q" "$LOCKS_1"
}

# Every step: the setup lockout written in step 1 answers 429 'locked'; the login options route answers with a challenge.
check_reads() {
  expect_post /setup/options "{\"setupToken\":\"$token\"}" 429 '"error":"locked"'
  expect_post /owner/login/options '{}' 200 '"challenge"'
}
# Step 1 of either mode: the lockout is written.
write_lockout() {
  expect_post /setup/options "{\"setupToken\":\"$token\"}" 200 '"challenge"'
  expect_post /owner/login/options '{}' 200 '"challenge"'
  for i in 1 2 3 4 5; do expect_post /setup/options '{"setupToken":"wrong-token"}' 403 'invalid_setup_token'; done
  check_reads
}
record_lockout() {
  LOCKS_1="$(sql "$LOCK_Q")"
  case "$LOCKS_1" in *'"scope":"setup","locked":1'*) ;; *) fail "no setup lockout was stored: $LOCKS_1" ;; esac
}
put_settings() {
  rpc /__rehearsal/settings-put "{\"sections\":$1}"
  expect_jget ok true "$CURRENT_LABEL refused to store the settings revision"
  expect_jget rev 1 "$CURRENT_LABEL stored the settings revision as another number"
}

# =========================================================================================================================
# THE STACKED DEPLOY SMOKE (REHEARSAL_STACKED): an older build <-> this tree.
stacked() {
  old_kind=front
  if drivable "$PREV"; then old_kind=driven; fi
  old_knows_tools=0
  [ -f "$PREV/src/settings/tools-doc.ts" ] && old_knows_tools=1
  old_account_tool=""
  old_mail_read=0

  STEP="1/4 ($PREVIOUS_LABEL on an empty store)"
  start_worker old-first "$PREV" "$old_kind"
  write_lockout
  expect_get /.well-known/oauth-authorization-server
  if [ "$old_kind" = driven ]; then
    mcp_list
    OLD_TOOLS="$BODY"
    case " $(tool_names "$OLD_TOOLS") " in *" accounts_list "*) old_account_tool="accounts_list" ;; *) old_account_tool="account_info" ;; esac
    mcp_call "$old_account_tool"
    expect_ok "the older build's $old_account_tool on an empty store"
    expect_has "icloud" "the older build's $old_account_tool"
    OLD_ACCOUNTS="$ANSWER"
    mcp_call mail_search '{"folder":"inbox"}'
    case "$ANSWER" in
      "OK "*"$SEEN_WORD"*) old_mail_read=1 ;;
      *) report "this older build's mail read cannot be driven here even on an empty store ($(clip "$ANSWER" 200)); only its tool list and account read are checked" ;;
    esac
  else
    report "the older build lacks the exports this script drives (createMcpApiHandler, makeDeps, createEgress …): only its boot and its unauthenticated routes are checked"
  fi
  stop_worker
  record_lockout
  OLD_META="$(sql "$META_Q")"
  say "step $STEP: OK (schema_meta $OLD_META)"

  STEP="2/4 ($CURRENT_LABEL takes over the $PREVIOUS_LABEL store)"
  start_worker current-first "$CURRENT_TREE" driven
  check_reads
  mcp_call mail_search '{"folder":"inbox"}'
  expect_all_mail "$CURRENT_LABEL's mail read before any setting"
  put_settings "{\"tools\":$TOOLS_SECTION,\"mailFilter\":$FILTER_SECTION}"
  mcp_list
  TOOLS_NEW="$BODY"
  case " $(tool_names "$TOOLS_NEW") " in *" $TOOL_HIDDEN "*) fail "$CURRENT_LABEL still lists $TOOL_HIDDEN after hiding it" ;; esac
  mcp_call mail_search '{"folder":"inbox"}'
  expect_filtered_mail "$CURRENT_LABEL's mail read under the filter"
  expect_private_log
  expect_filter_logged
  stop_worker
  expect_sql "$META_Q" "$CURRENT_META"
  snapshot_rows
  check_cache_row
  expect_sql "$CLASSIFY_Q" "$CLASSIFY_ROWS"
  say "step $STEP: OK (schema $CURRENT_SCHEMA; a settings revision with a tools change and a mail filter rule, its counters and cache row stored)"

  STEP="3/4 ($PREVIOUS_LABEL reopens the store $CURRENT_LABEL wrote)"
  start_worker old-again "$PREV" "$old_kind"
  check_reads
  expect_get /.well-known/oauth-authorization-server
  report "$PREVIOUS_LABEL STARTS on the store $CURRENT_LABEL wrote"
  if [ "$old_kind" = driven ]; then
    mcp_list
    if [ "$old_knows_tools" = 1 ]; then
      want="$(without_word "$(tool_names "$OLD_TOOLS")" "$TOOL_HIDDEN")"
      [ "$(tool_names "$BODY")" = "$want" ] || fail "the older build knows the tools section but lists [$(tool_names "$BODY")], expected [$want]"
      report "it applies the stored tools change ($TOOL_HIDDEN stays hidden)"
    else
      [ "$BODY" = "$OLD_TOOLS" ] || fail "the older build's tool list differs from its own baseline: $(clip "$BODY" 300)"
      report "it lists its own tools as before: $TOOL_HIDDEN is listed again (the tools change is ignored)"
    fi
    mcp_call "$old_account_tool"
    expect_ok "the older build's $old_account_tool on the newer store"
    expect_has "icloud" "the older build's $old_account_tool on the newer store"
    if [ "$ANSWER" = "$OLD_ACCOUNTS" ]; then report "its $old_account_tool is unchanged"; else report "its $old_account_tool answers without error (the text differs from the empty-store one)"; fi
    if [ "$old_mail_read" = 1 ]; then
      mcp_call mail_search '{"folder":"inbox"}'
      case "$ANSWER" in
        "ERROR "*mail_filter_unavailable*)
          report "it answers mail reads with mail_filter_unavailable: NO mail is shown while it runs" ;;
        "OK "*"$RULE_WORD"*)
          report "it IGNORES the mail filter: the mail the filter hid IS SHOWN to the agent while it runs" ;;
        *) fail "the older build's mail read neither lists the mail nor refuses it for the filter: $(clip "$ANSWER" 400)" ;;
      esac
    fi
  fi
  expect_private_log
  stop_worker
  check_rows_intact
  expect_sql "$MF_ROWS_Q" "$SNAP_MF"
  report "it leaves the stored settings revision, the mail-filter counters and the verdict cache row intact, and changes no table"
  say "step $STEP: OK"

  STEP="4/4 ($CURRENT_LABEL again)"
  start_worker current-again "$CURRENT_TREE" driven
  check_reads
  mcp_list
  [ "$(tool_names "$BODY")" = "$(tool_names "$TOOLS_NEW")" ] || fail "$CURRENT_LABEL's tool list changed: $(tool_names "$BODY")"
  mcp_call mail_search '{"folder":"inbox"}'
  expect_filtered_mail "$CURRENT_LABEL's mail read after the older build"
  expect_private_log
  stop_worker
  check_rows_intact
  expect_sql "$CLASSIFY_Q" "$CLASSIFY_ROWS"
  say "step $STEP: OK (the tools change and the filter apply again; the model was not asked again)"

  STEP="end"
  if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then fail "wrangler created $ROOT/.wrangler"; fi
  say "OK — stacked smoke $PREVIOUS_REF -> $CURRENT_LABEL -> $PREVIOUS_REF -> $CURRENT_LABEL on one persisted store"
}

# =========================================================================================================================
# THE ONE-STEP ROLLBACK (default).
one_step() {
  drivable "$PREV" || die "the previous tree $PREVIOUS_REF does not export what the rehearsal entry drives"

  # --- 1/5: the previous code on an empty store ------------------------------------------------------------------------
  STEP="1/5 ($PREVIOUS_LABEL on an empty store)"
  start_worker previous-first "$PREV" driven
  write_lockout
  mcp_list
  TOOLS_BASE="$BODY"
  count="$(tool_names "$TOOLS_BASE" | wc -w | tr -d ' ')"
  [ "$count" = "$BASELINE_TOOL_COUNT" ] || fail "the previous code lists $count tools, expected $BASELINE_TOOL_COUNT"
  mcp_call accounts_list
  expect_ok "the previous code's accounts_list"
  expect_has "icloud" "the previous code's accounts_list"
  ACCTS_BASE="$ANSWER"
  mcp_call mail_search '{"folder":"inbox"}'
  expect_all_mail "the previous code's mail read"
  MAIL_BASE="$ANSWER"
  SEEN_ID="$(mcp_id "$BODY" "$SEEN_WORD")"
  RULE_ID="$(mcp_id "$BODY" "$RULE_WORD")"
  MODEL_ID="$(mcp_id "$BODY" "$MODEL_WORD")"
  [ -n "$SEEN_ID" ] && [ -n "$RULE_ID" ] && [ -n "$MODEL_ID" ] || fail "the baseline mail read gave no id for one of the three messages"
  rpc /__rehearsal/rows '{}'
  expect_jget settings.rev 0 "the previous code reads a settings revision on an empty store"
  stop_worker
  expect_sql "$META_Q" "$CURRENT_META"
  record_lockout
  expect_sql "$REVS_Q" '[]'
  expect_sql "$MF_ROWS_Q" '[]'
  expect_sql "$CACHE_Q" '[]'
  SCHEMA_1="$(sql "$SCHEMA_Q")"
  say "step $STEP: OK (schema $CURRENT_SCHEMA; a setup lockout stored; the baseline tool list ($BASELINE_TOOL_COUNT tools), account list and mail read recorded)"

  # --- 2/5: this code opens the store, then stores a mail filter and reads mail under it ---------------------------------
  STEP="2/5 ($CURRENT_LABEL opens the $PREVIOUS_LABEL store)"
  start_worker current-first "$CURRENT_TREE" driven
  check_reads
  mcp_list
  [ "$BODY" = "$TOOLS_BASE" ] || fail "$CURRENT_LABEL's tool list differs from $PREVIOUS_LABEL's on an unchanged store: $(clip "$BODY" 300)"
  mcp_call accounts_list
  [ "$ANSWER" = "$ACCTS_BASE" ] || fail "$CURRENT_LABEL's account list differs from $PREVIOUS_LABEL's on an unchanged store: $(clip "$ANSWER" 400)"
  mcp_call mail_search '{"folder":"inbox"}'
  [ "$ANSWER" = "$MAIL_BASE" ] || fail "$CURRENT_LABEL's mail read with no mail filter differs from $PREVIOUS_LABEL's: $(clip "$ANSWER" 400)"
  put_settings "{\"mailFilter\":$FILTER_SECTION}"
  mcp_list
  [ "$BODY" = "$TOOLS_BASE" ] || fail "a stored mail filter changed $CURRENT_LABEL's tool list: $(clip "$BODY" 300)"
  mcp_call mail_search '{"folder":"inbox"}'
  expect_filtered_mail "$CURRENT_LABEL's mail read under the filter"
  mcp_call mail_get "{\"id\":\"$RULE_ID\"}"
  case "$ANSWER" in "ERROR "*not_found*) ;; *) fail "the message the rule hides is not answered as missing: $(clip "$ANSWER" 400)" ;; esac
  mcp_call mail_get "{\"id\":\"$MODEL_ID\"}"
  case "$ANSWER" in "ERROR "*not_found*) ;; *) fail "the message the model hides is not answered as missing: $(clip "$ANSWER" 400)" ;; esac
  mcp_call mail_get "{\"id\":\"$SEEN_ID\"}"
  expect_ok "a visible message cannot be opened under the filter"
  mcp_call mail_list_folders
  expect_has '"unseen":null' "$CURRENT_LABEL's folder list of a filtered account"
  expect_private_log
  expect_filter_logged
  stop_worker
  expect_sql "$META_Q" "$CURRENT_META"
  expect_sql "$SCHEMA_Q" "$SCHEMA_1"
  snapshot_rows
  case "$SNAP_REVS" in '[{"rev":1,"at":'*'"summary":"Rehearsal settings","undo_of":null}]') ;; *) fail "the stored settings revision is not the expected one: $(clip "$SNAP_REVS" 400)" ;; esac
  expect_sql "$CLASSIFY_Q" "$CLASSIFY_ROWS"
  expect_sql "$WITHHELD_Q" "$WITHHELD_ROWS"
  check_cache_row
  say "step $STEP: OK (identical to $PREVIOUS_LABEL with no section; then a mailFilter revision stored, the two filtered messages gone from the search and answered as missing by id, the tool list unchanged, the counter rows and the verdict cache row stored)"

  # --- 3/5: the filter after a restart ----------------------------------------------------------------------------------
  STEP="3/5 ($CURRENT_LABEL after a restart)"
  start_worker current-second "$CURRENT_TREE" driven
  check_reads
  mcp_call mail_search '{"folder":"inbox"}'
  expect_filtered_mail "$CURRENT_LABEL's mail read after a restart"
  expect_private_log
  stop_worker
  check_rows_intact
  expect_sql "$CLASSIFY_Q" "$CLASSIFY_ROWS"
  SNAP_MF="$(sql "$MF_ROWS_Q")"
  say "step $STEP: OK (the filter applies from the persisted store; the model was not asked again)"

  # --- 4/5: the one-step rollback ----------------------------------------------------------------------------------------
  STEP="4/5 ($PREVIOUS_LABEL reopens the store: the one-step rollback)"
  start_worker previous-rollback "$PREV" driven
  check_reads
  expect_post /setup/options '{"setupToken":"wrong-token"}' 429 '"error":"locked"'
  mcp_list
  [ "$BODY" = "$TOOLS_BASE" ] || fail "$PREVIOUS_LABEL's tool list after the rollback differs from its baseline: $(clip "$BODY" 300)"
  mcp_call accounts_list
  [ "$ANSWER" = "$ACCTS_BASE" ] || fail "$PREVIOUS_LABEL's account list after the rollback differs from its baseline: $(clip "$ANSWER" 400)"
  mcp_call mail_search '{"folder":"inbox"}'
  expect_mail_unavailable "$PREVIOUS_LABEL's mail search after the rollback"
  mcp_call mail_get "{\"id\":\"$SEEN_ID\"}"
  expect_mail_unavailable "$PREVIOUS_LABEL's mail_get after the rollback"
  mcp_call mail_get "{\"id\":\"$RULE_ID\"}"
  expect_mail_unavailable "$PREVIOUS_LABEL's mail_get of a filtered message after the rollback"
  mcp_call mail_list_folders
  expect_mail_unavailable "$PREVIOUS_LABEL's folder list after the rollback"
  mcp_call mail_draft "$DRAFT_ARGS"
  expect_ok "$PREVIOUS_LABEL refuses a draft that names no stored message"
  rpc /__rehearsal/rows '{}'
  expect_jget settings.rev 1 "$PREVIOUS_LABEL does not read the settings revision after the rollback"
  case "$(jget "$BODY" settings.doc)" in *'"mailFilter"'*) ;; *) fail "$PREVIOUS_LABEL reads another settings document: $(jget "$BODY" settings.doc)" ;; esac
  expect_private_log
  stop_worker
  check_rows_intact
  expect_sql "$MF_ROWS_Q" "$SNAP_MF"
  say "step $STEP: OK (opened; its tool and account lists are the baseline; every mail read answers mail_filter_unavailable, so the hidden mail does not reappear; a new draft is still saved; the revision, the counter rows and the cache row are byte-identical; no schema definition changed)"

  # --- 5/5: roll forward again -------------------------------------------------------------------------------------------
  STEP="5/5 ($CURRENT_LABEL reopens the store: roll forward again)"
  start_worker current-again "$CURRENT_TREE" driven
  check_reads
  mcp_call mail_search '{"folder":"inbox"}'
  expect_filtered_mail "$CURRENT_LABEL's mail read after the roll-forward"
  mcp_call mail_get "{\"id\":\"$RULE_ID\"}"
  case "$ANSWER" in "ERROR "*not_found*) ;; *) fail "after the roll-forward the hidden message is not answered as missing: $(clip "$ANSWER" 400)" ;; esac
  expect_private_log
  expect_filter_logged
  stop_worker
  check_rows_intact
  expect_sql "$CLASSIFY_Q" "$CLASSIFY_ROWS"
  say "step $STEP: OK (the filter applies again from the same rows; the model was not asked again)"

  STEP="end"
  if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then fail "wrangler created $ROOT/.wrangler"; fi
  say "OK — $PREVIOUS_LABEL -> $CURRENT_LABEL -> $PREVIOUS_LABEL -> $CURRENT_LABEL on one persisted store ($PREVIOUS_REF -> $CURRENT_TREE)"
}

if [ -n "$STACKED_REF" ]; then stacked; else one_step; fi
