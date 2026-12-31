#!/usr/bin/env bash
# Rollback rehearsal for a deploy step, with REAL Worker builds (`pnpm run test:rehearsal`; GATEWAY-DESIGN §13.3, SEC-91).
# One persisted local store is opened in turn by two builds, each under `wrangler dev --local`.
#
# DEFAULT: THE ONE-STEP ROLLBACK, S4 <-> S5a (accounts at other providers). The previous deploy step is ecf4664 (S4, web tools),
# this tree is S5a. S5a CHANGES NO SCHEMA (v6 both) and adds no Durable Object method.
#
#   1/6  S4 on an empty store              a setup lockout is stored. S4's `tools/list` (20 tools), instructions, `accounts_list` and one
#                                          mail read (three seeded messages) are recorded. THEN S4 stores its own data: a settings
#                                          revision with two web tools and a mail filter, one web tool's SEALED KEY, one web call. Its
#                                          answers over that data are the BASELINE of the rollback
#   2/6  S5a opens S4's store              with nothing saved by S5a, tools, instructions, account list and mail read are S4's, byte for
#                                          byte, and no revision or secret row changes; the web tool is called with S4's key
#   3/6  S5a stores                        a `providers` section with one account at another provider (mail and calendar) and the iCloud
#                                          password of the panel, two sealed `acct:` passwords, a shared daily limit on drafts and a mail
#                                          filter entry for the account. It lists the account, reads its mail through the scripted server
#                                          (which accepts only the stored password; one message is hidden), saves a draft there (charging
#                                          the shared counter) and reads iCloud's mail with the panel's password
#   4/6  S4 reopens the store              (the rollback) tools, instructions, account list and mail read are exactly the baseline of 1/6;
#                                          the provider account is not offered and a call naming it is refused; iCloud works with the
#                                          deployment's secret; the panel's pages answer 200; the revision, the sealed values and the
#                                          counters are byte for byte as S5a left them
#   5/6  S4 edits                          its own planner and apply hide one tool: the `providers` section is kept byte for byte; an undo
#                                          that would remove it is judged widening; "forget unused secrets" deletes nothing
#   6/6  S5a again                         the roll-forward: the account is back, the same sealed password opens, the panel's iCloud
#                                          password applies again, the counters go on
#
# STACKED: `REHEARSAL_STACKED=40dfa6b pnpm run test:rehearsal`. The owner may deploy S5a straight onto F1 (the mail filter), and then
# ONE step back is F1: the same six steps with F1 in S4's place (F1 has no web tools, so its own data is the mail filter only, and
# S5a stores the web tool in step 3 as well).
#
# A still older build (no mail filter), for example `main`, gets the STACKED DEPLOY SMOKE: the older build on an empty store (tool
# list, account read), this tree on that store (one tools change: mail_send hidden; one filter rule), the older build again on the same
# store (it must start, list its tools, read its account list, and leave the stored rows intact), this tree again. What the older build
# does with a store written by this tree is REPORTED in plain words (lines beginning "rehearsal: REPORT"). The older build needs none
# of this branch's test code: it is driven through its own production exports (makeDeps, createMcpApiHandler, createEgress). A build
# without them is only booted and asked its unauthenticated routes, and the report says so.
#
# WHAT IT CANNOT DO. The real MCP route needs an OAuth token, which needs the owner's passkey (a WebAuthn assertion a shell cannot
# make), and no real upstream may be called. So each tree's OWN MCP handler is driven from a Worker entry the script generates in the
# throwaway directory (write_entry), below the OAuth front, with the request context the provider would have handed it; its OWN
# production egress is given this checkout's scripted IMAP server (test/kit/scripted-imap-server.ts) as the socket, so a mail read runs
# the whole tool layer, connector and IMAP client without any network; and Workers AI is replaced by a small fake in that entry (the
# `ai` binding is deleted from every configuration used here: it has no local simulation); the web service a web tool calls is a
# fake in the entry too. The owner panel is opened with a session the tree's own createOwnerSession mints (no passkey ceremony), its
# change is made with the tree's own planChange and applyChange (a narrowing one, which needs no passkey), and what needs the passkey
# (the web tool, the provider account and its passwords) is stored with the tree's own sealing functions and settingsApply. No SMTP
# and no DAV server is played: nothing is sent and no calendar is read. Not covered here: the OAuth front, the passkey ceremonies and
# the panel's forms, linked accounts. Those are covered by the unit, end-to-end and browser suites
# (test/e2e/provider-accounts.test.ts, test/e2e/web-tools.test.ts, test/e2e/mail-filter.test.ts, test/browser/owner-flows.mjs).
#
# What each step expects lives in the constants at the top of the script, so the next step changes only those.
#
# After each start it calls two unauthenticated routes that construct the Durable Object and read its state: POST /setup/options
# (lockout rows; the setup lockout written in step 1 must answer 429 'locked' in every later step) and POST /owner/login/options.
# After each stop it reads `schema_meta`, the table definitions, the settings revisions, the sealed secrets, the mail-filter, web,
# draft and sign-in counter rows, the web audit rows and the verdict cache row straight from the persisted SQLite file (node:sqlite,
# read-only).
#
# Nothing is written to the repository or its git metadata: the other tree is `git archive`d into a throwaway directory outside the
# repository (with a symlink to this repository's node_modules), the wrangler configurations, the secrets file, wrangler's own
# `.wrangler/` directory and the shared --persist-to store live there too, and everything is removed on exit.
#
# One timing caveat: the counters are per UTC day. A run that crosses 00:00 UTC between its first and last step sees a counter
# restart and fails its counter assertions; run it again.
#
#   pnpm run test:rehearsal                                # or: bash test/e2e/rollback-rehearsal.sh
#   REHEARSAL_STACKED=40dfa6b pnpm run test:rehearsal      # the same six steps against F1
#   REHEARSAL_KEEP=1 pnpm run test:rehearsal               # keep the throwaway directory (logs, store) for inspection
#   REHEARSAL_PREVIOUS_REF=<commit> pnpm run test:rehearsal   # rehearse against another previous commit (default ecf4664)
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
PREVIOUS_LABEL="S4"                      # the deploy step a one-step rollback returns to
CURRENT_LABEL="S5a"                      # this tree
PREVIOUS_DEFAULT_REF="ecf4664"           # the previous deploy step (S4, web tools)
CURRENT_SCHEMA="v6"                      # S5a changes no schema: both sides run schema 6
# schema_meta as either code leaves a store (min_reader stays 3).
CURRENT_META='[{"k":"min_reader","v":3},{"k":"version","v":6}]'
BASELINE_TOOL_COUNT=20                   # tools/list of S4 and F1 with no web tool: 2 core tools + 18 category tools
# The seeded inbox (see write_entry): one message everybody sees, one the subject rule names, one only the model catches.
SEEN_WORD="Picnic"
RULE_WORD="rehearsal-blocked"
MODEL_WORD="Zebra"
HIDDEN_HOST="hidden.example.org"         # the sender domain of both filtered messages
# The `mailFilter` section the previous step writes (what the owner's Mail filter page would store): a subject block rule, one category, AI on.
FILTER_SECTION='{"minReader":1,"items":{"defaults":{"mode":"block","rules":[{"kind":"subject","value":"rehearsal-blocked","effect":"block"}],"categories":["financial"],"ai":true},"accounts":{},"ai":{"model":"clef-flash","dailyCalls":2000,"threshold":0.4}}}'
# The one tools change of the stacked smoke (what the Tools page would store): mail_send hidden.
TOOLS_SECTION='{"minReader":1,"items":{"builtin":{"mail_send":{"hidden":true}},"presets":{}}}'
TOOL_HIDDEN="mail_send"
# The two web tools the previous step stores (names, ids, and what one call of the first passes). The host is never contacted: see write_entry.
WEB_ID="w_rehearsal1"
WEB_NAME="place_lookup"                  # GET, a bearer key, switched on: the one that is called
WEB_OTHER="note_post"                    # POST, no key, switched on: only listed
WEB_HOST="api.rehearsal.example.org"
WEB_ARG="Lisbonne7"                      # the argument value of the call; it must reach no log and no audit row
WEB_SECTION='{"minReader":1,"items":{"dailyCalls":1000,"tools":{"w_rehearsal1":{"name":"place_lookup","description":"Looks up one place in the rehearsal directory.","enabled":true,"effect":"read","method":"GET","host":"api.rehearsal.example.org","path":"/v1/places/{city}","query":[],"headers":[],"body":null,"args":[{"key":"city","description":"The city to look up.","required":true,"type":"text","maxLength":100,"format":"any"}],"auth":{"kind":"bearer"},"keyRef":null,"dailyLimit":100,"perMinute":10,"maxChars":20000},"w_rehearsal2":{"name":"note_post","description":"Saves one note in the rehearsal notebook.","enabled":true,"effect":"change","method":"POST","host":"api.rehearsal.example.org","path":"/v1/notes","query":[],"headers":[],"body":{"text":"{text}"},"args":[{"key":"text","description":"The note to save.","required":true,"type":"text","maxLength":100,"format":"any"}],"auth":{"kind":"none"},"keyRef":null,"dailyLimit":100,"perMinute":10,"maxChars":20000}}}}'
# The pages of the previous step's owner panel that must answer over a store this tree wrote.
PANEL_PATHS="/owner /owner/accounts /owner/activity /owner/security /owner/tools /owner/changes /owner/mail-filter /owner/apps /owner/policy"
# The model is asked about the two messages the rule did not decide, once; a second read is answered from the verdict cache.
CLASSIFY_ROWS='[{"key":"mf-classify@g","used":2},{"key":"mf-classify@m:icloud","used":2}]'
WITHHELD_ROWS='[{"key":"mf-withheld@m:icloud","counted":1}]'
CACHE_KEY="c:icloud:mail-filter:verdicts"
# S5a: the account at another provider (example names; its password and the panel's iCloud password are random per run).
PROVIDER_ID="rehearsal-mail"
PROVIDER_LABEL="Rehearsal Mail"
PROVIDER_HOST="mail.rehearsal.example.org"
PROVIDER_USER="rehearsal@mail.rehearsal.example.org"
PROVIDER_WORD="Ferry"                    # the subject of the provider message everybody sees
PROVIDER_HIDDEN="rehearsal-secret"       # the one the account's own filter entry names
PROVIDERS_SECTION='{"minReader":1,"items":{"accounts":{"rehearsal-mail":{"label":"Rehearsal Mail","kind":"standard","tag":"personal","address":"rehearsal@mail.rehearsal.example.org","aliases":[],"user":"rehearsal@mail.rehearsal.example.org","smtpUser":null,"enabled":true,"readOnly":false,"draftOnly":false,"mail":{"imapHost":"mail.rehearsal.example.org","smtpHost":"mail.rehearsal.example.org","smtpPort":465,"ops":{"read":true,"write":true,"send":true},"folders":{},"serverSavesSent":false},"calendar":{"root":"https://dav.rehearsal.example.org/","hosts":[],"ops":{"read":true,"write":true},"shared":[]},"contacts":null,"passwordRef":"acct:rehearsal-mail:000000000000"}},"icloudPassword":null}}'
# The shared daily limit (all accounts together), on drafts: a draft needs no submission server.
POLICY_SECTION='{"minReader":1,"items":{"outboundAllowlist":[],"dailyCaps":{"drafts":50},"writableSharedCalendars":[]}}'
# The same filter as before plus an entry of the provider account's own.
FILTER_WITH_PROVIDER='{"minReader":1,"items":{"defaults":{"mode":"block","rules":[{"kind":"subject","value":"rehearsal-blocked","effect":"block"}],"categories":["financial"],"ai":true},"accounts":{"rehearsal-mail":{"mode":"block","rules":[{"kind":"subject","value":"rehearsal-secret","effect":"block"}],"categories":[],"ai":false}},"ai":{"model":"clef-flash","dailyCalls":2000,"threshold":0.4}}}'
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
DEPLOY_PW="aaaa-bbbb-cccc-dddd"   # the deployment's iCloud password (a dummy: the only mail servers here are scripted)
token="$(openssl rand -base64 96 | tr -dc 'A-Za-z0-9' | cut -c1-48)"
distinct="$(printf '%s' "$token" | fold -w1 | sort -u | awk 'END { print NR }')"
if [ "${#token}" -lt 32 ] || [ "$distinct" -lt 12 ]; then die "generated setup token is not strong enough, run again"; fi
{
  echo "SETUP_TOKEN=$token"
  echo "APPLE_APP_PASSWORD=$DEPLOY_PW"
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
# The web tool's key: fresh per run, sealed into the store by step 2; the fake service of the entry answers 'matched' only to it.
WEB_KEY="rhkey-$(openssl rand -hex 16)"
# S5a: the passwords step 3 seals. Each scripted mail server accepts exactly one login, so a read proves which password was used.
PROVIDER_PW="rhpw-$(openssl rand -hex 12)"
PANEL_PW="rhpp-$(openssl rand -hex 12)"
ICLOUD_WITH=deployment            # which iCloud password the scripted server accepts in the next call (mcp_call)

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
# A tree with the settings store and the owner session (S2 on) also gets a second file (the `extra` routes): /__rehearsal/session
# (its createOwnerSession), /__rehearsal/edit (its loadSettings, planChange, applyChange), /__rehearsal/forget (its
# forgetUnusedSecrets), /__rehearsal/web-put (S4: its webKeyRefOf, sealWebToolKey, secretPut, then settingsApply) and, in a tree
# with accounts at other providers (S5a), /__rehearsal/provider-put (its providerOwner, accountPasswordRefOf, sealAccountPassword,
# secretPut and canonicalJson, then settingsApply over the stored sections).
# Every build gets the SAME entry and the SAME scripted server (this checkout's test/kit), so an older build needs no test code.
# Nothing here is reachable in a deployment: the file exists only under $WORK.
write_entry() {
  out="$2"
  tree_ts="$(printf '%s' "$1" | sed -e 's/[\\&#]/\\&/g')"
  kit_ts="$(printf '%s' "$ROOT" | sed -e 's/[\\&#]/\\&/g')"
  if [ -f "$1/src/settings/plan.ts" ] && grep -q 'export async function createOwnerSession' "$1/src/auth/session.ts" 2>/dev/null &&
      grep -q 'export async function forgetUnusedSecrets' "$1/src/settings/store.ts" 2>/dev/null; then
    {
      if [ -f "$1/src/settings/provider-doc.ts" ]; then
        cat <<'RH_PROVIDER'
import { ICLOUD_PANEL_LOGIN } from '@TREE@/src/core/provider-endpoints';
import { canonicalJson } from '@TREE@/src/settings/doc';
import { providerOwner } from '@TREE@/src/settings/provider-doc';
RH_PROVIDER
      fi
      cat <<'RH_EXTRA'
// The extra routes of one tree (generated; throwaway directory only).
import { makeDeps } from '@TREE@/src/app';
import { createOwnerSession } from '@TREE@/src/auth/session';
import { getConfig } from '@TREE@/src/core/config';
import * as secrets from '@TREE@/src/core/secrets';
import { planChange } from '@TREE@/src/settings/plan';
import { applyChange, forgetUnusedSecrets, loadSettings, undoPrior } from '@TREE@/src/settings/store';

const json = (v: unknown): Response => new Response(JSON.stringify(v), { headers: { 'content-type': 'application/json' } });

export async function extra(path: string, req: Request, env: unknown): Promise<Response | null> {
  if (!['/__rehearsal/session', '/__rehearsal/edit', '/__rehearsal/forget', '/__rehearsal/web-put', '/__rehearsal/provider-put'].includes(path)) return null;
  const cfg = getConfig(env as never);
  const deps = makeDeps(env as never, cfg) as any;
  if (path === '/__rehearsal/session') return json(await createOwnerSession(deps));
  if (path === '/__rehearsal/forget') return json(await forgetUnusedSecrets(deps));
  const q = (await req.json()) as any;
  if (path === '/__rehearsal/web-put') {
    const s = secrets as Record<string, any>;
    const tool = q.sections.web.items.tools[q.id];
    const owner = { id: q.id, host: tool.host };
    tool.keyRef = await s.webKeyRefOf(owner);
    await deps.state.secretPut(tool.keyRef, await s.sealWebToolKey(env, q.key, owner));
    const head = await deps.state.settingsGet(-1);
    return json(await deps.state.settingsApply(head.rev, JSON.stringify({ v: 1, sections: q.sections }), 'Rehearsal settings', null));
  }
  if (path === '/__rehearsal/provider-put') {
    const s = secrets as Record<string, any>;
    const head = await deps.state.settingsGet(-1);
    const sections = { ...JSON.parse(head.doc).sections, ...q.sections };
    const def = sections.providers.items.accounts[q.id];
    const owner = providerOwner(q.id, def);
    def.passwordRef = await s.accountPasswordRefOf(owner);
    await deps.state.secretPut(def.passwordRef, await s.sealAccountPassword(env, q.password, owner));
    const panel = await s.accountPasswordRefOf(ICLOUD_PANEL_LOGIN);
    sections.providers.items.icloudPassword = { ref: panel };
    await deps.state.secretPut(panel, await s.sealAccountPassword(env, q.panelPassword, ICLOUD_PANEL_LOGIN));
    // Against a previous step without web tools, the web tool and its key are stored by this step.
    if (q.web !== undefined && sections.web === undefined) {
      sections.web = q.web;
      const tool = sections.web.items.tools[q.webId];
      const of = { id: q.webId, host: tool.host };
      tool.keyRef = await s.webKeyRefOf(of);
      await deps.state.secretPut(tool.keyRef, await s.sealWebToolKey(env, q.webKey, of));
    }
    return json(await deps.state.settingsApply(head.rev, canonicalJson({ v: 1, sections } as never), 'Rehearsal settings', null));
  }
  const snap = await loadSettings(deps, 'rehearsal');
  const prior = q.edit.kind === 'undo' ? await undoPrior(deps, q.edit.rev) : undefined;
  const planned = await planChange(snap, q.edit, env as never, cfg, prior) as any;
  if (planned.refused !== undefined) return json({ refused: planned.refused });
  if (q.apply !== true) return json({ direction: planned.direction });
  // No step-up proof and no session: only a narrowing change gets through.
  return json({ direction: planned.direction, result: await applyChange(deps, planned, null, {} as never) });
}
RH_EXTRA
    } > "$out.tpl"
  else
    printf '%s\n' 'export async function extra(): Promise<Response | null> { return null; }' > "$out.tpl"
  fi
  sed -e "s#@TREE@#$tree_ts#g" "$out.tpl" > "${out%.ts}.extra.ts"
  extra_name="$(basename "${out%.ts}.extra")"
  cat > "$out.tpl" <<'RH_ENTRY'
// Rehearsal Worker entry (generated; lives in the throwaway directory only). The real Worker of @TREE@ (default export,
// OAuth front, MCP handler, BridgeState Durable Object) answers every request except the POST /__rehearsal/ routes, which run that
// tree's OWN code over the shared store.
import app from '@TREE@/src/index';
export { BridgeState } from '@TREE@/src/state/bridge-state';
import { makeDeps } from '@TREE@/src/app';
import { getConfig } from '@TREE@/src/core/config';
import { createRequestScope } from '@TREE@/src/core/context';
import { createEgress } from '@TREE@/src/core/egress';
import * as egressModule from '@TREE@/src/core/egress';
import { extra } from './@EXTRA@';
import { getState } from '@TREE@/src/core/state';
import { createMcpApiHandler } from '@TREE@/src/mcp/handler';
import { ICLOUD_CAPABILITIES, PROVIDER_CAPABILITIES, PROVIDER_GREETING, scriptedImapServer } from '@KIT@/test/kit/scripted-imap-server';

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
const box = (name: string, uidValidity: number, messages: ReturnType<typeof stored>[] = [], use: string[] = []) => ({
  name, delimiter: '/', attributes: ['\\HasNoChildren', ...use], uidValidity, listed: true, messages,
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
// The account at another provider (S5a): an ordinary provider's server with special-use folders.
const providerMailbox = () => {
  const server = scriptedImapServer({
    capabilities: PROVIDER_CAPABILITIES,
    canaries: [],
    mailboxes: [
      box('INBOX', 201, [
        stored(1, 'Cleo <cleo@friends.example.org>', 'Ferry timetable'),
        stored(2, 'Cleo <cleo@friends.example.org>', 'rehearsal-secret ledger'),
      ]),
      box('Sent', 202, [], ['\\Sent']), box('Drafts', 203, [], ['\\Drafts']), box('Trash', 204, [], ['\\Trash']),
      box('Junk', 205, [], ['\\Junk']), box('Archive', 206, [], ['\\Archive']),
    ],
  });
  server.setGreeting(PROVIDER_GREETING);
  return server;
};

// The service a web tool calls: a fake, so nothing leaves. It says whether the bearer key arrived, and echoes the header (which the
// web egress must scrub from the answer).
const fakeService = async (input: unknown, init?: RequestInit): Promise<Response> => {
  const sent = new Request(input as never, init);
  const auth = sent.headers.get('authorization');
  return json({ path: new URL(sent.url).pathname, auth: auth === 'Bearer @WEBKEY@' ? 'matched' : 'missing', echoed: auth });
};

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
    const more = await extra(url.pathname, req, env);
    if (more !== null) return more;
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
    const b = (await req.json()) as { method: string; name?: string; args?: Record<string, unknown>; icloud?: string };
    const world = { ...(env as Record<string, unknown>), AI: fakeAi };
    const cfg = getConfig(world as never);
    // Each mail server accepts one login only: iCloud's the deployment's password, or the panel's when the call says so.
    const connect = (address: { hostname: string }, options: unknown) => {
      const other = address.hostname === '@PHOST@';
      const server = other ? providerMailbox() : mailbox();
      if (other) server.acceptOnly('@PUSER@', '@PPW@');
      else server.acceptOnly('rehearsal@icloud.com', b.icloud === 'panel' ? '@PANELPW@' : '@DEPPW@');
      return (server.connect as any)(address, options);
    };
    const deps = { ...makeDeps(world as never, cfg), egress: createEgress(world as never, cfg, { connect: connect as never }) } as any;
    // A tree with web tools (S4 on): its own web egress over the fake service, never the real fetch.
    const createWeb = (egressModule as Record<string, any>)['createWebEgress'];
    if (typeof createWeb === 'function') deps.webEgress = createWeb(world, cfg, { fetch: fakeService });
    else delete deps.webEgress;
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
  sed -e "s#@TREE@#$tree_ts#g" -e "s#@KIT@#$kit_ts#g" -e "s#@EXTRA@#$extra_name#g" -e "s#@WEBKEY@#$WEB_KEY#g" \
    -e "s#@PHOST@#$PROVIDER_HOST#g" -e "s#@PUSER@#$PROVIDER_USER#g" -e "s#@PPW@#$PROVIDER_PW#g" \
    -e "s#@PANELPW@#$PANEL_PW#g" -e "s#@DEPPW@#$DEPLOY_PW#g" "$out.tpl" > "$out"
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
  # with it wrangler dev would call Cloudflare). The sign-in rate limit (30 a minute) is raised, because the panel pages of
  # step 4 pass it and rate limiting is not what is rehearsed. Everything else is the tree's own configuration.
  sed -E -e "s#\"main\": *\"src/index.ts\"#\"main\": \"$entry_sed\"#" \
      -e 's#("name": *"RL_AUTH".*"limit": *)[0-9]+#\1600#' \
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
  rpc /__rehearsal/mcp "{\"method\":\"tools/call\",\"name\":\"$1\",\"args\":$args,\"icloud\":\"$ICLOUD_WITH\"}"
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

# --- the web tools and the owner panel ------------------------------------------------------------------------------------
# instructions → INSTRUCTIONS (server/discover).
instructions() {
  rpc /__rehearsal/mcp '{"method":"server/discover"}'
  INSTRUCTIONS="$(jget "$BODY" result.instructions)"
  [ "$INSTRUCTIONS" != undefined ] && [ -n "$INSTRUCTIONS" ] || fail "no server instructions: $(clip "$BODY" 300)"
}
# listed_without BODY "names" → the listed tools as JSON, the named ones left out.
listed_without() {
  node -e '
    const drop = new Set(process.argv[2].split(" "));
    process.stdout.write(JSON.stringify(JSON.parse(process.argv[1]).result.tools.filter((t) => !drop.has(t.name))));' "$1" "$2" ||
    fail "could not read the tool list"
}
# The list is `$1` (a tools/list answer) plus the two web tools after it, sorted by name; every other entry is unchanged.
expect_web_listed() {
  mcp_list
  [ "$(tool_names "$BODY")" = "$(tool_names "$1") $WEB_OTHER $WEB_NAME" ] || fail "$2: the tools are [$(tool_names "$BODY")]"
  [ "$(listed_without "$BODY" "$WEB_OTHER $WEB_NAME")" = "$(listed_without "$1" '')" ] || fail "$2: a tool that is no web tool changed"
}
# One call of the key-sending web tool: answered, the key arrived at the (fake) service, and it is not in the answer.
expect_web_call() {
  mcp_call "$WEB_NAME" "{\"city\":\"$WEB_ARG\"}"
  expect_ok "$1"
  expect_has 'matched' "$1"
  expect_has "$WEB_ARG" "$1"
  expect_lacks "$WEB_KEY" "$1"
}
expect_private_web_log() {
  if grep -Fq -e "$WEB_KEY" -e "$WEB_ARG" "$LOG"; then fail "the web tool's key or an argument value is in the Worker's log"; fi
}
# The web section of a settings document, with sorted members (what "kept verbatim" compares).
web_section_of() {
  node -e '
    const sort = (v) => Array.isArray(v) ? v.map(sort) : v !== null && typeof v === "object"
      ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v;
    process.stdout.write(JSON.stringify(sort(JSON.parse(process.argv[1]).sections.web)) ?? "undefined");' "$1" ||
    fail "could not read the settings document"
}
# panel_get PATH → STATUS, BODY, with the owner session of open_panel.
open_panel() {
  rpc /__rehearsal/session '{}'
  COOKIE="$(jget "$BODY" setCookie | sed -e 's/;.*//')"
  case "$COOKIE" in __Host-owner=?*) ;; *) fail "no owner session was created: $(clip "$BODY" 200)" ;; esac
}
panel_get() {
  STATUS="$(curl -s -o "$WORK/body.txt" -w '%{http_code}' --max-time 30 -H "Cookie: $COOKIE" "$BASE$1" || echo 000)"
  BODY="$(cat "$WORK/body.txt")"
}
expect_page() {
  panel_get "$1"
  [ "$STATUS" = "200" ] || fail "$2: GET $1 answered $STATUS: $(clip "$BODY" 300)"
  case "$BODY" in *'<html'*) ;; *) fail "$2: GET $1 is not a page: $(clip "$BODY" 200)" ;; esac
  case "$BODY" in *"$WEB_KEY"*) fail "$2: GET $1 shows the web tool's key" ;; esac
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
SECRETS_Q="SELECT name, sealed, at FROM sealed_secrets ORDER BY name"
# The day counters only: the per-minute one ends with its minute.
WEB_ROWS_Q="SELECT key, win, win_id, used, expires_at FROM quotas WHERE key LIKE 'web-calls%' ORDER BY key, win, win_id"
WEB_USED_Q="SELECT key, used FROM quotas WHERE key LIKE 'web-calls%' ORDER BY key"
WEB_AUDIT_Q="SELECT seq, at, cid, tool, outcome, targets, decision FROM audit WHERE tool LIKE 'web/%' ORDER BY seq"
web_used() { printf '[{"key":"web-calls@g","used":%s},{"key":"web-calls@w:%s","used":%s}]' "$1" "$WEB_ID" "$1"; }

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
# THE STACKED DEPLOY SMOKE (REHEARSAL_STACKED with a build from before the mail filter): an older build <-> this tree.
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
# THE SIX-STEP SEQUENCE: the one-step rollback (default, against S4) and the stacked rollback (REHEARSAL_STACKED, against F1).

# The `providers` section of a settings document, as its BYTES in that document (the document is compact JSON).
providers_section_of() {
  node -e '
    const doc = process.argv[1];
    const s = JSON.stringify(JSON.parse(doc).sections.providers);
    if (s === undefined || !doc.includes(s)) process.exit(1);
    process.stdout.write(s);' "$1" || fail "no providers section can be read from the settings document: $(clip "$1" 300)"
}
# provider_read / icloud_read → ANSWER: the inbox of one account.
provider_read() { mcp_call mail_search "{\"folder\":\"inbox\",\"accounts\":[\"$PROVIDER_ID\"]}"; }
icloud_read() { mcp_call mail_search '{"folder":"inbox","accounts":["icloud"]}'; }
provider_draft() { mcp_call mail_draft "{\"account\":\"$PROVIDER_ID\",\"to\":[\"pal@friends.example.org\"],\"subject\":\"$1\",\"body\":\"Written in the rehearsal.\"}"; }
expect_provider_mail() {
  expect_ok "$1"
  expect_has "$PROVIDER_WORD" "$1"
  expect_lacks "$PROVIDER_HIDDEN" "$1"
  expect_lacks "$SEEN_WORD" "$1"
  expect_has '"partial":false' "$1"
}
expect_refused_account() {
  case "$ANSWER" in "ERROR "*unknown_account*) ;; *) fail "$1: expected a refusal as an unknown account, got: $(clip "$ANSWER" 300)" ;; esac
}
# No password and no mail text of the provider account in this step's log.
expect_private_provider_log() {
  if grep -Fq -e "$PROVIDER_PW" -e "$PANEL_PW" -e "$PROVIDER_HIDDEN" -e "$PROVIDER_WORD" "$LOG"; then fail "a password or a subject of the provider account is in the Worker's log"; fi
}
draft_used() { printf '[{"key":"drafts@a:%s","used":%s},{"key":"drafts@g","used":%s}]' "$PROVIDER_ID" "$1" "$1"; }
DRAFTS_Q="SELECT key, used FROM quotas WHERE key LIKE 'drafts@%' ORDER BY key"
DRAFT_ROWS_Q="SELECT key, win, win_id, used, expires_at FROM quotas WHERE key LIKE 'drafts@%' ORDER BY key, win, win_id"
LOGINS_Q="SELECT DISTINCT key FROM quotas WHERE key LIKE 'imap-logins@a:%' ORDER BY key"

sequence() {
  drivable "$PREV" || die "the previous tree $PREVIOUS_REF does not export what the rehearsal entry drives"
  [ -f "$CURRENT_TREE/src/settings/provider-doc.ts" ] || die "$CURRENT_TREE has no accounts at other providers (src/settings/provider-doc.ts)"
  prev_web=0
  [ -f "$PREV/src/settings/web-doc.ts" ] && prev_web=1
  ICLOUD_WITH=deployment

  # --- 1/6: the previous code on an empty store, then its own data --------------------------------------------------------
  STEP="1/6 ($PREVIOUS_LABEL on an empty store)"
  start_worker previous-first "$PREV" driven
  write_lockout
  mcp_list
  TOOLS_EMPTY="$BODY"
  count="$(tool_names "$TOOLS_EMPTY" | wc -w | tr -d ' ')"
  [ "$count" = "$BASELINE_TOOL_COUNT" ] || fail "the previous code lists $count tools, expected $BASELINE_TOOL_COUNT"
  instructions
  INSTR_EMPTY="$INSTRUCTIONS"
  mcp_call accounts_list
  expect_ok "the previous code's accounts_list"
  expect_has "icloud" "the previous code's accounts_list"
  ACCTS_BASE="$ANSWER"
  mcp_call mail_search '{"folder":"inbox"}'
  expect_all_mail "the previous code's mail read"
  rpc /__rehearsal/rows '{}'
  expect_jget settings.rev 0 "the previous code reads a settings revision on an empty store"
  if [ "$prev_web" = 1 ]; then
    rpc /__rehearsal/web-put "{\"id\":\"$WEB_ID\",\"key\":\"$WEB_KEY\",\"sections\":{\"mailFilter\":$FILTER_SECTION,\"web\":$WEB_SECTION}}"
    expect_jget ok true "$PREVIOUS_LABEL refused to store the settings revision"
    expect_jget rev 1 "$PREVIOUS_LABEL stored the settings revision as another number"
    expect_web_listed "$TOOLS_EMPTY" "$PREVIOUS_LABEL with two web tools"
    TOOLS_PREV="$BODY"
    expect_web_call "$PREVIOUS_LABEL's web call"
  else
    rpc /__rehearsal/settings-put "{\"sections\":{\"mailFilter\":$FILTER_SECTION}}"
    expect_jget rev 1 "$PREVIOUS_LABEL refused to store its mail filter"
    mcp_list
    [ "$BODY" = "$TOOLS_EMPTY" ] || fail "$PREVIOUS_LABEL's tool list changed with a mail filter"
    TOOLS_PREV="$BODY"
  fi
  instructions
  INSTR_PREV="$INSTRUCTIONS"
  mcp_call accounts_list
  [ "$ANSWER" = "$ACCTS_BASE" ] || fail "$PREVIOUS_LABEL's account list changed with its own settings: $(clip "$ANSWER" 400)"
  mcp_call mail_search '{"folder":"inbox"}'
  expect_filtered_mail "$PREVIOUS_LABEL's mail read under its filter"
  MAIL_PREV="$ANSWER"
  expect_private_log
  expect_private_web_log
  stop_worker
  expect_sql "$META_Q" "$CURRENT_META"
  record_lockout
  snapshot_rows
  check_cache_row
  SNAP_SECRETS="$(sql "$SECRETS_Q")"
  if [ "$prev_web" = 1 ]; then
    case "$SNAP_SECRETS" in '[{"name":"tool:'"$WEB_ID"':'*'","sealed":"s1.'*) ;; *) fail "the stored sealed key is not the expected one: $(clip "$SNAP_SECRETS" 200)" ;; esac
    expect_sql "$WEB_USED_Q" "$(web_used 1)"
    say "step $STEP: OK (baseline recorded; then $PREVIOUS_LABEL stored two web tools, one sealed key and a mail filter, and called one web tool)"
  else
    [ "$SNAP_SECRETS" = '[]' ] || fail "$PREVIOUS_LABEL stored a secret: $(clip "$SNAP_SECRETS" 200)"
    say "step $STEP: OK (baseline recorded; then $PREVIOUS_LABEL stored a mail filter)"
  fi

  # --- 2/6: this code over the previous store, nothing saved yet ----------------------------------------------------------
  STEP="2/6 ($CURRENT_LABEL opens the store of $PREVIOUS_LABEL)"
  start_worker current-first "$CURRENT_TREE" driven
  check_reads
  mcp_list
  [ "$BODY" = "$TOOLS_PREV" ] || fail "$CURRENT_LABEL's tool list differs from $PREVIOUS_LABEL's on its store: $(clip "$BODY" 300)"
  instructions
  [ "$INSTRUCTIONS" = "$INSTR_PREV" ] || fail "$CURRENT_LABEL's instructions differ from $PREVIOUS_LABEL's on its store"
  mcp_call accounts_list
  [ "$ANSWER" = "$ACCTS_BASE" ] || fail "$CURRENT_LABEL's account list differs from $PREVIOUS_LABEL's on its store: $(clip "$ANSWER" 400)"
  mcp_call mail_search '{"folder":"inbox"}'
  [ "$ANSWER" = "$MAIL_PREV" ] || fail "$CURRENT_LABEL's mail read differs from $PREVIOUS_LABEL's: $(clip "$ANSWER" 400)"
  [ "$prev_web" = 0 ] || expect_web_call "$CURRENT_LABEL's web call with the key $PREVIOUS_LABEL sealed"
  open_panel
  expect_page /owner/accounts "$CURRENT_LABEL's owner panel"
  panel_get '/owner/account?id=icloud'
  case "$BODY" in *'data-source="deployment"'*) ;; *) fail "$CURRENT_LABEL's iCloud page does not say the deployment's password is in use" ;; esac
  expect_private_log
  expect_private_web_log
  stop_worker
  check_rows_intact
  expect_sql "$SECRETS_Q" "$SNAP_SECRETS"
  if [ "$prev_web" = 1 ]; then expect_sql "$WEB_USED_Q" "$(web_used 2)"; fi
  say "step $STEP: OK (identical to $PREVIOUS_LABEL with nothing saved: tools, instructions, account list, mail read, revision, secrets and schema)"

  # --- 3/6: this code stores a provider account, the panel's iCloud password, a shared limit and a filter entry -----------
  STEP="3/6 ($CURRENT_LABEL stores an account at another provider)"
  start_worker current-store "$CURRENT_TREE" driven
  check_reads
  web_part=""
  [ "$prev_web" = 1 ] || web_part=",\"webId\":\"$WEB_ID\",\"webKey\":\"$WEB_KEY\",\"web\":$WEB_SECTION"
  rpc /__rehearsal/provider-put "{\"id\":\"$PROVIDER_ID\",\"password\":\"$PROVIDER_PW\",\"panelPassword\":\"$PANEL_PW\",\"sections\":{\"providers\":$PROVIDERS_SECTION,\"policy\":$POLICY_SECTION,\"mailFilter\":$FILTER_WITH_PROVIDER}$web_part}"
  expect_jget ok true "$CURRENT_LABEL refused to store the settings revision"
  expect_jget rev 2 "$CURRENT_LABEL stored the settings revision as another number"
  mcp_call accounts_list
  expect_ok "$CURRENT_LABEL's accounts_list with the provider account"
  expect_has "$PROVIDER_ID" "$CURRENT_LABEL's accounts_list"
  expect_has "$PROVIDER_LABEL" "$CURRENT_LABEL's accounts_list"
  ACCTS_NEW="$ANSWER"
  provider_read
  expect_provider_mail "$CURRENT_LABEL's read of the provider account"
  MAIL_PROVIDER="$ANSWER"
  ICLOUD_WITH=panel
  icloud_read
  expect_filtered_mail "$CURRENT_LABEL's iCloud read with the panel's password"
  mcp_call mail_search '{"folder":"inbox"}'
  expect_has "$SEEN_WORD" "a search over both accounts"
  expect_has "$PROVIDER_WORD" "a search over both accounts"
  expect_lacks "$RULE_WORD" "a search over both accounts"
  expect_lacks "$PROVIDER_HIDDEN" "a search over both accounts"
  provider_draft "First draft"
  expect_ok "$CURRENT_LABEL's draft in the provider account"
  mcp_list
  [ "$(tool_names "$BODY")" = "$(tool_names "$TOOLS_PREV")$([ "$prev_web" = 1 ] || printf ' %s %s' "$WEB_OTHER" "$WEB_NAME")" ] || fail "$CURRENT_LABEL's tool names with the provider account: $(tool_names "$BODY")"
  TOOLS_NEW="$BODY"
  expect_web_call "$CURRENT_LABEL's web call beside the provider account"
  open_panel
  expect_page "/owner/provider-account?id=$PROVIDER_ID" "$CURRENT_LABEL's owner panel"
  case "$BODY" in *'data-password="stored"'*) ;; *) fail "$CURRENT_LABEL's account page does not say the password is stored" ;; esac
  case "$BODY" in *"$PROVIDER_PW"*) fail "$CURRENT_LABEL's account page shows the password" ;; esac
  panel_get '/owner/account?id=icloud'
  case "$BODY" in *'data-source="panel"'*) ;; *) fail "$CURRENT_LABEL's iCloud page does not say the panel's password is in use" ;; esac
  expect_private_log
  expect_private_web_log
  expect_private_provider_log
  expect_filter_logged
  stop_worker
  expect_sql "$META_Q" "$CURRENT_META"
  expect_sql "$SCHEMA_Q" "$SNAP_SCHEMA"
  snapshot_rows
  SNAP_SECRETS="$(sql "$SECRETS_Q")"
  case "$SNAP_SECRETS" in '[{"name":"acct:icloud:'*'"name":"acct:'"$PROVIDER_ID"':'*'"name":"tool:'"$WEB_ID"':'*) ;; *) fail "expected the two acct: passwords and the web key: $(clip "$SNAP_SECRETS" 300)" ;; esac
  case "$SNAP_SECRETS$SNAP_REVS" in *"$PROVIDER_PW"* | *"$PANEL_PW"* | *"$WEB_KEY"*) fail "a password or a key is stored in the clear" ;; esac
  expect_sql "$DRAFTS_Q" "$(draft_used 1)"
  SNAP_DRAFTS="$(sql "$DRAFT_ROWS_Q")"
  expect_sql "$LOGINS_Q" '[{"key":"imap-logins@a:'"$PROVIDER_ID"'"}]'
  SNAP_WEB="$(sql "$WEB_ROWS_Q")"
  SNAP_AUDIT="$(sql "$WEB_AUDIT_Q")"
  say "step $STEP: OK (the account is listed and reads with its sealed password, its filter entry hides one message, a draft is charged on the shared limit, iCloud reads with the panel's password; two acct: secrets stored)"

  # --- 4/6: the rollback --------------------------------------------------------------------------------------------------
  STEP="4/6 ($PREVIOUS_LABEL reopens the store: the rollback)"
  ICLOUD_WITH=deployment
  start_worker previous-rollback "$PREV" driven
  check_reads
  expect_post /setup/options '{"setupToken":"wrong-token"}' 429 '"error":"locked"'
  mcp_list
  if [ "$prev_web" = 1 ]; then
    [ "$BODY" = "$TOOLS_PREV" ] || fail "$PREVIOUS_LABEL's tool list after the rollback differs from its baseline: $(clip "$BODY" 300)"
  else
    [ "$BODY" = "$TOOLS_EMPTY" ] || fail "$PREVIOUS_LABEL's tool list after the rollback differs from its baseline: $(clip "$BODY" 300)"
  fi
  instructions
  [ "$INSTRUCTIONS" = "$INSTR_PREV" ] || fail "$PREVIOUS_LABEL's instructions after the rollback differ from its baseline"
  mcp_call accounts_list
  [ "$ANSWER" = "$ACCTS_BASE" ] || fail "$PREVIOUS_LABEL's account list after the rollback differs from its baseline: $(clip "$ANSWER" 400)"
  mcp_call mail_search '{"folder":"inbox"}'
  [ "$ANSWER" = "$MAIL_PREV" ] || fail "$PREVIOUS_LABEL's filtered iCloud read with the deployment's secret differs from its baseline: $(clip "$ANSWER" 400)"
  provider_read
  expect_refused_account "$PREVIOUS_LABEL's read of the provider account"
  provider_draft "Refused draft"
  expect_refused_account "$PREVIOUS_LABEL's draft in the provider account"
  if [ "$prev_web" = 1 ]; then
    expect_web_call "$PREVIOUS_LABEL's web call after the rollback"
  else
    rpc /__rehearsal/mcp "{\"method\":\"tools/call\",\"name\":\"$WEB_NAME\",\"args\":{\"city\":\"$WEB_ARG\"}}"
    case "$BODY" in *matched* | *'"status":200'*) fail "$PREVIOUS_LABEL ran the web tool: $(clip "$BODY" 300)" ;; esac
    case "$BODY" in *'"error"'* | *'"isError":true'*) ;; *) fail "$PREVIOUS_LABEL did not refuse a call of the web tool: $(clip "$BODY" 300)" ;; esac
  fi
  rpc /__rehearsal/rows '{}'
  expect_jget settings.rev 2 "$PREVIOUS_LABEL does not read the settings revision after the rollback"
  PROVIDERS_STORED="$(providers_section_of "$(jget "$BODY" settings.doc)")"
  case "$PROVIDERS_STORED" in *"$PROVIDER_ID"*) ;; *) fail "$PREVIOUS_LABEL reads no providers section" ;; esac
  WEB_STORED="$(web_section_of "$(jget "$BODY" settings.doc)")"
  open_panel
  paths="$PANEL_PATHS"
  [ "$prev_web" = 0 ] || paths="$paths /owner/web-tools /owner/account?id=icloud"
  for path in $paths; do
    expect_page "$path" "$PREVIOUS_LABEL's owner panel"
    case "$BODY" in *"$PROVIDER_PW"* | *"$PANEL_PW"*) fail "$PREVIOUS_LABEL's page $path shows a password" ;; esac
  done
  panel_get /owner/accounts
  case "$BODY" in *"$PROVIDER_LABEL"*) fail "$PREVIOUS_LABEL's Accounts page offers the provider account" ;; esac
  if [ "$prev_web" = 0 ]; then
    panel_get /owner/web-tools
    [ "$STATUS" = "404" ] || fail "$PREVIOUS_LABEL answered $STATUS for the web tools page it does not have"
  fi
  expect_private_log
  expect_private_web_log
  expect_private_provider_log
  expect_filter_logged
  stop_worker
  check_rows_intact
  expect_sql "$SECRETS_Q" "$SNAP_SECRETS"
  expect_sql "$CLASSIFY_Q" "$CLASSIFY_ROWS"       # the verdict cache is read back: the model is not asked again
  expect_sql "$DRAFT_ROWS_Q" "$SNAP_DRAFTS"
  [ "$prev_web" = 1 ] || expect_sql "$WEB_AUDIT_Q" "$SNAP_AUDIT"
  if [ "$prev_web" = 1 ]; then expect_sql "$WEB_USED_Q" "$(web_used 4)"; else expect_sql "$WEB_ROWS_Q" "$SNAP_WEB"; fi
  SNAP_WEB="$(sql "$WEB_ROWS_Q")"
  SNAP_AUDIT="$(sql "$WEB_AUDIT_Q")"
  say "step $STEP: OK (tools, instructions, account list and filtered iCloud read are the baseline; the provider account is not offered and a call naming it is refused; iCloud works with the deployment's secret; the panel's pages answer 200; revision, sealed values and draft counters are byte-identical)"

  # --- 5/6: the previous code CHANGES the settings ------------------------------------------------------------------------
  STEP="5/6 ($PREVIOUS_LABEL edits the settings)"
  start_worker previous-edit "$PREV" driven
  rpc /__rehearsal/edit "{\"apply\":true,\"edit\":{\"kind\":\"tool.set\",\"base\":\"$TOOL_HIDDEN\",\"hidden\":true}}"
  expect_jget direction narrow "$PREVIOUS_LABEL's own change (hide $TOOL_HIDDEN)"
  expect_jget result.rev 3 "$PREVIOUS_LABEL could not apply a change over a document with a providers section"
  mcp_list
  TOOLS_EDITED="$BODY"
  case " $(tool_names "$TOOLS_EDITED") " in *" $TOOL_HIDDEN "*) fail "$PREVIOUS_LABEL's change did not apply: $(tool_names "$TOOLS_EDITED")" ;; esac
  rpc /__rehearsal/rows '{}'
  [ "$(providers_section_of "$(jget "$BODY" settings.doc)")" = "$PROVIDERS_STORED" ] || fail "$PREVIOUS_LABEL's change did not keep the providers section byte for byte"
  [ "$(web_section_of "$(jget "$BODY" settings.doc)")" = "$WEB_STORED" ] || fail "$PREVIOUS_LABEL's change did not keep the web section"
  rpc /__rehearsal/edit '{"edit":{"kind":"undo","rev":2}}'
  expect_jget direction widen "$PREVIOUS_LABEL's plan of an undo that would remove the providers section"
  rpc /__rehearsal/forget '{}'
  expect_jget deleted 0 "$PREVIOUS_LABEL's 'forget unused secrets'"
  open_panel
  expect_page /owner/changes "$PREVIOUS_LABEL's owner panel after its change"
  expect_page /owner/tools "$PREVIOUS_LABEL's owner panel after its change"
  expect_private_log
  expect_private_web_log
  expect_private_provider_log
  stop_worker
  expect_sql "$SECRETS_Q" "$SNAP_SECRETS"
  expect_sql "$DRAFT_ROWS_Q" "$SNAP_DRAFTS"
  expect_sql "$WEB_ROWS_Q" "$SNAP_WEB"
  expect_sql "$WEB_AUDIT_Q" "$SNAP_AUDIT"
  expect_sql "$SCHEMA_Q" "$SNAP_SCHEMA"
  SNAP_REVS="$(sql "$REVS_Q")"
  say "step $STEP: OK (its own planner and apply hid $TOOL_HIDDEN and kept the providers section byte for byte; an undo that would drop it is judged widening; no secret was forgotten)"

  # --- 6/6: roll forward again --------------------------------------------------------------------------------------------
  STEP="6/6 ($CURRENT_LABEL reopens the store: roll forward again)"
  ICLOUD_WITH=panel
  start_worker current-again "$CURRENT_TREE" driven
  check_reads
  mcp_list
  [ "$(tool_names "$BODY")" = "$(without_word "$(tool_names "$TOOLS_NEW")" "$TOOL_HIDDEN")" ] || fail "$CURRENT_LABEL's tool list after the rollback: $(tool_names "$BODY")"
  mcp_call accounts_list
  [ "$ANSWER" = "$ACCTS_NEW" ] || fail "$CURRENT_LABEL's account list after the rollback differs from step 3: $(clip "$ANSWER" 400)"
  provider_read
  [ "$ANSWER" = "$MAIL_PROVIDER" ] || fail "$CURRENT_LABEL's provider read after the rollback differs from step 3: $(clip "$ANSWER" 400)"
  icloud_read
  expect_filtered_mail "$CURRENT_LABEL's iCloud read with the panel's password after the rollback"
  provider_draft "Second draft"
  expect_ok "$CURRENT_LABEL's second draft"
  expect_web_call "$CURRENT_LABEL's web call after the roll-forward"
  open_panel
  expect_page /owner/accounts "$CURRENT_LABEL's owner panel"
  case "$BODY" in *"$PROVIDER_LABEL"*) ;; *) fail "$CURRENT_LABEL's Accounts page does not list the provider account" ;; esac
  expect_page "/owner/provider-account?id=$PROVIDER_ID" "$CURRENT_LABEL's owner panel"
  case "$BODY" in *'data-password="stored"'*) ;; *) fail "$CURRENT_LABEL's account page does not say the password is stored" ;; esac
  panel_get '/owner/account?id=icloud'
  case "$BODY" in *'data-source="panel"'*) ;; *) fail "$CURRENT_LABEL's iCloud page does not say the panel's password is in use again" ;; esac
  expect_private_log
  expect_private_web_log
  expect_private_provider_log
  expect_filter_logged
  stop_worker
  check_rows_intact
  expect_sql "$SECRETS_Q" "$SNAP_SECRETS"
  expect_sql "$CLASSIFY_Q" "$CLASSIFY_ROWS"
  expect_sql "$DRAFTS_Q" "$(draft_used 2)"
  if [ "$prev_web" = 1 ]; then expect_sql "$WEB_USED_Q" "$(web_used 5)"; else expect_sql "$WEB_USED_Q" "$(web_used 2)"; fi
  say "step $STEP: OK (the account is back and the same sealed password opens, the panel's iCloud password applies again, the shared draft counter goes on from 1 to 2, the web tools and their counters are there)"

  STEP="end"
  if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then fail "wrangler created $ROOT/.wrangler"; fi
  say "OK — $PREVIOUS_LABEL -> $CURRENT_LABEL -> $PREVIOUS_LABEL -> $CURRENT_LABEL on one persisted store ($PREVIOUS_REF -> $CURRENT_TREE)"
}

if [ -n "$STACKED_REF" ] && [ ! -f "$PREV/src/settings/mail-filter-doc.ts" ]; then stacked; else sequence; fi
