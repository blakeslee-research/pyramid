#!/usr/bin/env bash
# Rollback rehearsal for a deploy step, with REAL Worker builds (`pnpm run test:rehearsal`; GATEWAY-DESIGN §13.3, SEC-91).
# One persisted local store is opened in turn by the previous deploy step (D6c, commit 992ff92, schema v5) and by this tree
# (S1a, schema v6: an ADDITIVE storage change, two new tables `settings_revs` and `sealed_secrets` that the previous code
# never reads, min_reader kept at 3; every other row is read and written the same way by both versions), each under
# `wrangler dev --local`:
#
#   1/4  D6c on an empty store                 builds schema v5 (min_reader 3, `control.mail_remove_to` = 'archive'); a
#                                             passkey challenge key, the WebAuthn user id and a setup lockout are stored;
#                                             no cursor row and no idempotency row yet
#   2/4  S1a opens the D6c store               v6 adds its two tables: version 6, min_reader 3, the same column; the control
#                                             row's identity fields and the lockout read back unchanged. WHILE S1a runs, the
#                                             script has S1a's OWN code make the rows a paging call and an idempotent write
#                                             make: a `p2.` cursor row (src/gateway/cursors.ts putCursor over the object's
#                                             cursorPut) and a write with an idempotency key (src/core/idempotency.ts
#                                             withIdempotency, key form from src/gateway/tools.ts idemKeyFor, stored result in
#                                             the FIRST id format), and takes the second-format ids S1a emits for a message,
#                                             folder, calendar, event and contact. After the stop it checks the rows (one
#                                             cursor row of state version 2, one finished idempotency row, no second-format id
#                                             stored; one settings revision and one sealed-secret row, written through the new
#                                             v6 methods), writes the non-default value 'trash' into `control.mail_remove_to` (the
#                                             owner's choice on the owner page) and snapshots the WHOLE control row
#   3/4  D6c reopens the store                 the one-step rollback: it opens, reads the same rows, and changes neither
#                                             schema_meta, the table definitions, ANY column of the control row, the cursor row
#                                             nor the idempotency row, nor the two v6 tables' rows. And D6c's OWN code, over those rows, shows: the query
#                                             hash and the idempotency key it computes are the very ones S1a stored; its
#                                             takeCursor reads the `p2.` row S1a wrote; its idempotency wrapper replays the
#                                             stored result without running the write; and its tool input schemas accept the
#                                             second-format message, attachment, folder, calendar, event and contact ids and
#                                             the `p2.` cursor S1a emitted (both versions speak the same formats)
#   4/4  S1a reopens the store                 the roll-forward again: nothing re-runs, the whole control row, 'trash' included,
#                                             is still the snapshot; S1a's takeCursor reads its row and the idempotency key still
#                                             replays the stored result
#
# WHAT IT CANNOT DO. The real MCP route needs an OAuth token, which needs the owner's passkey (a WebAuthn assertion a shell
# cannot make), so the tool layers cannot be driven through /mcp from this script, and no upstream (iCloud, Microsoft,
# Google) exists here. So the cursor row and the idempotency row are made by calling each tree's own production functions
# (cursor storage, idempotency wrapper, key form, id encoders, tool input schemas) from a Worker entry the script generates
# in the throwaway directory (write_entry), over the real Durable Object and the real persisted store. NOT covered here: a
# real tool call through the MCP handler (the whole-tool replay of a stored v1 result with its ids re-encoded), the fan-out
# and the labels. Those are covered by the unit and end-to-end suites (and each step's proof that nothing a client sees
# changed is in that step's report).
#
# What each step expects lives in the constants at the top of the script (the labels, the previous commit, the expected
# schema_meta of each side, and the query and answers that tell the two schemas apart, the column's default and the
# non-default value written in step 2), so the next step changes only those constants.
#
# The value is written with node:sqlite, the same read-write-capable module the script already uses (read-only) to read
# the persisted store, while no Worker runs: no sqlite3 binary or other new tool is needed on the owner's machine. The
# statement is the one the Worker's own setMailRemoveDefault runs, `UPDATE control SET mail_remove_to = ? WHERE id = 1`.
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
#   REHEARSAL_PREVIOUS_REF=<commit> pnpm run test:rehearsal   # rehearse against another previous commit (default 992ff92)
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

# --- what this schema step expects (change only these at the next schema step) -----------------------------------------
PREVIOUS_LABEL="D6c"                     # the deploy step a one-step rollback returns to
CURRENT_LABEL="S1a"                      # this tree
PREVIOUS_DEFAULT_REF="992ff92"        # the previous deploy step's commit
PREVIOUS_SCHEMA="v5"
CURRENT_SCHEMA="v6"
# schema_meta as the previous code leaves an empty store, and as the current code leaves any store (min_reader stays 3).
PREVIOUS_META='[{"k":"min_reader","v":3},{"k":"version","v":5}]'
CURRENT_META='[{"k":"min_reader","v":3},{"k":"version","v":6}]'
# The column the v5 schema step added: its exact shape on each side (S1a's v6 adds tables, not a column, so it is present on
# both; a step that adds a column sets ADDED_PREVIOUS to '[]'), its default, and the NON-default value step 2 writes.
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
CURSORS_Q="SELECT handle, grant_id, tool, qhash, state FROM cursors"    # the `p2.` cursor rows (written by S1a in step 2; D6c reads them in step 3)
IDEM_Q="SELECT key, tool, fingerprint, state, result_json FROM idem"    # the idempotency rows (keys, fingerprints, stored results)
CONTROL_ROW_Q="SELECT * FROM control"                                # the WHOLE control row, every column
V6_TABLES_Q="SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('settings_revs','sealed_secrets') ORDER BY name"
V6_TABLES='[{"name":"sealed_secrets"},{"name":"settings_revs"}]'
REVS_Q="SELECT rev, at, doc, summary, undo_of FROM settings_revs ORDER BY rev"   # the v6 rows S1a writes in step 2 (D6c never reads them)
SECRETS_Q="SELECT name, sealed, at FROM sealed_secrets ORDER BY name"            # the sealed-secret row S1a writes in step 2
# What the Worker entry added for this rehearsal does (see write_entry): the one tool-level fact each side can show without
# the owner's passkey. Fixed inputs, so the stored rows are predictable.
RH_GRANT="rehearsal-grant"
RH_TOOL="mail_search"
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
# the tree's own Durable Object class and hands every request to the tree's own Worker, except the /__rehearsal/ routes below.
# WHY: the real MCP route needs an OAuth token, which needs the owner's passkey (a WebAuthn assertion this script cannot
# make), so the tool layers themselves cannot be driven from a shell. These routes run each tree's OWN production code over
# the shared store instead: S1a's cursor storage, idempotency wrapper and key form and id encoders (writing the rows); D6c's
# query hash, key form, takeCursor, idempotency wrapper and tool input schemas (reading them back). What they do NOT run is the MCP handler, the front, a service or an upstream
# (see the header). Nothing here is reachable in a deployment: the file exists only under $WORK.
write_entry() {
  kind="$1"
  tree="$2"
  entry="$WORK/$name.entry.ts"
  out="$3"
  tree_ts="$(printf '%s' "$tree" | sed -e 's/[\\&#]/\\&/g')"
  case "$kind" in
    old) cat > "$out.tpl" <<'RH_ENTRY_OLD'
// Rehearsal Worker entry (generated; lives in the throwaway directory only). The real Worker of @TREE@ (default export,
// OAuth front, MCP handler, BridgeState Durable Object) answers every request except POST /__rehearsal/old-check, which
// runs that tree's OWN code over the shared store: its query hash and key form, its cursor storage, its idempotency wrapper
// and its tool input schemas.
import app from '@TREE@/src/index';
export { BridgeState } from '@TREE@/src/state/bridge-state';
import { getState } from '@TREE@/src/core/state';
import { withIdempotency } from '@TREE@/src/core/idempotency';
import { BridgeError } from '@TREE@/src/core/errors';
import { cursorQueryHash, takeCursor } from '@TREE@/src/gateway/cursors';
import { idemKeyFor } from '@TREE@/src/gateway/tools';
import {
  ContactsGetInput, GetEventInput, ListEventsInput, MailGetAttachmentInput, MailGetInput, MailSearchInput, parseToolInput,
} from '@TREE@/src/mcp/schemas';

const json = (v: unknown): Response => new Response(JSON.stringify(v), { headers: { 'content-type': 'application/json' } });
/** 'accepted', or the error code and field the tool layer would answer with, or a crash. */
const outcome = (f: () => unknown): unknown => {
  try {
    f();
    return 'accepted';
  } catch (e) {
    return e instanceof BridgeError ? { code: e.code, field: (e.detail as { field?: string }).field ?? null } : { crashed: String(e) };
  }
};

export default {
  async fetch(req: Request, env: unknown, ctx: unknown): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname !== '/__rehearsal/old-check') return (app as unknown as { fetch: (r: Request, e: unknown, c: unknown) => Promise<Response> }).fetch(req, env, ctx);
    const b = (await req.json()) as {
      cursor: string; grant: string; tool: string; q: string; key: string; input: unknown; ids: Record<string, string>;
    };
    const state = getState(env as never);
    // This code's own query hash and idempotency key form: the very ones the next code stored (both versions form the same).
    const q = await cursorQueryHash(b.tool, { folder: 'inbox' }, ['icloud']);
    const ownKey = idemKeyFor('calendar_create_event', 'icloud', b.input as Record<string, unknown>) ?? '';
    // The `p2.` row the next code left: this code's own takeCursor reads it (same grant, tool and query hash).
    let parts: unknown = null;
    let partsError: string | null = null;
    try {
      parts = await takeCursor(state, b.grant, b.tool, q, b.cursor, ['icloud']);
    } catch (e) {
      partsError = e instanceof Error ? e.message : String(e);
    }
    // The write with the idempotency key: this code's own wrapper must replay the stored result and must not run the write.
    let ran = false;
    let replayJson: string | null = null;
    let replayError: string | null = null;
    try {
      replayJson = JSON.stringify(await withIdempotency(state, ownKey, 'calendar_create_event', b.input, async () => { ran = true; throw new Error('must not run'); }));
    } catch (e) {
      replayError = e instanceof BridgeError ? e.code : String(e);
    }
    // The ids the next code emitted, as INPUT of this code's read tools; and the `p2.` cursor, which it accepts as input too.
    const ids = {
      message: outcome(() => parseToolInput(MailGetInput, { id: b.ids.message })),
      attachment: outcome(() => parseToolInput(MailGetAttachmentInput, { id: b.ids.message, index: 0 })),
      folder: outcome(() => parseToolInput(MailSearchInput, { folder: b.ids.folder })),
      event: outcome(() => parseToolInput(GetEventInput, { eventId: b.ids.event })),
      calendar: outcome(() => parseToolInput(ListEventsInput, { start: { date: '2026-11-01' }, end: { date: '2026-12-01' }, calendarIds: [b.ids.calendar] })),
      contact: outcome(() => parseToolInput(ContactsGetInput, { id: b.ids.contact })),
    };
    const p2 = outcome(() => parseToolInput(MailSearchInput, { cursor: b.cursor }));
    return json({ qSame: q === b.q, keySame: ownKey === b.key, parts, partsError, ran, replayJson, replayError, ids, p2 });
  },
};
RH_ENTRY_OLD
      ;;
    new) cat > "$out.tpl" <<'RH_ENTRY_NEW'
// Rehearsal Worker entry (generated; lives in the throwaway directory only). The real Worker of @TREE@ (default export,
// OAuth front, MCP handler, BridgeState Durable Object) answers every request except POST /__rehearsal/new-write and
// /__rehearsal/new-check, which run that tree's OWN code over the shared store: its `p2.` cursor storage and its
// idempotency wrapper and key form, and its second-format id encoders.
import app from '@TREE@/src/index';
export { BridgeState } from '@TREE@/src/state/bridge-state';
import { getState } from '@TREE@/src/core/state';
import { withIdempotency } from '@TREE@/src/core/idempotency';
import { encodeMessageId, encodePathId } from '@TREE@/src/core/ids';
import { cursorQueryHash, putCursor, takeCursor } from '@TREE@/src/gateway/cursors';
import { encodeGlobalId } from '@TREE@/src/gateway/ids';
import { idemKeyFor } from '@TREE@/src/gateway/tools';

const json = (v: unknown): Response => new Response(JSON.stringify(v), { headers: { 'content-type': 'application/json' } });
const GRANT = 'rehearsal-grant';
const TOOL = 'mail_search';
const CAL = '/123/calendars/home/';

export default {
  async fetch(req: Request, env: unknown, ctx: unknown): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname !== '/__rehearsal/new-write' && url.pathname !== '/__rehearsal/new-check') {
      return (app as unknown as { fetch: (r: Request, e: unknown, c: unknown) => Promise<Response> }).fetch(req, env, ctx);
    }
    const state = getState(env as never);
    const q = await cursorQueryHash(TOOL, { folder: 'inbox' }, ['icloud']);
    const input = {
      calendarId: encodePathId('k1', CAL), summary: 'Rehearsal lunch', start: { dateTime: '2026-11-24T12:00:00Z' },
      end: { dateTime: '2026-11-24T13:00:00Z' }, idempotencyKey: 'rehearsal-key-0001',
    };
    const key = idemKeyFor('calendar_create_event', 'icloud', input) ?? '';
    if (url.pathname === '/__rehearsal/new-write') {
      // What a paging call leaves: one `p2.` row (the state D6b's fan-out stores) ...
      const parts = { icloud: { pos: 'p1.rehearsalposition0123', skip: 0, done: false } };
      const cursor = await putCursor(state, GRANT, TOOL, q, parts);
      // ... and what a write with an idempotency key leaves: the stored result, in the first (legacy) form.
      const result = {
        eventId: encodePathId('e1', `${CAL}rehearsal.ics`), calendarId: input.calendarId, etag: '"rehearsal-1"', outcome: 'Created.',
        gate: { decision: 'allow', attendees: [] },
      };
      const stored = await withIdempotency(state, key, 'calendar_create_event', input, async () => result);
      // The ids of every kind as D6b emits them (the old code must take them as input).
      const ids = {
        message: encodeGlobalId('message', 'icloud', encodeMessageId('INBOX', 1_700_000_001, 5)),
        folder: encodeGlobalId('folder', 'icloud', 'INBOX'),
        calendar: encodeGlobalId('calendar', 'icloud', input.calendarId),
        event: encodeGlobalId('event', 'icloud', result.eventId),
        contact: encodeGlobalId('contact', 'icloud', encodePathId('c1', '/123/carddavhome/card/rehearsal.vcf')),
      };
      // The v6 rows: one settings revision and one sealed-secret row, through the new methods (no caller ships before S1b).
      await state.settingsApply(0, '{"rehearsal":true}', 'Rehearsal revision', null);
      await state.secretPut('app:rehearsal', 's1.rehearsaliv0001.rehearsalcipher0001');
      return json({ cursor, q, grant: GRANT, tool: TOOL, key, input, resultJson: JSON.stringify(stored), ids });
    }
    // new-check: the row written before the rollback still reads, and the key still replays.
    const b = (await req.json()) as { cursor: string };
    let parts: unknown = null;
    let partsError: string | null = null;
    try {
      parts = await takeCursor(state, GRANT, TOOL, q, b.cursor, ['icloud']);
    } catch (e) {
      partsError = e instanceof Error ? e.message : String(e);
    }
    let ran = false;
    let replayJson: string | null = null;
    try {
      replayJson = JSON.stringify(await withIdempotency(state, key, 'calendar_create_event', input, async () => { ran = true; throw new Error('must not run'); }));
    } catch (e) {
      replayJson = `error: ${e instanceof Error ? e.message : String(e)}`;
    }
    // The v6 rows written before the rollback still read through this code's own methods.
    const settings = await state.settingsGet(0);
    const secret = await state.secretGet('app:rehearsal');
    return json({ parts, partsError, ran, replayJson, key, settings, secret });
  },
};
RH_ENTRY_NEW
      ;;
    *) fail "unknown entry kind $kind" ;;
  esac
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
# The store as the current code leaves it, after any step from 2 on: the current schema_meta, the per-account tables and
# account columns (from v4), the added column with its exact shape, the control row's identity fields and the lockout
# exactly as step 1 stored them, and (once recorded after step 2) every table definition unchanged. Once step 2 has written
# the non-default value (ROW_2 is the snapshot of the WHOLE control row taken right after that write), the added column must
# still hold it and EVERY column of the control row must equal the snapshot; before the write it holds the default.
check_current_store() {
  expect_sql "$META_Q" "$CURRENT_META"
  expect_sql "$NEW_TABLES_Q" "$V4_TABLES"
  expect_sql "$ACCOUNT_COLS_Q" '[{"n":1},{"n":1}]'
  expect_sql "$ADDED_Q" "$ADDED_CURRENT"
  if [ -n "${ROW_2:-}" ]; then
    expect_sql "$ADDED_VALUE_Q" "$WRITTEN_VALUE"
    expect_sql "$CONTROL_ROW_Q" "$ROW_2"
  else
    expect_sql "$ADDED_VALUE_Q" "$ADDED_VALUE"
  fi
  expect_sql "$CONTROL_Q" "$CONTROL_1"
  expect_sql "$LOCK_Q" "$LOCKS_1"
  expect_sql "SELECT count(*) AS n FROM linked_accounts" '[{"n":0}]'
  if [ -n "${SCHEMA_2:-}" ]; then expect_sql "$SCHEMA_Q" "$SCHEMA_2"; fi
  if [ -n "${CURSORS_2:-}" ]; then expect_sql "$CURSORS_Q" "$CURSORS_2"; expect_sql "$IDEM_Q" "$IDEM_2"; fi
  expect_sql "$V6_TABLES_Q" "$V6_TABLES"
  if [ -n "${REVS_2:-}" ]; then expect_sql "$REVS_Q" "$REVS_2"; expect_sql "$SECRETS_Q" "$SECRETS_2"; fi
}

# --- 1/4: the previous code on an empty store ------------------------------------------------------------------------
STEP="1/4 ($PREVIOUS_LABEL on an empty store)"
start_worker previous-first "$PREV" old
expect_post /setup/options "{\"setupToken\":\"$token\"}" 200 '"challenge"'
expect_post /owner/login/options '{}' 200 '"challenge"'
for i in 1 2 3 4 5; do expect_post /setup/options '{"setupToken":"wrong-token"}' 403 'invalid_setup_token'; done
check_reads
stop_worker
expect_sql "$META_Q" "$PREVIOUS_META"
expect_sql "$NEW_TABLES_Q" "$V4_TABLES"
expect_sql "$ACCOUNT_COLS_Q" '[{"n":1},{"n":1}]'
expect_sql "$ADDED_Q" "$ADDED_PREVIOUS"
if [ "$ADDED_PREVIOUS" != '[]' ]; then expect_sql "$ADDED_VALUE_Q" "$ADDED_VALUE"; fi
expect_sql "$CURSORS_Q" '[]'
expect_sql "$IDEM_Q" '[]'
expect_sql "$V6_TABLES_Q" '[]'
CONTROL_1="$(sql "$CONTROL_Q")"
case "$CONTROL_1" in '[{"u":1,"k":1,'*) ;; *) fail "the control row lacks the WebAuthn user id or the challenge key: $CONTROL_1" ;; esac
LOCKS_1="$(sql "$LOCK_Q")"
case "$LOCKS_1" in *'"scope":"setup","locked":1'*) ;; *) fail "no setup lockout was stored: $LOCKS_1" ;; esac
say "step $STEP: OK (schema $PREVIOUS_SCHEMA, min_reader 3, $ADDED_PREVIOUS_TEXT; challenge key, WebAuthn user id and a setup lockout stored; no cursor and no idempotency row)"

# --- 2/4: this code opens the previous code's store --------------------------------------------------------------------
STEP="2/4 ($CURRENT_LABEL opens the $PREVIOUS_LABEL store)"
start_worker current-first "$CURRENT_TREE" new
check_reads
# This code makes the rows a paging call and an idempotent write make: a `p2.` cursor row and a write with an idempotency key
# (its own cursor storage, wrapper and key form; see write_entry for what this does and does not run).
rpc /__rehearsal/new-write '{}'
NEW_WRITE="$BODY"
RH_CURSOR="$(jget "$NEW_WRITE" cursor)"
case "$RH_CURSOR" in p2.??????????????????????) ;; *) fail "the new code's cursor is not a p2 cursor of 22 characters: $RH_CURSOR" ;; esac
RH_RESULT="$(jget "$NEW_WRITE" resultJson)"
RH_KEY="$(jget "$NEW_WRITE" key)"
[ "$RH_KEY" = "calendar_create_event:rehearsal-key-0001" ] || fail "the new code's idempotency key for icloud is not the old form tool:key: $RH_KEY"
for kind in message folder calendar event contact; do
  case "$(jget "$NEW_WRITE" "ids.$kind")" in [mfkec]2.icloud.?*) ;; *) fail "the new code's $kind id is not a second-format iCloud id: $(jget "$NEW_WRITE" "ids.$kind")" ;; esac
done
stop_worker
check_current_store
SCHEMA_2="$(sql "$SCHEMA_Q")"
# The rows the new code left: exactly one cursor row (bound to the grant, tool and query hash the entry used, state version 2)
# and exactly one idempotency row whose stored result is in the FIRST format (no second-format id is stored anywhere).
CURSORS_2="$(sql "$CURSORS_Q")"
case "$CURSORS_2" in
  '[{"handle":"'"${RH_CURSOR#p2.}"'","grant_id":"'"$RH_GRANT"'","tool":"'"$RH_TOOL"'","qhash":"'"$(jget "$NEW_WRITE" q)"'","state":"{\"v\":2,\"tool\":\"'"$RH_TOOL"'\",\"parts\":{\"icloud\":{'*'}}}"}]') ;;
  *) fail "the cursor row the new code left is not the expected one: $CURSORS_2" ;;
esac
IDEM_2="$(sql "$IDEM_Q")"
[ "$(sql "SELECT count(*) AS n FROM idem")" = '[{"n":1}]' ] || fail "expected exactly one idempotency row: $IDEM_2"
case "$IDEM_2" in *'"key":"calendar_create_event:rehearsal-key-0001","tool":"calendar_create_event"'*'"state":"done"'*) ;; *) fail "the idempotency row is not the expected finished write: $IDEM_2" ;; esac
case "$IDEM_2" in *'e1.'*) ;; *) fail "the stored result holds no first-format event id: $IDEM_2" ;; esac
case "$IDEM_2" in *'e2.'* | *'k2.'* | *'m2.'* | *'c2.'* | *'f2.'*) fail "a second-format id was stored in the idempotency row: $IDEM_2" ;; esac
# The v6 rows: exactly one settings revision (rev 1, the document and summary the entry wrote) and one sealed-secret row.
REVS_2="$(sql "$REVS_Q")"
case "$REVS_2" in '[{"rev":1,"at":'*',"doc":"{\"rehearsal\":true}","summary":"Rehearsal revision","undo_of":null}]') ;; *) fail "the settings revision S1a left is not the expected one: $REVS_2" ;; esac
SECRETS_2="$(sql "$SECRETS_Q")"
case "$SECRETS_2" in '[{"name":"app:rehearsal","sealed":"s1.rehearsaliv0001.rehearsalcipher0001","at":'*'}]') ;; *) fail "the sealed-secret row S1a left is not the expected one: $SECRETS_2" ;; esac
# The owner's choice, as the owner page stores it: a non-default value, written while no Worker runs; then the whole row.
ROW_BEFORE_WRITE="$(sql "$CONTROL_ROW_Q")"
write_sql "$WRITE_STATEMENT" "$WRITE_VALUE"
expect_sql "$ADDED_VALUE_Q" "$WRITTEN_VALUE"
ROW_2="$(sql "$CONTROL_ROW_Q")"
[ "$ROW_2" != "$ROW_BEFORE_WRITE" ] || fail "writing $WRITE_VALUE left the control row unchanged: $ROW_2"
check_current_store
say "step $STEP: OK (schema $CURRENT_SCHEMA, min_reader 3, $ADDED_TEXT then $WRITTEN_TEXT; the $PREVIOUS_LABEL rows read back unchanged; $CURRENT_LABEL left one p2 cursor row, one idempotency row in the first format, one settings revision and one sealed-secret row (the two v6 tables); the whole control row is the snapshot taken after the write)"

# --- 3/4: the one-step rollback ----------------------------------------------------------------------------------------
STEP="3/4 ($PREVIOUS_LABEL reopens the $CURRENT_SCHEMA store: the one-step rollback)"
start_worker previous-rollback "$PREV" old
check_reads
expect_post /setup/options '{"setupToken":"wrong-token"}' 429 '"error":"locked"'
# The previous code's OWN code over the rows and ids the new code made.
OLD_REQUEST="$(node -e 'const w = JSON.parse(process.argv[1]); process.stdout.write(JSON.stringify({ cursor: w.cursor, grant: w.grant, tool: w.tool, q: w.q, key: w.key, input: w.input, ids: w.ids }))' "$NEW_WRITE")"
rpc /__rehearsal/old-check "$OLD_REQUEST"
OLD="$BODY"
# the very query hash and idempotency key the next code stored
expect_jget qSame true "the previous code forms another cursor query hash than the one the new code stored"
expect_jget keySame true "the previous code forms another idempotency key than the one the new code stored"
# its cursor storage reads the next code's cursor row (opens the store, reads the row)
expect_jget partsError null "the previous code could not read the cursor row the new code wrote: $(jget "$OLD" partsError)"
case "$(jget "$OLD" parts)" in '{"icloud":{"pos":"p1.rehearsalposition0123","skip":0,"done":false}}') ;; *) fail "the previous code read the cursor row differently: $(jget "$OLD" parts)" ;; esac
# the idempotent write replays from its stored row, without running the write
[ "$(jget "$OLD" replayJson)" = "$RH_RESULT" ] || fail "the previous code did not replay the stored result: $(jget "$OLD" replayJson) (error: $(jget "$OLD" replayError))"
expect_jget ran false "the previous code ran the write instead of replaying it"
# a second-format id and the p2 cursor from the next code are accepted as input by the previous code's read tools
for kind in message attachment folder event calendar contact; do expect_jget "ids.$kind" accepted "the previous code refused a second-format $kind id"; done
expect_jget p2 accepted "the previous code refused the p2 cursor the new code emitted"
stop_worker
check_current_store
say "step $STEP: OK (opened, read the same rows, wrote no schema change; every column of the control row unchanged, $WRITTEN_TEXT kept; $PREVIOUS_LABEL formed the same query hash and idempotency key, read the p2 cursor row, replayed the idempotent write from its stored row without running it, and took the second-format message, folder, calendar, event and contact ids and the p2 cursor as input; the cursor, idempotency, settings-revision and sealed-secret rows are unchanged)"

# --- 4/4: roll forward again -------------------------------------------------------------------------------------------
STEP="4/4 ($CURRENT_LABEL reopens the store: roll forward again)"
start_worker current-again "$CURRENT_TREE" new
check_reads
# The row the next code wrote before the rollback still reads under its own code, and the key still replays.
rpc /__rehearsal/new-check "{\"cursor\":\"$RH_CURSOR\"}"
expect_jget partsError null "the new code could not read its own cursor row after the rollback"
case "$(jget "$BODY" parts)" in '{"icloud":{"pos":"p1.rehearsalposition0123","skip":0,"done":false}}') ;; *) fail "the cursor row reads differently after the rollback: $(jget "$BODY" parts)" ;; esac
[ "$(jget "$BODY" replayJson)" = "$RH_RESULT" ] || fail "the new code did not replay the stored result after the rollback: $(jget "$BODY" replayJson)"
expect_jget ran false "the new code ran the write instead of replaying it"
expect_jget settings.rev 1 "the new code does not read the settings revision it wrote before the rollback"
expect_jget settings.doc '{"rehearsal":true}' "the new code reads another settings document after the rollback"
expect_jget secret.sealed "s1.rehearsaliv0001.rehearsalcipher0001" "the new code does not read its sealed-secret row after the rollback"
stop_worker
check_current_store
say "step $STEP: OK (nothing re-ran, nothing lost: the whole control row is still the snapshot; the p2 cursor row reads, the idempotent write replays, and the settings revision and sealed secret read back under $CURRENT_LABEL again)"

STEP="end"
if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then fail "wrangler created $ROOT/.wrangler"; fi
say "OK — $PREVIOUS_LABEL -> $CURRENT_LABEL -> $PREVIOUS_LABEL -> $CURRENT_LABEL on one persisted store ($PREVIOUS_REF -> $CURRENT_TREE)"
