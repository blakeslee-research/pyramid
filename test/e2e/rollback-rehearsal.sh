#!/usr/bin/env bash
# Rollback rehearsal for a schema deploy step, with REAL Worker builds (`pnpm run test:rehearsal`; GATEWAY-DESIGN §13.3,
# SEC-91). One persisted local store is opened in turn by the previous deploy step (D4c-contacts, commit 807b30d, schema v5)
# and by this tree (D6a, schema v5: this deploy has no schema change), each under `wrangler dev --local`:
#
#   1/4  D4c-contacts on an empty store         builds schema v5 (min_reader 3, `control.mail_remove_to` = 'archive');
#                                             a passkey challenge key, the WebAuthn user id and a setup lockout are stored
#   2/4  D6a opens the D4c-contacts store       nothing to migrate: version 5, min_reader 3, the same column; the
#                                             control row's identity fields and the lockout read back unchanged. THEN the
#                                             script writes the non-default value 'trash' into `control.mail_remove_to`
#                                             (the owner's choice on the owner page) and one unexpired row into `cursors`
#                                             (the kind of row D6a's cursorPut leaves; nothing in src/ writes it yet), and
#                                             snapshots the WHOLE control row
#   3/4  D4c-contacts reopens the store         the one-step rollback: it opens, reads the same rows, and changes neither
#                                             schema_meta, the table definitions nor ANY column of the control row (a
#                                             previous build that leaves any column of that row different from the
#                                             snapshot fails here; one that rewrites a column to the value the snapshot
#                                             already holds, such as a counter still at its starting value, is not seen)
#   4/4  D6a reopens the store                  the roll-forward again: nothing re-runs, the whole control row, 'trash'
#                                             included, is still the snapshot
#
# What each schema step expects lives in the constants at the top of the script (the labels, the previous commit, the
# expected schema_meta of each side, and the query and answers that tell the two schemas apart, the column's default and
# the non-default value written in step 2), so the next schema step changes only those constants.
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
#   REHEARSAL_PREVIOUS_REF=<commit> pnpm run test:rehearsal   # rehearse against another previous commit (default 807b30d)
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
PREVIOUS_LABEL="D4c-contacts"             # the deploy step a one-step rollback returns to
CURRENT_LABEL="D6a"                     # this tree
PREVIOUS_DEFAULT_REF="807b30d"        # the previous deploy step's commit
PREVIOUS_SCHEMA="v5"
CURRENT_SCHEMA="v5"
# schema_meta as the previous code leaves an empty store, and as the current code leaves any store (min_reader stays 3).
PREVIOUS_META='[{"k":"min_reader","v":3},{"k":"version","v":5}]'
CURRENT_META='[{"k":"min_reader","v":3},{"k":"version","v":5}]'
# The column the latest schema step added (v5): its exact shape on each side (D6a changes no schema, so it is present on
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
CURSOR_STATEMENT="INSERT INTO cursors (handle, grant_id, tool, qhash, state, expires_at) VALUES ('rehearsal-cursor-0001', 'g', 't', 'h', '{}', ?)"
CURSOR_EXPIRES="4102444800000"                                        # far in the future: no sweep may remove it
CURSORS_Q="SELECT handle, grant_id, tool, qhash, state FROM cursors"
CURSORS_WRITTEN='[{"handle":"rehearsal-cursor-0001","grant_id":"g","tool":"t","qhash":"h","state":"{}"}]'
CONTROL_ROW_Q="SELECT * FROM control"                                # the WHOLE control row, every column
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

# start_worker NAME TREE: `wrangler dev` of TREE against the shared store; waits until it answers.
start_worker() {
  name="$1"
  tree="$2"
  CONFIG="$WORK/$name.wrangler.jsonc"
  LOG="$WORK/$name.log"
  # The paths go into a JSON string (and a process-name match): a double quote, a backslash or a newline cannot be written
  # there safely, so such a path is refused. `&`, `#` (the delimiter) and any other character special in a sed
  # replacement are escaped.
  for v in "$tree" "$WORK" "$HOST"; do
    case "$v" in
      *'"'* | *'\'* | *$'\n'*) fail "the path or host name '$v' contains a double quote, a backslash or a newline; use a plain directory (set TMPDIR / REHEARSAL_CURRENT_TREE)" ;;
    esac
  done
  tree_sed="$(printf '%s' "$tree" | sed -e 's/[\\&#]/\\&/g')"
  host_sed="$(printf '%s' "$HOST" | sed -e 's/[\\&#]/\\&/g')"
  sed -E -e "s#\"main\": *\"src/index.ts\"#\"main\": \"$tree_sed/src/index.ts\"#" \
      -e "s#\"pattern\": *\"[^\"]*\"#\"pattern\": \"$host_sed\"#" \
      -e '/"\$schema"/d' "$tree/wrangler.jsonc" > "$CONFIG"
  grep -qF -- "\"main\": \"$tree/src/index.ts\"" "$CONFIG" || fail "could not rewrite main in $tree/wrangler.jsonc"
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
    expect_sql "$CURSORS_Q" "$CURSORS_WRITTEN"
  else
    expect_sql "$ADDED_VALUE_Q" "$ADDED_VALUE"
  fi
  expect_sql "$CONTROL_Q" "$CONTROL_1"
  expect_sql "$LOCK_Q" "$LOCKS_1"
  expect_sql "SELECT count(*) AS n FROM linked_accounts" '[{"n":0}]'
  if [ -n "${SCHEMA_2:-}" ]; then expect_sql "$SCHEMA_Q" "$SCHEMA_2"; fi
}

# --- 1/4: the previous code on an empty store ------------------------------------------------------------------------
STEP="1/4 ($PREVIOUS_LABEL on an empty store)"
start_worker previous-first "$PREV"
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
CONTROL_1="$(sql "$CONTROL_Q")"
case "$CONTROL_1" in '[{"u":1,"k":1,'*) ;; *) fail "the control row lacks the WebAuthn user id or the challenge key: $CONTROL_1" ;; esac
LOCKS_1="$(sql "$LOCK_Q")"
case "$LOCKS_1" in *'"scope":"setup","locked":1'*) ;; *) fail "no setup lockout was stored: $LOCKS_1" ;; esac
say "step $STEP: OK (schema $PREVIOUS_SCHEMA, min_reader 3, $ADDED_PREVIOUS_TEXT; challenge key, WebAuthn user id and a setup lockout stored)"

# --- 2/4: this code opens the previous code's store --------------------------------------------------------------------
STEP="2/4 ($CURRENT_LABEL opens the $PREVIOUS_LABEL store)"
start_worker current-first "$CURRENT_TREE"
check_reads
stop_worker
check_current_store
SCHEMA_2="$(sql "$SCHEMA_Q")"
# The owner's choice, as the owner page stores it: a non-default value, written while no Worker runs; then the whole row.
ROW_BEFORE_WRITE="$(sql "$CONTROL_ROW_Q")"
write_sql "$WRITE_STATEMENT" "$WRITE_VALUE"
# A cursor row, as D6a's cursorPut leaves one (the previous code never reads the table; the new code must keep the row).
expect_sql "$CURSORS_Q" '[]'
write_sql "$CURSOR_STATEMENT" "$CURSOR_EXPIRES"
expect_sql "$ADDED_VALUE_Q" "$WRITTEN_VALUE"
ROW_2="$(sql "$CONTROL_ROW_Q")"
[ "$ROW_2" != "$ROW_BEFORE_WRITE" ] || fail "writing $WRITE_VALUE left the control row unchanged: $ROW_2"
check_current_store
say "step $STEP: OK (schema $CURRENT_SCHEMA, min_reader 3, $ADDED_TEXT then $WRITTEN_TEXT; the $PREVIOUS_LABEL rows read back unchanged; the whole control row is the snapshot taken after the write)"

# --- 3/4: the one-step rollback ----------------------------------------------------------------------------------------
STEP="3/4 ($PREVIOUS_LABEL reopens the $CURRENT_SCHEMA store: the one-step rollback)"
start_worker previous-rollback "$PREV"
check_reads
expect_post /setup/options '{"setupToken":"wrong-token"}' 429 '"error":"locked"'
stop_worker
check_current_store
say "step $STEP: OK (opened, read the same rows, wrote no schema change; every column of the control row unchanged, $WRITTEN_TEXT kept)"

# --- 4/4: roll forward again -------------------------------------------------------------------------------------------
STEP="4/4 ($CURRENT_LABEL reopens the store: roll forward again)"
start_worker current-again "$CURRENT_TREE"
check_reads
stop_worker
check_current_store
say "step $STEP: OK (nothing re-ran, nothing lost: the whole control row is still the snapshot)"

STEP="end"
if [ "$HAD_DOT_WRANGLER" = 0 ] && [ -e "$ROOT/.wrangler" ]; then fail "wrangler created $ROOT/.wrangler"; fi
say "OK — $PREVIOUS_LABEL -> $CURRENT_LABEL -> $PREVIOUS_LABEL -> $CURRENT_LABEL on one persisted store ($PREVIOUS_REF -> $CURRENT_TREE)"
