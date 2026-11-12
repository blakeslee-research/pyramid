#!/usr/bin/env bash
# Checked deploy of the `pyramid` Worker (`pnpm deploy:checked`; docs/DEPLOY.md, "Checked deploy").
#
# It runs, in order, the commands the owner used to type by hand before a deploy, and stops at the first failure:
#
#   0  repository root, tools, branch / HEAD, clean working tree
#   1  local checks: frozen install, typecheck, unit tests (the two known placeholder failures are accepted, nothing
#      else), e2e, config self-check, boot check, rollback rehearsal, `wrangler deploy --dry-run` build
#   2  live state (read-only): `wrangler deployments status` / `list`; the CURRENT live version id is the rollback target
#   3  the exact UTC time
#   4  summary, the things only a human can do before deploying, and the word `deploy` typed to continue
#   5  `wrangler deploy --durable-objects-code-update-mode immediate`   <- the ONLY command that changes anything remote
#   6  status again, the post-deploy verification list, and the exact one-step rollback command
#
# It never rolls back by itself. It does not replace the human verification afterwards (passkey sign-in first).
#
#   pnpm deploy:checked                       # or: bash scripts/deploy-checked.sh
#   pnpm deploy:checked --checks-only         # steps 0-1 only: no Cloudflare calls at all
#   pnpm deploy:checked --yes                 # do not ask for the confirmation word (stdin must still be a terminal
#                                             # if the version id has to be typed)
#   pnpm deploy:checked --skip-boot --skip-rehearsal
#
# The log goes to .wrangler/deploy-logs/ (git-ignored). Command output is logged verbatim; the script's own lines and
# each command's start and end carry a UTC timestamp. The script handles no secrets and never prints the environment.
#
# Testing: there is deliberately no test-only switch. The script calls `pnpm`, so a test puts a stub `pnpm` first on
# PATH (one that records its arguments and fakes `exec wrangler ...`); nothing in the production path changes.
#
# Portable: bash 3.2 (macOS /bin/bash) and bash 5.x, BSD or GNU userlands. No bash-4 features, no GNU-only options.
set -eu
set -o pipefail

CHECKS_ONLY=0
ASSUME_YES=0
SKIP_BOOT=0
SKIP_REHEARSAL=0

# The two vitest failures that are expected today: both are placeholder checks in test/security/config.test.ts that
# fail only because wrangler.jsonc holds the owner's real values. Anything else failing stops the deploy.
KNOWN_FAIL_FILE="test/security/config.test.ts"
KNOWN_FAIL_1="wrangler.jsonc (SEC-40, SEC-31, U-10) ships every value the owner must replace as the obvious, non-validating placeholder REPLACE_ME"
KNOWN_FAIL_2="wrangler.jsonc (SEC-40, SEC-31, U-10) the shipped vars, unedited (even with the secrets set), fail closed: no family effective, problems reported, nothing throws"

usage() {
  cat <<'EOF'
Usage: pnpm deploy:checked [flags]      (or: bash scripts/deploy-checked.sh [flags])

Runs the pre-deploy checks, shows the live deployment and records the rollback
target and the UTC time, asks for confirmation, deploys with immediate Durable
Object code updates, then prints the verification steps and the exact one-step
rollback command. It never rolls back by itself.

Flags:
  --checks-only     run the working-tree check and the local checks, then stop.
                    Nothing is deployed and Cloudflare is not contacted.
  --yes             do not ask for the word 'deploy' (the checks still run and
                    must pass; a version id that cannot be read from wrangler
                    still has to be typed, so that case needs a terminal)
  --skip-boot       skip `pnpm run test:boot`
  --skip-rehearsal  skip `pnpm test:rehearsal`
  --help            show this text

With pnpm, put the flags after the script name: pnpm deploy:checked --checks-only
Without --checks-only and --yes, standard input must be a terminal.
EOF
}

# --- messages and the log ----------------------------------------------------------------------------------------------
TMP=""
LOG=""
LOG_NOTE=""
FINISHED=0         # 1 once the script ended on purpose (success, --help, --checks-only): no failure footer
DEPLOY_STARTED=0   # 1 from just before the deploy command: from then on a failure may mean the deploy happened
LIVE_ID=""         # the version id that is live before the deploy (the rollback target), once known

now() { date -u +%FT%TZ; }
logonly() { if [ -n "$LOG" ]; then printf '%s %s\n' "$(now)" "$*" >>"$LOG"; fi; }
say() { printf '%s\n' "$*"; logonly "$*"; }
warn() { printf '%s\n' "$*" >&2; logonly "$*"; }
# A multi-line block from standard input: terminal and log.
say_block() { if [ -n "$LOG" ]; then tee -a "$LOG"; else cat; fi; }
# A fatal error: the message, then the footer from the EXIT trap (which says whether anything may have been deployed).
fail() {
  warn ""
  warn "ERROR: $*"
  exit 1
}

# shellcheck disable=SC2329  # runs through the EXIT trap below
on_exit() {
  rc=$?
  trap - EXIT
  if [ -n "$TMP" ]; then rm -rf "$TMP"; fi
  if [ "$rc" -ne 0 ] && [ "$FINISHED" -eq 0 ]; then
    if [ "$DEPLOY_STARTED" -eq 0 ]; then
      warn ""
      warn "NOTHING WAS DEPLOYED. (exit $rc)"
    else
      warn ""
      warn "THE DEPLOY MAY HAVE HAPPENED (exit $rc). Do not assume it did not. Run:"
      warn "    pnpm exec wrangler deployments status"
      warn "and sign in on the owner page with a passkey. If the deploy did happen and the sign-in fails, roll back"
      warn "ONE step (this script has NOT done so), to the version that was live before:"
      warn "    pnpm exec wrangler rollback ${LIVE_ID:-<version-id>} --durable-objects-code-update-mode immediate"
    fi
    if [ -n "$LOG" ]; then printf 'Log: %s\n' "$LOG" >&2; fi
  fi
  exit "$rc"
}
# shellcheck disable=SC2329  # runs through the INT and TERM traps below
on_signal() { warn ""; warn "Interrupted."; exit "$1"; }
trap on_exit EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

# Runs a command with its output (stdout and stderr) on the terminal, in the log and in $LAST_OUT; returns its status.
LAST_OUT=""
run() {
  logonly "\$ $*"
  set +e
  "$@" 2>&1 | tee "$LAST_OUT" | tee -a "$LOG"
  rc=${PIPESTATUS[0]}
  set -e
  logonly "exit status $rc: $*"
  return "$rc"
}

# --- arguments -----------------------------------------------------------------------------------------------------------
for arg in "$@"; do
  case "$arg" in
    --checks-only) CHECKS_ONLY=1 ;;
    --yes) ASSUME_YES=1 ;;
    --skip-boot) SKIP_BOOT=1 ;;
    --skip-rehearsal) SKIP_REHEARSAL=1 ;;
    --help | -h) usage; FINISHED=1; exit 0 ;;
    --) ;; # `pnpm deploy:checked -- --yes` may pass the separator through
    *) usage >&2; fail "unknown flag: $arg" ;;
  esac
done

# A deploy needs a person at the keyboard unless --yes; fail now rather than after twenty minutes of checks.
if [ "$CHECKS_ONLY" -eq 0 ] && [ "$ASSUME_YES" -eq 0 ] && [ ! -t 0 ]; then
  fail "standard input is not a terminal and --yes was not given: refusing to deploy. (Use --checks-only for the checks alone.)"
fi

# --- step 0: where, with what, from which commit ------------------------------------------------------------------------
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
for tool in git node pnpm date mktemp tee grep; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required but was not found on PATH"
done
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail "$ROOT is not a git checkout"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/deploy-checked.XXXXXX")"
LAST_OUT="$TMP/last-output.txt"

# The log lives in .wrangler/ because git ignores it; if that were ever not so, use a directory outside the repository.
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_DIR="$ROOT/.wrangler/deploy-logs"
if ! git check-ignore -q ".wrangler/deploy-logs/x.log" 2>/dev/null; then
  LOG_DIR="${TMPDIR:-/tmp}/pyramid-deploy-logs"
  LOG_NOTE="(.wrangler/ is not git-ignored in this checkout, so the log is outside the repository)"
fi
(umask 077 && mkdir -p "$LOG_DIR") || fail "cannot create the log directory $LOG_DIR"
LOG="$LOG_DIR/deploy-checked-$STAMP.log"
(umask 077 && : >"$LOG") || fail "cannot create the log file $LOG"

say "deploy-checked: started $(now)"
say "log: $LOG${LOG_NOTE:+ $LOG_NOTE}"
say ""

BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
COMMIT="$(git rev-parse HEAD)"
SUBJECT="$(git log -1 --format=%s)"
say "branch: $BRANCH"
say "commit: $(git rev-parse --short=12 HEAD) $SUBJECT"
say "full:   $COMMIT"
DIRTY="$(git status --porcelain)"
if [ -n "$DIRTY" ]; then
  say "$DIRTY"
  fail "the working tree is not clean (changes listed above). A deploy must come from a committed state: commit or remove them first."
fi
say "working tree: clean"

# --- step 1: local checks ------------------------------------------------------------------------------------------------
SKIPPED=""
STEP_N=0
begin_step() { STEP_N=$((STEP_N + 1)); say ""; say "== check $STEP_N: $1"; }
# check <name> <command...>: stop at the first failure, naming the step.
check() {
  name="$1"
  shift
  begin_step "$name"
  rc=0
  run "$@" || rc=$?
  if [ "$rc" -ne 0 ]; then fail "check failed: $name (exit $rc). The output is above and in the log."; fi
  say "ok: $name"
}

# Reads vitest's JSON report and accepts it only if every failed test is one of the two known ones, in the known file.
# Exit 0: acceptable (prints a summary). Exit 1: not acceptable (prints why). Written for the JSON reporter's shape
# (testResults[].assertionResults[]); anything it does not recognise is a failure, never a pass.
VITEST_JUDGE='
const fs = require("fs"), path = require("path");
const [reportPath, knownFile, name1, name2, exitStatus] = process.argv.slice(1);
const known = new Set([name1, name2]);
const bad = (why) => { console.log("unit tests: NOT acceptable: " + why); process.exit(1); };
let r;
try { r = JSON.parse(fs.readFileSync(reportPath, "utf8")); } catch (e) { bad("no readable JSON report (the run did not complete): " + e.message); }
if (!r || !Array.isArray(r.testResults) || r.testResults.length === 0) bad("the report has no test files");
if (!(r.numTotalTests > 0)) bad("the report has no tests");
const counted = ["numPassedTests", "numFailedTests", "numPendingTests", "numTodoTests"].reduce((n, k) => n + (r[k] || 0), 0);
if (counted !== r.numTotalTests) bad("the report counts do not add up (" + counted + " of " + r.numTotalTests + "): the run did not complete");
const problems = [], seenKnown = new Set();
let failedAssertions = 0, assertions = 0;
for (const f of r.testResults) {
  const rel = path.relative(process.cwd(), f.name).split(path.sep).join("/");
  const results = Array.isArray(f.assertionResults) ? f.assertionResults : [];
  assertions += results.length;
  const failed = results.filter((a) => a.status === "failed");
  failedAssertions += failed.length;
  for (const a of results) if (!["passed", "failed", "pending", "skipped", "todo", "disabled"].includes(a.status)) problems.push(rel + ": unknown test status " + a.status + " for: " + a.fullName);
  if (f.status !== "passed" && f.status !== "failed") problems.push(rel + ": file status is " + f.status);
  if (f.status === "failed" && failed.length === 0) problems.push(rel + ": the file failed but no test in it did (a failure outside a test, such as an import error): " + (f.message || "no message"));
  if (f.status === "passed" && failed.length > 0) problems.push(rel + ": the file passed but contains failed tests");
  for (const a of failed) {
    if (rel === knownFile && known.has(a.fullName)) seenKnown.add(a.fullName);
    else problems.push("UNEXPECTED failure in " + rel + ": " + a.fullName);
  }
}
// vitest exits 0 when nothing failed and 1 when something did; any disagreement with the report means something
// else went wrong (for example an error outside the tests).
if (exitStatus === "0" && failedAssertions > 0) problems.push("vitest exited 0 although the report lists failures");
if (exitStatus === "1" && failedAssertions === 0) problems.push("vitest exited 1 although the report lists no failed test (an error outside the tests?)");
if (assertions !== r.numTotalTests) problems.push("the files list " + assertions + " tests but the report says " + r.numTotalTests);
if (failedAssertions !== r.numFailedTests) problems.push("the files list " + failedAssertions + " failed tests but the report says " + r.numFailedTests);
if (problems.length > 0) bad("\n  " + problems.join("\n  "));
console.log("unit tests: " + r.numPassedTests + " passed, " + r.numFailedTests + " failed of " + r.numTotalTests + " in " + r.testResults.length + " files");
if (seenKnown.size === 0) console.log("unit tests: no failures");
else console.log("unit tests: only the " + seenKnown.size + " known placeholder failure(s) in " + knownFile + " (accepted):\n  " + Array.from(seenKnown).join("\n  "));
'

check_unit_tests() {
  begin_step "unit tests (pnpm test; only the two known placeholder failures are accepted)"
  report="$TMP/vitest-report.json"
  rc=0
  run pnpm test --reporter=default --reporter=json --outputFile.json="$report" || rc=$?
  # vitest exits 0 (all passed) or 1 (something failed); anything else, such as a crash, is a failure by itself.
  if [ "$rc" -gt 1 ]; then fail "check failed: unit tests (vitest exited $rc, so the run did not complete)."; fi
  # Errors outside any test (unhandled rejections) make vitest exit non-zero with every test passing or failing as
  # usual, so the JSON report alone would hide them.
  if grep -Eq 'Unhandled (Errors?|Rejections?)' "$LAST_OUT"; then
    fail "check failed: unit tests reported unhandled errors (see the output above)."
  fi
  verdict=0
  # The judge also checks vitest's exit status ($rc) against the report.
  node -e "$VITEST_JUDGE" "$report" "$KNOWN_FAIL_FILE" "$KNOWN_FAIL_1" "$KNOWN_FAIL_2" "$rc" >"$TMP/judge.txt" 2>&1 || verdict=$?
  say_block <"$TMP/judge.txt"
  if [ "$verdict" -ne 0 ]; then fail "check failed: unit tests (a failure other than the two known ones, or the run did not complete)."; fi
  say "ok: unit tests"
}

check "frozen install (pnpm install --frozen-lockfile)" pnpm install --frozen-lockfile
check "typecheck (pnpm typecheck)" pnpm typecheck
check_unit_tests
check "end-to-end tests (pnpm test:e2e)" pnpm test:e2e
check "config self-check (pnpm check:config)" pnpm check:config
if ! grep -Eq '(^|[^0-9])0 problems' "$LAST_OUT"; then
  fail "check failed: config self-check did not report '0 problems' (see the output above)."
fi
say "config self-check reports 0 problems"
if [ "$SKIP_BOOT" -eq 1 ]; then
  say ""; say "== SKIPPED (--skip-boot): boot check"
  SKIPPED="$SKIPPED boot-check"
else
  check "boot check (pnpm run test:boot)" pnpm run test:boot
fi
if [ ! -f test/e2e/rollback-rehearsal.sh ]; then
  say ""; say "== not applicable: test/e2e/rollback-rehearsal.sh does not exist in this checkout"
elif [ "$SKIP_REHEARSAL" -eq 1 ]; then
  say ""; say "== SKIPPED (--skip-rehearsal): rollback rehearsal"
  SKIPPED="$SKIPPED rollback-rehearsal"
else
  check "rollback rehearsal (pnpm test:rehearsal; FAIL means do not deploy)" pnpm test:rehearsal
fi
# --dry-run builds the bundle and does not contact Cloudflare. Metrics are switched off for this one command so that
# --checks-only really makes no outbound call to Cloudflare.
check "build check (wrangler deploy --dry-run)" env WRANGLER_SEND_METRICS=false pnpm exec wrangler deploy --dry-run --outdir "$TMP/dry-run-build"

say ""
say "== all local checks passed"
if [ -n "$SKIPPED" ]; then say "   SKIPPED by flag:$SKIPPED"; fi

if [ "$CHECKS_ONLY" -eq 1 ]; then
  say ""
  say "Checks passed, nothing deployed (--checks-only: no Cloudflare calls were made)."
  say "Log: $LOG"
  FINISHED=1
  exit 0
fi

# --- step 2: the live state (read-only) --------------------------------------------------------------------------------
say ""
say "== live state (read-only Cloudflare queries)"
status_rc=0
run pnpm exec wrangler deployments status || status_rc=$?
say ""
run pnpm exec wrangler deployments list || true   # its failure is handled through the JSON cross-check below

# The rollback target is read from `deployments status --json` (wrangler 4.160 prints the raw API object for the latest
# deployment: { id, source, strategy, author_email, created_on, versions: [ { version_id, percentage } ] }) and
# cross-checked against `deployments list --json` (an array of such objects; wrangler sorts the human list oldest
# first, so the newest is picked by created_on). The id is accepted only if exactly one version carries 100% of the
# traffic, and, when the list could be read too, the two agree. Otherwise the owner must type it: never a guess.
# Parses stdout that may carry stray text around the JSON: tries the whole file, then first-brace to last-brace.
LIVE_JUDGE='
const fs = require("fs");
const [statusPath, listPath] = process.argv.slice(1);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const parse = (p, open, close) => {
  let t; try { t = fs.readFileSync(p, "utf8"); } catch (e) { return undefined; }
  try { return JSON.parse(t); } catch (e) { /* fall through */ }
  const a = t.indexOf(open), b = t.lastIndexOf(close);
  if (a < 0 || b <= a) return undefined;
  try { return JSON.parse(t.slice(a, b + 1)); } catch (e) { return undefined; }
};
const single = (d) => {
  if (!d || typeof d !== "object" || !Array.isArray(d.versions) || d.versions.length === 0) return { why: "no versions in the deployment" };
  if (d.versions.length !== 1) return { why: d.versions.length + " versions are serving traffic (a gradual or split deployment?)", gradual: true };
  const v = d.versions[0];
  if (!v || typeof v.version_id !== "string" || !UUID.test(v.version_id)) return { why: "the version id is not in the expected form" };
  if (v.percentage !== 100) return { why: "the one version carries " + v.percentage + "% of traffic, not 100%", gradual: true };
  return { id: v.version_id.toLowerCase(), created: d.created_on };
};
const out = (s) => { console.log(s); process.exit(0); };
const status = parse(statusPath, "{", "}");
if (status === undefined) out("NOID the status output is not readable JSON");
const s = single(status);
if (!s.id) out((s.gradual ? "GRADUAL " : "NOID ") + "status: " + s.why);
const list = parse(listPath, "[", "]");
if (!Array.isArray(list) || list.length === 0) out("ID " + s.id + " (cross-check with the deployment list was not possible)");
const newest = list.slice().sort((x, y) => String(x.created_on).localeCompare(String(y.created_on))).pop();
const l = single(newest);
if (!l.id) out((l.gradual ? "GRADUAL " : "NOID ") + "list: " + l.why);
if (l.id !== s.id) out("NOID status says " + s.id + " but the newest entry of the list says " + l.id);
out("ID " + s.id + " (status and list agree)");
'

LIVE_ID_SOURCE=""
GRADUAL_WARNING=""
status_json="$TMP/status.json"
list_json="$TMP/list.json"
: >"$status_json"; : >"$list_json"
logonly "\$ pnpm exec wrangler deployments status --json   (stdout only; for the id)"
pnpm exec wrangler deployments status --json >"$status_json" 2>>"$LOG" || logonly "deployments status --json exited non-zero"
logonly "\$ pnpm exec wrangler deployments list --json   (stdout only; for the id)"
pnpm exec wrangler deployments list --json >"$list_json" 2>>"$LOG" || logonly "deployments list --json exited non-zero"
{ printf '%s\n' "--- status --json (raw) ---"; cat "$status_json"; printf '%s\n' "--- list --json (raw) ---"; cat "$list_json"; } >>"$LOG"
verdict_line=""
if [ "$status_rc" -eq 0 ]; then
  verdict_line="$(node -e "$LIVE_JUDGE" "$status_json" "$list_json" 2>>"$LOG" || true)"
else
  verdict_line="NOID 'wrangler deployments status' failed (exit $status_rc)"
fi
logonly "live id parse: $verdict_line"
case "$verdict_line" in
  "ID "*)
    LIVE_ID="$(printf '%s' "$verdict_line" | cut -d' ' -f2)"
    LIVE_ID_SOURCE="read from wrangler's JSON output $(printf '%s' "$verdict_line" | cut -d' ' -f3-)"
    ;;
  "GRADUAL "*)
    GRADUAL_WARNING="${verdict_line#GRADUAL }"
    ;;
esac

if [ -z "$LIVE_ID" ]; then
  say ""
  say "!! The current version id could NOT be determined automatically (${verdict_line#* })."
  say "!! The raw wrangler output is above and in the log. Nothing has been guessed."
  if [ -n "$GRADUAL_WARNING" ]; then
    say "!! WARNING: the live deployment may be a gradual / split rollout. This Worker must never run that way:"
    say "!! do NOT deploy on top of it. Resolve it first (docs/DEPLOY.md, 'Rolling back')."
  fi
  if [ ! -t 0 ]; then
    fail "the rollback target is unknown and standard input is not a terminal, so it cannot be typed."
  fi
  say "Type the version id of the version that is live NOW (the rollback target), or press Enter to abort."
  printf 'version id: '
  typed=""
  read -r typed || typed=""
  logonly "(owner typed a version id: '$typed')"
  case "$typed" in
    "") fail "aborted: no version id entered." ;;
  esac
  case "$typed" in
    ????????-????-????-????-????????????) ;;
    *) fail "aborted: '$typed' does not look like a version id (expected 36 characters, e.g. 01234567-89ab-cdef-0123-456789abcdef)." ;;
  esac
  case "$typed" in
    *[!0-9a-fA-F-]*) fail "aborted: '$typed' contains characters that cannot be in a version id." ;;
  esac
  LIVE_ID="$typed"
  LIVE_ID_SOURCE="typed by the owner (could not be determined automatically)"
fi

# --- step 3: the exact UTC time ----------------------------------------------------------------------------------------
UTC_TIME="$(date -u +%FT%TZ)"

# --- step 4: summary, human pre-deploy steps, confirmation --------------------------------------------------------------
say ""
say_block <<EOF
==================================================================================================
 READY TO DEPLOY
   commit:           $(git rev-parse --short=12 HEAD) $SUBJECT   (branch $BRANCH)
   rollback target:  $LIVE_ID
                     ($LIVE_ID_SOURCE)
   UTC time:         $UTC_TIME
   log file:         $LOG
==================================================================================================

Before deploying, do these yourself (only you can):
  1. Run the AI client's account-information tool and SAVE its output. After the deploy it must match.
  2. Open the owner page and note the storage-schema line, and the audit and backup counts.
  3. For a storage-schema step: confirm that no gradual rollout is in progress and that this is ONE full
     deployment. The deployment status shown above must list exactly one version at (100%).
EOF
if [ -n "$GRADUAL_WARNING" ]; then
  say "  !! The status shows more than one version ($GRADUAL_WARNING)."
fi
if [ "${SKIPPED:-}" != "" ]; then say ""; say "NOTE: skipped by flag:$SKIPPED"; fi

# The tree must still be what was checked (the checks must not have changed it, and nobody committed meanwhile).
if [ "$(git rev-parse HEAD)" != "$COMMIT" ]; then fail "HEAD changed while the checks ran (was $COMMIT)."; fi
if [ -n "$(git status --porcelain)" ]; then fail "the working tree changed while the checks ran:
$(git status --porcelain)"; fi

if [ "$ASSUME_YES" -eq 1 ]; then
  say ""
  say "--yes given: not asking for confirmation."
else
  say ""
  printf "Type the word 'deploy' to deploy now (anything else aborts): "
  answer=""
  read -r answer || answer=""
  logonly "(owner typed: '$answer')"
  if [ "$answer" != "deploy" ]; then fail "aborted: the confirmation word was not typed."; fi
fi

# --- step 5: deploy (the only command that changes anything remote) ------------------------------------------------------
# Re-stamped here: the confirmation may have taken minutes, and this is the time that matters if a restore is ever needed.
UTC_TIME="$(date -u +%FT%TZ)"
say ""
say "== deploying at $UTC_TIME"
DEPLOY_STARTED=1
deploy_rc=0
run pnpm exec wrangler deploy --durable-objects-code-update-mode immediate || deploy_rc=$?
if [ "$deploy_rc" -ne 0 ]; then
  fail "the deploy command exited $deploy_rc. THE DEPLOY MAY HAVE HAPPENED even though it reported a failure."
fi
say "the deploy command finished (exit 0)"

# --- step 6: after the deploy --------------------------------------------------------------------------------------------
say ""
say "== deployment status after the deploy"
after_rc=0
run pnpm exec wrangler deployments status || after_rc=$?
if [ "$after_rc" -ne 0 ]; then
  warn "WARNING: 'wrangler deployments status' failed after the deploy (exit $after_rc). Run it yourself."
fi

ROLLBACK_CMD="pnpm exec wrangler rollback $LIVE_ID --durable-objects-code-update-mode immediate"
say ""
say_block <<EOF
==================================================================================================
 DEPLOYED. It is NOT verified yet. Check, in this order (stop and roll back at the first real failure):
   1. Sign in on the owner page with a passkey. THIS FIRST.
   2. The owner page's storage-schema line reads what this release should show (for D3:
      'Storage schema v4 (oldest compatible code: v3; this code: v4)').
   3. The AI client's account information matches the copy you saved before the deploy.
   4. A mail search returns results.
   5. A test draft can be created.
   6. The Worker's logs show no 'bridge-state:' errors.

 To undo, ONE step only, back to the version that was live before this deploy (copy and paste):

   $ROLLBACK_CMD

 A rollback is ONE step only. Never roll back further than the version above, and never use split or gradual
 deployments. After a rollback, sign in with a passkey to check that the bridge works.
 This script does not roll back by itself.

   deployed from:    $(git rev-parse --short=12 HEAD) $SUBJECT
   rollback target:  $LIVE_ID
   UTC time recorded immediately before the deploy: $UTC_TIME
   log file:         $LOG
==================================================================================================
EOF
FINISHED=1
exit 0
