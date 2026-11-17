// The randomized comparison of the live calendar facade (src/calendar/service.ts, the new side) with the frozen old service
// (test/oracle/calendar-service-head.ts, src/calendar/service.ts at commit e06082c with its CalDAV module, DAV client and
// discovery frozen beside it), through test/unit/calendar/differential-harness.ts, whose header says what one comparison
// drives and records, how the generator and its realistic layer work, how the judge and the independent detector read
// the old side, and what the comparison cannot see. Every recorded field is compared exactly: state calls, egress calls,
// wire requests, the result or error (and the rendered error), log lines, the after-state, random draws and the merged
// timeline. Anything not admitted into a declared class below is unclassified and fails.
//
// Declared differences, each pinned per shape in every budget and per FULL seed (DECLARED_SHAPES; every shape's sentence
// is in its class's reason, harness DECLARED_CLASSES):
//  - D-CAL-REFUSED: the old code sent a request, or followed a write's redirect to a hop, that the enforcing path refuses,
//    judged by the product's own checker, handles and hop re-check (never under a rule of the three legacy spellings,
//    which must keep working, nor the ceiling's rule), in a CLOSED list of combinations of path source, route and rule:
//    (i) the cached home of another shape, its listing (home-list, path_unmatched); (ii) a client id: a nested calendar's
//    probe (calendar-probe, path_unmatched), a dot-named calendar's probe (calendar-probe, path_unmatched, dot-calendar),
//    an event named with a leading dot (event-get, path_unmatched) or an encoded control character (event-get,
//    path_encoded_control), a name one guard of the legacy spellings refuses (event-get or calendar-probe;
//    path_percent_invalid R2 a-e, path_double_encoding R4 a-e); (iii) a write redirected to another path, owner, account's
//    home or the contacts host (event-create, event-put, event-delete; redirect_refused); (iv) a calendar the server itself
//    listed with a leading dot, an encoded control character or a guard-refused name: its query (events-query; the whole
//    listing fails) or, as the default calendar of a create, its probe; (v) the server's entity tag with a C1 control
//    character passed back in an update's If-Match (event-put, header_value_control). (i) and (ii) also with the breaker
//    open (the old code answered circuit_open), failing (it answered the storage failure's internal error), opened under
//    an older credential (its check reset the breaker; the new side leaves that to the next call that reaches the
//    transport), or with the call's deadline already passed (the old code's deadline test came first:
//    upstream_unavailable{deadline}).
//  - D-CAL-INSPECTED: the participants inspector refuses an event body the old code wrote, in one of its strict shapes
//    (D1 a hidden participant line that carries an address, D2 a property name outside [A-Za-z0-9_.-], D3 a grouped
//    participant, D4 a malformed BEGIN or END, D5 participant parameters outside the grammar, D6 a backslash escape in a
//    VALUE=TEXT participant, D7 a participant in a nested VEVENT, D8 an EMAIL alarm left in the body the old code wrote,
//    D9 a line over 100 parameters, D9S a response whose snapshot holds such a line, D10 a hidden BEGIN; D1 and D10 also
//    in the fold reading), only when the real inspector and the independent detector agree on the shape; normally after
//    the old write completed, and under Dn:old-write-refused:<old code> when the server refused that write (non-2xx).
//  - D-CAL-CEILING: a listing of events over more than 996 event calendars goes past the per-call ceiling of 1,000 logical
//    requests (one deterministic scenario).
// Each shape's new side must end with exactly the literal error (code, detail, tool payload, rendered error) and the one
// refusal line, with everything before the cut identical and the after-state as the after-state rule allows.
//
// Budgets. The number of comparisons of a random run depends on the seeds and the generator ONLY (a case draws its fault
// variants before it runs; their positions are taken modulo the old side's request or state-call count; the realistic
// layer draws from forks), so the sizes of both budgets are pinned literally and also re-derived from the generator alone
// by the test 'the budgets' sizes', which also checks in every DEFAULT run that the stated FULL totals are the sums of the
// per-seed pins.
//  - DEFAULT (part of the normal unit suite): the first 400 random cases of each of the first 3 seeds (chunks 0 and 1
//    and the first 80 cases of chunk 2 of each seed's FULL run) with their fault variants (1,660 comparisons), then the
//    coverage scenarios (1,413: every path of the old service, every fan-out maximum, a fault sweep of every tool, the
//    realistic shapes with every tool over every path form, every strict shape and the hidden folds, every refusal
//    combination, the legacy guards and the literal-percent names, the redirects and the ceiling; D6b: the etag bound's
//    edges, 12): 3,085 in all.
//      node_modules/.bin/vitest run --maxWorkers=1 test/unit/calendar/facade-differential.test.ts
//  - FULL (opt-in): 6 seeds x 10 chunks x 160 random cases with their fault variants (random cases only; 13,738 in all),
//    ONE SEED PER PROCESS, each seed asserting its own pinned counts:
//      for n in 1 2 3 4 5 6; do VITE_CAL_DIFF_FULL=1 node_modules/.bin/vitest run --maxWorkers=1 --no-fsModuleCache \
//        -t "seed $n of 6" test/unit/calendar/facade-differential.test.ts || break; done
//    The variable is read through import.meta.env, which vitest inlines into this file when it transforms it (the tests
//    run inside the Workers runtime, where there is no process environment), and only names starting with VITE_ are
//    inlined. vitest caches transformed files, so --no-fsModuleCache is REQUIRED with the variable: without it the
//    variable is ignored when this file's transform is cached, and when it is not, the FULL budget is cached into the
//    transform and later plain runs run it until this file changes. The totals test needs all six seeds in one process
//    and is left out by the -t filter (the stated totals are checked in every DEFAULT run anyway).
// Run DEFAULT after any change to the calendar facade, the calendar category, the CalDAV connectors, the calendar call
// entry, the DAV transport, the handles, the request checker or the participants inspector, and one FULL seed per process
// before handing such a change off.
import { describe, expect, it } from 'vitest';
import type { AppDeps } from '../../../src/core/context';
import { BridgeError } from '../../../src/core/errors';
import { secretFingerprint } from '../../../src/core/secrets';
import type { CalendarService } from '../../../src/core/services';
import { INSPECTORS, runInspector, runParser } from '../../../src/gateway/inspect';
import { describeToolSide, resetToolSideStats, TOOL_SIDE, toolSideStats } from '../gateway/tool-sides';
import {
  C1_ETAG, capLine, classify, compareCase, CORE_FORMS, coverageScenarios, DAV_FAULTS, DECLARED_CLASSES, DECLARED_SHAPES, DEFAULT_CASES_PER_SEED,
  describeStats, detectStrictShape, errorOutcome, EXPECTED_ERRORS, EXPECTED_OUTCOMES, FULL_CASES_PER_CHUNK, FULL_CHUNKS_PER_SEED, genCase, GUARD_CALENDARS,
  GUARD_ITEMS, guardRuleOf, judgeOldSide, NO_FAULTS, PERCENT_CALENDARS, PERCENT_ITEMS, PLAN_FAN_OUT, plannedSize, realisticCell,
  REALISTIC_FORMS, REALISTIC_OPS, REC_FIELDS, REFUSED_COMBINATIONS, REQUEST_JUDGE, REQUESTS_PER_CALL, rng, runCase, runDefaultSeed, runOnce,
  runRandomChunk, runScenario, scDav, SEEDS, sid, STATE_FAULTS, Stats, TOOLS, type Adapter, type CaseSpec, type Classifier, type DeclaredId,
  type Detector, type Rec, type RecField, type RequestJudge, type Scenario, SHAPE_RULE, type StrictShape, vcal, type Verdict,
} from './differential-harness';

const ENV = (import.meta as { env?: Record<string, string | undefined> }).env ?? {};
const FULL = ENV.VITE_CAL_DIFF_FULL === '1';
const DEFAULT_SEEDS = 3;
/** The error codes the old service answers on these worlds; every one must occur in DEFAULT. */
const ERROR_CODES = ['invalid_input', 'not_found', 'conflict', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'too_large',
  'unsupported', 'upstream_unavailable', 'upstream_auth_failed', 'circuit_open', 'disabled', 'outcome_unknown', 'internal'] as const;
/** Error details (code{reason}) whose path must occur in DEFAULT. */
const ERROR_REASONS = ['upstream_unavailable{deadline}', 'upstream_unavailable{network}', 'upstream_unavailable{timeout}',
  'upstream_unavailable{redirect_rejected}', 'upstream_unavailable{too_many_redirects}', 'upstream_unavailable{server_busy}',
  'upstream_unavailable{server_error}', 'upstream_unavailable{unexpected_status}', 'upstream_unavailable{etag_missing}',
  'upstream_unavailable{xml_invalid}', 'upstream_unavailable{xml_rejected}', 'upstream_unavailable{xml_unexpected}',
  'upstream_unavailable{discovery_invalid}', 'upstream_unavailable{principal_missing}', 'upstream_unavailable{home_missing}',
  'upstream_unavailable{ical_invalid}', 'too_large{dav_response}', 'too_large{backup_too_large}', 'internal{backup_failed}',
  'internal{state_method_missing}', 'internal{policy_unavailable}', 'not_found{not_invited}', 'gate_refused{shared_calendar}',
  'gate_refused{participants_not_allowlisted}', 'gate_refused{organizer_not_allowlisted}', 'gate_refused{draft_only}',
  'gate_refused{participant_mismatch}', 'disabled{read_only}', 'unsupported{recurrence_unsafe}', 'unsupported{multiple_uids}',
  'unsupported{organizer_unavailable}'] as const;
/** Log events (level:event:reason) whose path must occur in DEFAULT. */
const LOG_EVENTS = ['warn:upstream:ical_skipped', 'warn:upstream:expansion_limit', 'warn:upstream:series_skipped:listing_budget',
  'warn:upstream:series_skipped:rrule_unsatisfiable', 'warn:upstream:series_skipped:rrule_multiple', 'warn:upstream:vtimezone_unsafe',
  'warn:upstream:zone_cap', 'warn:upstream:href_skipped', 'warn:upstream:network', 'warn:upstream:timeout', 'warn:upstream:redirect_rejected',
  'warn:upstream:propfind', 'warn:upstream:report', 'warn:upstream:get', 'warn:upstream:put', 'warn:upstream:delete', 'warn:quota:calendar-writes',
  'warn:quota:deletes', 'error:upstream:backup_failed', 'error:config:policy_unavailable', 'warn:gate:calendar_write', 'warn:gate:update',
  'warn:gate:delete', 'warn:gate:respond', 'error:gate:assert_participants', 'info:gate:create', 'info:gate:update', 'info:gate:delete',
  'info:gate:respond'] as const;
/** Successful outcomes (on the OLD side's outcome) per tool, create target and gate, update and delete scope, respond target. */
const SUCCESS_KEYS = ['ok:list_calendars', 'ok:list_events', 'ok:list_events:items', 'ok:get_event', 'ok:get_event:instance', 'ok:create_event',
  'ok:create_event:calendarId', 'ok:create_event:default', 'ok:create_event:gate:allow', 'ok:create_event:gate:stripped', 'ok:create_event:gate:none',
  'ok:update_event', 'ok:update_event:all', 'ok:update_event:this', 'ok:delete_event', 'ok:delete_event:all', 'ok:delete_event:this',
  'ok:respond', 'ok:respond:series', 'ok:respond:instance'] as const;

/** What a budget covered, by name: comparisons per tool, successes, error codes and details, log events, faults fired. */
function coverage(s: Stats): Record<string, number> {
  const c: Record<string, number> = { comparisons: s.comparisons };
  for (const t of TOOLS) c[`tool:${t}`] = s.perTool.get(t) ?? 0;
  for (const k of SUCCESS_KEYS) c[k] = s.successes.get(k) ?? 0;
  for (const k of ERROR_CODES) c[`err:${k}`] = s.errors.get(`err:${k}`) ?? 0;
  for (const k of ERROR_REASONS) {
    let n = 0;
    for (const [cls, v] of s.outcomes) if (cls.includes(`:${k}`)) n += v;
    c[`reason:${k}`] = n;
  }
  for (const k of LOG_EVENTS) c[`log:${k}`] = s.logEvents.get(k) ?? 0;
  for (const k of DAV_FAULTS) c[`fault:dav:${k}`] = s.fired.get(`dav:${k}`) ?? 0;
  for (const k of STATE_FAULTS) c[`fault:state:${k}`] = s.fired.get(`state:${k}`) ?? 0;
  return c;
}
// =====================================================================================================================
// Pins (measured; how each moved, if it ever moves, is written beside it)

/**
 * DEFAULT: 1,660 random comparisons (1,200 base cases and their fault variants; generator-only, re-derived by 'the budgets'
 * sizes'; unchanged by the realistic layer and the alarm and fold forks, which draw from forks) plus 1,413 in the coverage
 * scenarios (their fault sweeps are placed on the old side's run), about 45 s. Moved from 2,628 (968 scenario comparisons)
 * by +445 scenario comparisons: +335 for the final inspector rules, the review's undeclared differences and the direct
 * assertions; +18 for D-CAL-INSPECTED's sub-shape Dn:old-write-refused (staleEtagScenarios: a D1, D8 and D9 event, a
 * stale tag (equal) and a server with weak tags only (the sub-shape), update, response, deletion of one occurrence:
 * 3 x 2 x 3); and +92 for the security review's fix (the fold reading, tel:/sip:/sips:, rule e across segments): E1-E4
 * and E7 refused and E5, E6 equal, stored, three writes each (8 x 3 = 24, E3 twice: ical.js's own fold after and before
 * the break); a hidden ATTENDEE and a hidden BEGIN rebuilt across [break][SP|HT] for all nine breaks (36, and the
 * U+2028+SP and CR+HT ATTENDEE also responded to and one occurrence deleted: 4); typed folds (create and update for U+2028
 * and U+2029 4, ical.js's fold after and before the break 2, a fold before harmless text 1); tel:, sip:, sips: stored
 * (3 writes), typed (1) and in a parameter (1, equal): 15; the six rule-e paths (6). The earlier +335:
 *  - realism +187: the realistic matrix (realisticFormScenarios: 8 operations x 30 path forms = 240) and a response in a
 *    UUID-named calendar through a stale, an expired and another partition's cached home (3), replacing the 56 per-pair
 *    reads, updates, creates and deletes;
 *  - strict shapes +88: the new stores of STRICT_STORED (D8 two and three adjacent EMAIL alarms 3+1, D10 3+6, D1 address
 *    forms 3+8, the display name over a mailto: line 3, a break in the parameters 1: 28), the typed D1 display name, D10
 *    and hidden-END writes (5), the hidden-text stores (HIDDEN_TEXT_STORED, 11 x 3 = 33), the EMAIL-alarm controls and D8
 *    without participants (3+2+2 = 7), the cap scenarios (4 x 3 + 3 = 15);
 *  - refusals +60: the dot-named calendar through client ids (5), the deadline sub-shape (2, and 1 + 2 faults), the guard
 *    and literal-percent scenarios (guardScenarios: 49 cases, 50 comparisons with the C1 entity-tag fault).
 */
const DEFAULT_PIN = {
  // D6b: 3,073 -> 3,085, +12 scenario comparisons: the etag bound's edges (256, 257, 512, 513 characters) for update_event,
  // delete_event and respond (+4 each).
  comparisons: 3_085, random: 1_660,
  perTool: { list_calendars: 249, list_events: 547, get_event: 379, create_event: 578, update_event: 577, delete_event: 417, respond: 338 },
};
/** Every declared shape as a pin key, `class/shape` (DECLARED_SHAPES), in order. */
const SHAPE_KEYS: readonly string[] = (Object.keys(DECLARED_SHAPES) as DeclaredId[]).flatMap((id) => DECLARED_SHAPES[id].map((x) => `${id}/${x}`));
/** A budget's declared differences as a full pin record: every shape key, zero where none occurred. */
const shapeCounts = (s: Stats): Record<string, number> => Object.fromEntries(SHAPE_KEYS.map((k) => [k, s.declaredShapes.get(k) ?? 0]));
/** A pin record from the shapes that occur (every other shape zero). */
const pinOf = (nonzero: Readonly<Record<string, number>>): Record<string, number> => Object.fromEntries(SHAPE_KEYS.map((k) => [k, nonzero[k] ?? 0]));
/**
 * The DEFAULT budget's declared differences by class and shape (every other shape zero), and the old side's event bodies
 * the judge read with the real inspector and the independent detector (with the refusals they agree on, by shape). Where
 * each comes from: (i) the stale homes of another shape (list-stale-other-shape and its three faults,
 * events-stale-other-shape, create-default-stale-other-shape, the fault-free run of the failing-breaker scenario: 7) and
 * the three breaker scenarios (open 1, failing 3, older credential 1); (ii) calendar-probe: five random cases with a forged
 * nested event id, get-nested-id and the fault-free run of its failing-breaker scenario (7), and its three breaker
 * scenarios (1, 3, 1), with the deadline passed (get-nested-id-deadline-at-start 1, get-nested-id-deadline-passes's
 * deadline and aborted faults 2; its fault-free run is one of the 9 plain probes, so 9 = 7 + 1 + get-whole-path-nested's
 * nested calendar 1) and the dot-named calendar
 * (get-, update-, respond-, create-in-shadow-calendar: 4); event-get: get-control-char-name and update-control-char-name
 * (2), get-dot-name and get-whole-path-dot-item (2); the guards (each get-guard-*: R2a, R2b, R2c 1 each, R4a 1 +
 * update-guard-R4a + delete-guard-R4a (both refused at their read) = 3, R4b 1, R4c 1, R4d 3; R4e across segments:
 * get-whole-path-refused 1; get-guard-calendar-R2d, -R2e, -R4e 1 each); (i) with the deadline
 * passed: list-stale-other-shape-deadline-at-start (1); (iii) the write-redirect faults (create 6: create-put-faults 1,
 * create-redirects 3, two random cases; delete 7: delete-plain-cold's sweep 4, delete-redirects 3; put 9:
 * update-put-faults 1, update-team-redirects 4, update-item-redirects 2, two random cases); (iv) events-shadow-calendar
 * and events-only-shadow-calendar (2: the listing of calendars comes first, so the query's path is the server's),
 * events-control-char-calendar (1), create-default-shadow-calendar (1), events-guard-calendar-R2d, -R2e, -R4e (1 each);
 * (v) update-c1-etag's C1 entity-tag fault (1). D-CAL-INSPECTED: D1 81 (d1-cr-description 3, d1-ls-summary 2 (its update
 * replaces the summary and is equal), d1-nel-display-name 1, the typed create, update and display name 3, d1-quoted 3,
 * d1-angle, -list, -urn, -http, -in-word, -path-after-mark, -path-after-break, -dotted-i 8, d1-display-name-over-mailto
 * 3, d1-parameter-break 1: 24; the fold reading: E1, E2, E3 (twice), E4, E7 stored, 3 writes each 18, the rebuilt
 * ATTENDEE for nine breaks x SP/HT 18 + 4, the typed folds on create 2 and through ical.js's fold 2; tel:, sip:, sips: 3
 * x (3 stored + 1 typed) 12; one random response (#371, the fold fork): 81); D2 3+1+1; D3 3; D4 3+1+1; D5 3; D6 3; D7 3; D8 13 (later action 3, grouped 1, two adjacent
 * 3, three adjacent 1, two adjacent without participants 2, and three random updates (#111, #120, #161: the alarm fork's
 * two adjacent EMAIL alarms)); D9 3 (strict-d9-cap-101); D9S 1 (strict-d9s-cap-101-repeated-respond); D10 11
 * (d10-begin-text 3, the six other stores 6, the typed create and update 2; the rebuilt BEGIN for nine breaks x SP/HT 18,
 * typed in a location on update 2; two random updates (#115, #138, the fold fork): 33); D1, D8 and D9
 * :old-write-refused:conflict 3 each (strict-refused-write-*: the server, with weak tags only, answers the old write 412;
 * the judge explains these bodies too, so the judge's D1, D8 and D9 counts are 84, 16 and 6). D-CAL-CEILING from
 * events-request-ceiling.
 */
const DEFAULT_DECLARED: Readonly<Record<string, number>> = pinOf({
  // D6b D-FIX-HOME moved all 13 of (i) (7 plain, breaker open 1, check failed 3, reset deferred 1, deadline passed 1) to
  // D-FIX-HOME (list_calendars 11, list_events 1, create_event 1): the new side now drops the refused cached home and
  // discovers once, as the old code did after its 404. Measured by revert-and-count: with the fix's hunk reverted these
  // are exactly the 13 of (i) and nothing is unclassified.
  'D-FIX-HOME/list_calendars:cached-home-rediscovered': 11, 'D-FIX-HOME/list_events:cached-home-rediscovered': 1,
  'D-FIX-HOME/create_event:cached-home-rediscovered': 1,
  // D6b D-ETAG512: random #74, #159, #192, #201 (and its body-error variant), #213 (and its state-error variant): 7
  // deletions with a 300-character etag; the edge scenarios at 257 and 512: 2 per tool.
  'D-ETAG512/delete_event:etag_widened': 9, 'D-ETAG512/update_event:etag_widened': 2, 'D-ETAG512/respond:etag_widened': 2,
  'D-CAL-REFUSED/ii:calendar-probe:path_unmatched': 9, 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched:breaker-open': 1,
  'D-CAL-REFUSED/ii:calendar-probe:path_unmatched:breaker-check-failed': 3, 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched:breaker-reset-deferred': 1,
  'D-CAL-REFUSED/ii:calendar-probe:path_unmatched:deadline-passed': 3, 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched:dot-calendar': 4,
  'D-CAL-REFUSED/ii:event-get:path_unmatched': 2, 'D-CAL-REFUSED/ii:event-get:path_encoded_control': 2,
  'D-CAL-REFUSED/ii:event-get:path_double_encoding:R4e': 1, 'D-CAL-REFUSED/ii:event-get:path_percent_invalid:R2a': 1, 'D-CAL-REFUSED/ii:event-get:path_percent_invalid:R2b': 1,
  'D-CAL-REFUSED/ii:event-get:path_percent_invalid:R2c': 1, 'D-CAL-REFUSED/ii:event-get:path_double_encoding:R4a': 3,
  'D-CAL-REFUSED/ii:event-get:path_double_encoding:R4b': 1, 'D-CAL-REFUSED/ii:event-get:path_double_encoding:R4c': 1,
  'D-CAL-REFUSED/ii:event-get:path_double_encoding:R4d': 3, 'D-CAL-REFUSED/ii:calendar-probe:path_percent_invalid:R2d': 1,
  'D-CAL-REFUSED/ii:calendar-probe:path_percent_invalid:R2e': 1, 'D-CAL-REFUSED/ii:calendar-probe:path_double_encoding:R4e': 1,
  'D-CAL-REFUSED/iii:event-create:redirect_refused': 6, 'D-CAL-REFUSED/iii:event-put:redirect_refused': 9, 'D-CAL-REFUSED/iii:event-delete:redirect_refused': 7,
  'D-CAL-REFUSED/iv:events-query:path_unmatched:dot-calendar': 2, 'D-CAL-REFUSED/iv:events-query:path_encoded_control': 1,
  'D-CAL-REFUSED/iv:calendar-probe:path_unmatched:dot-calendar': 1, 'D-CAL-REFUSED/iv:events-query:path_percent_invalid:R2d': 1,
  'D-CAL-REFUSED/iv:events-query:path_percent_invalid:R2e': 1, 'D-CAL-REFUSED/iv:events-query:path_double_encoding:R4e': 1,
  'D-CAL-REFUSED/v:event-put:header_value_control:c1-etag': 1,
  'D-CAL-INSPECTED/D1': 81, 'D-CAL-INSPECTED/D2': 5, 'D-CAL-INSPECTED/D3': 3, 'D-CAL-INSPECTED/D4': 5, 'D-CAL-INSPECTED/D5': 3, 'D-CAL-INSPECTED/D6': 3,
  // D6b D-FIX-ALARM (shared stripEmailAlarms, both sides): D8 13 -> 4 and D8:old-write-refused:conflict 3 -> 0. The old
  // stripping now removes adjacent EMAIL alarms too, so the two- and three-adjacent stores (3 + 1), the two adjacent without
  // participants (2), the three random updates (#111, #120, #161) and the three strict-refused-write-d8 scenarios are
  // equal; left: later action 3, grouped 1. Measured by revert-and-count (the hunk reverted: 13 and 3 again, 1,084 bodies).
  'D-CAL-INSPECTED/D7': 3, 'D-CAL-INSPECTED/D8': 4, 'D-CAL-INSPECTED/D9': 3, 'D-CAL-INSPECTED/D9S': 1, 'D-CAL-INSPECTED/D10': 33,
  'D-CAL-INSPECTED/D1:old-write-refused:conflict': 3,
  'D-CAL-INSPECTED/D9:old-write-refused:conflict': 3,
  'D-CAL-CEILING/events-query:requests_capped': 1,
});
/**
 * D6b stage 2, the TOOL side (VITE_DIFF_SIDE=tool; none of this applies to the facade side).
 *  - The two comparisons D-CAL-REFUSED held that the tool's schema now refuses before any request: one create with a
 *    redirect fault (iii:event-create 6 -> 5) and update-c1-etag (v: 1 -> 0, the etag argument carries a C1 control
 *    character, which the tool schema refuses with invalid_input{etag}; D-SCHEMA). D-CAL-REFUSED 70 -> 68.
 *  - TOOL_STAGE2_PIN: the classes of the tool layer's own, by `class:tool` (harness toolStage2Class), 265 comparisons
 *    in all, all recognised from the input or the world. D-SCHEMA 219: an input the tool's schema refuses (a value outside
 *    a bound, an unknown key, a malformed zone or an over-long string) the services took as it was. D-SCHEMA(id) 27: an id of a
 *    shape the id grammar refuses (a path that is not .ics or ends without a slash, a '!' in a name, ...), refused before
 *    any effect where the old service refused it only after finding the home (or served it: a calendarIds entry of the
 *    wrong shape was not_found). D-SCHEMA(order) 2: a respond with a schema-refused etag in a read-only binding is
 *    answered disabled{read_only} (step 1 before the schema) where the old service validated first. D-UNLISTED 17: a broken
 *    declared config shows no binding, so no tool is listed and the core answers bare disabled where the old services read
 *    (reads) or refused at their policy (writes).
 */
const TOOL_DECLARED_DELTA: Readonly<Record<string, number>> = {
  'D-CAL-REFUSED/iii:event-create:redirect_refused': -1, 'D-CAL-REFUSED/v:event-put:header_value_control:c1-etag': -1,
};
const TOOL_DECLARED: Readonly<Record<string, number>> = Object.fromEntries(
  SHAPE_KEYS.map((k) => [k, (DEFAULT_DECLARED[k] ?? 0) + (TOOL_DECLARED_DELTA[k] ?? 0)]));
const TOOL_STAGE2_PIN: Readonly<Record<string, number>> = {
  'D-SCHEMA:create_event': 89, 'D-SCHEMA:delete_event': 16, 'D-SCHEMA:get_event': 12, 'D-SCHEMA:list_events': 27,
  'D-SCHEMA:respond': 3, 'D-SCHEMA:update_event': 72,
  'D-SCHEMA(id):create_event': 3, 'D-SCHEMA(id):delete_event': 3, 'D-SCHEMA(id):get_event': 3, 'D-SCHEMA(id):list_events': 13,
  'D-SCHEMA(id):respond': 2, 'D-SCHEMA(id):update_event': 3,
  'D-SCHEMA(order):respond': 2,
  'D-UNLISTED:create_event': 4, 'D-UNLISTED:delete_event': 4, 'D-UNLISTED:get_event': 3, 'D-UNLISTED:list_calendars': 1,
  'D-UNLISTED:list_events': 3, 'D-UNLISTED:respond': 1, 'D-UNLISTED:update_event': 1,
};
/** D6b D-FIX-ALARM: inspected 1,084 -> 1,087 and D8 explained 16 -> 4 (the same revert-and-count run: with the hunk reverted,
 *  1,084 and 16). */
const DEFAULT_JUDGED = { inspected: 1_087,
  explained: { D1: 84, D2: 5, D3: 3, D4: 5, D5: 3, D6: 3, D7: 3, D8: 4, D9: 6, D9S: 1, D10: 33 } as Readonly<Record<string, number>> };
/** FULL per seed (random cases only; generator-only, so pinned in every DEFAULT run by 'the budgets' sizes'): 13,738 in all. */
const FULL_PER_SEED: readonly { readonly comparisons: number; readonly perTool: Record<string, number> }[] = [
  { comparisons: 2_293, perTool: { list_calendars: 181, list_events: 500, get_event: 337, create_event: 453, update_event: 385, delete_event: 231, respond: 206 } },
  { comparisons: 2_256, perTool: { list_calendars: 150, list_events: 507, get_event: 326, create_event: 407, update_event: 384, delete_event: 278, respond: 204 } },
  { comparisons: 2_251, perTool: { list_calendars: 179, list_events: 506, get_event: 298, create_event: 443, update_event: 346, delete_event: 295, respond: 184 } },
  { comparisons: 2_379, perTool: { list_calendars: 192, list_events: 584, get_event: 322, create_event: 449, update_event: 371, delete_event: 265, respond: 196 } },
  { comparisons: 2_297, perTool: { list_calendars: 163, list_events: 510, get_event: 343, create_event: 405, update_event: 385, delete_event: 289, respond: 202 } },
  { comparisons: 2_262, perTool: { list_calendars: 185, list_events: 514, get_event: 288, create_event: 405, update_event: 394, delete_event: 267, respond: 209 } },
];
/** FULL per seed: the declared differences by class and shape (every other shape zero) and the old event bodies the judge
 *  read (measured, one seed per process). The random generator reaches two combinations of D-CAL-REFUSED: a forged
 *  nested event id (ii, the probe) and a write redirected to another path, owner, account or service (iii); and, through
 *  its forks, three shapes of D-CAL-INSPECTED: D1 and D10 (hidden folds in stored and typed notes, and the display name
 *  with a hidden `Organizer: Jane` on a line whose value is an allowed mailto: address) and D1:old-write-refused:conflict
 *  (seed 4's #267: a typed fold written over a server with weak tags only, which answers the old write 412). Every other
 *  shape, every breaker and deadline sub-shape and D-CAL-CEILING are scenario-only and zero here.
 *  D6b stage 2 moved these pins (comparisons per seed are generator-only and unchanged), each by a declared fix:
 *   - D-FIX-ALARM: D8 (two adjacent EMAIL alarms) 20 -> 0 (seed 1: 2, seed 2: 4, seed 3: 5, seed 4: 3, seed 5: 3, seed 6: 3);
 *     the second alarm is stripped now, so those writes are equal. The bodies inspected move 467/475/461/437/474/439 ->
 *     472/479/465/441/476/441 (+2,774 vs 2,753 in all: the fork changes which old writes reach a PUT; the same effect as the
 *     DEFAULT budget's 1,084 -> 1,087).
 *   - D-ETAG512: 56 (delete 23, respond 10, update 23), new: the random generator draws etags of 257-512 characters for the
 *     write tools; the old side refused them (invalid_input{etag}), the new side reads the event and answers conflict. Each is
 *     checked by the class's control run (the new side with a short non-matching etag: every record equal).
 *   - D-SCOPES: 5 (seed 3: calendar-writes:per-scope 1; seed 4: calendar-writes:old-refused-new-allowed 2; seed 5 and 6:
 *     calendar-writes:per-scope 1 each): the random worlds with a declared tag cap AND an environment cap on `calendar-writes`
 *     (the DEFAULT budget reaches none). The class is the contacts comparison's, ported (harness scopesClass).
 *  Declared in all: 107 -> 148. */
const FULL_JUDGED_PER_SEED: readonly { readonly declared: Readonly<Record<string, number>>; readonly inspected: number }[] = [
  { declared: pinOf({ 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched': 4, 'D-CAL-REFUSED/iii:event-create:redirect_refused': 2,
    'D-CAL-REFUSED/iii:event-put:redirect_refused': 2, 'D-CAL-INSPECTED/D1': 4, 'D-CAL-INSPECTED/D10': 2,
    'D-ETAG512/delete_event:etag_widened': 5, 'D-ETAG512/update_event:etag_widened': 8 }), inspected: 472 },
  { declared: pinOf({ 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched': 2, 'D-CAL-REFUSED/iii:event-put:redirect_refused': 3,
    'D-CAL-INSPECTED/D1': 10, 'D-CAL-INSPECTED/D10': 1,
    'D-ETAG512/delete_event:etag_widened': 5, 'D-ETAG512/respond:etag_widened': 2, 'D-ETAG512/update_event:etag_widened': 2 }), inspected: 479 },
  { declared: pinOf({ 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched': 13, 'D-CAL-REFUSED/iii:event-create:redirect_refused': 2,
    'D-CAL-INSPECTED/D1': 4, 'D-ETAG512/delete_event:etag_widened': 6, 'D-ETAG512/respond:etag_widened': 2, 'D-ETAG512/update_event:etag_widened': 2,
    'D-SCOPES/calendar-writes:per-scope': 1 }), inspected: 465 },
  { declared: pinOf({ 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched': 4, 'D-CAL-REFUSED/iii:event-create:redirect_refused': 2,
    'D-CAL-REFUSED/iii:event-delete:redirect_refused': 1, 'D-CAL-REFUSED/iii:event-put:redirect_refused': 1, 'D-CAL-INSPECTED/D1': 2,
    'D-CAL-INSPECTED/D1:old-write-refused:conflict': 2, 'D-ETAG512/delete_event:etag_widened': 1, 'D-ETAG512/respond:etag_widened': 1,
    'D-ETAG512/update_event:etag_widened': 3, 'D-SCOPES/calendar-writes:old-refused-new-allowed': 2 }), inspected: 441 },
  { declared: pinOf({ 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched': 3, 'D-CAL-REFUSED/iii:event-put:redirect_refused': 1,
    'D-CAL-INSPECTED/D1': 4, 'D-CAL-INSPECTED/D10': 1, 'D-ETAG512/delete_event:etag_widened': 3, 'D-ETAG512/respond:etag_widened': 4,
    'D-ETAG512/update_event:etag_widened': 2, 'D-SCOPES/calendar-writes:per-scope': 1 }), inspected: 476 },
  { declared: pinOf({ 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched': 6, 'D-CAL-REFUSED/iii:event-create:redirect_refused': 3,
    'D-CAL-INSPECTED/D1': 6, 'D-CAL-INSPECTED/D10': 2, 'D-ETAG512/delete_event:etag_widened': 3, 'D-ETAG512/respond:etag_widened': 1,
    'D-ETAG512/update_event:etag_widened': 6, 'D-SCOPES/calendar-writes:per-scope': 1 }), inspected: 441 },
];
/**
 * D6b stage 2, the TOOL side at the FULL budget, seed 1 (measured, one process; 2,293 comparisons, unclassified 0): D-CAL-REFUSED
 * iii:event-create 2 -> 1 (one create with a redirect fault whose input the tool's schema refuses: D-SCHEMA); the tool classes by
 * `class:tool`, 329 comparisons (D-SCHEMA 288, D-SCHEMA(id) 29, D-UNLISTED 12; no D-SCHEMA(order) in this seed). The declared
 * fixes' shapes (D-ETAG512 13, D-FIX-HOME, D-CAL-INSPECTED) are the facade side's.
 */
const FULL_TOOL_SEED1: Readonly<Record<string, number>> = {
  'D-SCHEMA:create_event': 133, 'D-SCHEMA:delete_event': 10, 'D-SCHEMA:get_event': 9, 'D-SCHEMA:list_events': 30, 'D-SCHEMA:respond': 11,
  'D-SCHEMA:update_event': 95, 'D-SCHEMA(id):create_event': 3, 'D-SCHEMA(id):delete_event': 4, 'D-SCHEMA(id):get_event': 9,
  'D-SCHEMA(id):list_events': 5, 'D-SCHEMA(id):respond': 4, 'D-SCHEMA(id):update_event': 4, 'D-UNLISTED:create_event': 1,
  'D-UNLISTED:delete_event': 2, 'D-UNLISTED:get_event': 1, 'D-UNLISTED:list_events': 3, 'D-UNLISTED:respond': 1, 'D-UNLISTED:update_event': 4,
};
/**
 * The FULL budget's totals as stated (in this file's header and the documentation): each the sum of the per-seed pins
 * above. Asserted in EVERY DEFAULT run (the test of the budgets' sizes), so a stated total cannot drift from the pins, and
 * once more by the FULL totals test after all six seeds in one process.
 */
const FULL_TOTALS = {
  comparisons: 13_738,
  perTool: { list_calendars: 1_050, list_events: 3_121, get_event: 1_914, create_event: 2_562, update_event: 2_265, delete_event: 1_625, respond: 1_201 },
  // 148 declared: D-CAL-REFUSED 49 (32 nested-id probes; 9 create, 7 PUT and 1 DELETE redirects), D-CAL-INSPECTED 38 (D1 30,
  // D1:old-write-refused:conflict 2, D10 6), D-ETAG512 56 (delete 23, respond 10, update 23), D-SCOPES 5 (per-scope 3,
  // old-refused-new-allowed 2); D8 20 -> 0 (D-FIX-ALARM). See FULL_JUDGED_PER_SEED.
  declared: pinOf({ 'D-CAL-REFUSED/ii:calendar-probe:path_unmatched': 32, 'D-CAL-REFUSED/iii:event-create:redirect_refused': 9,
    'D-CAL-REFUSED/iii:event-put:redirect_refused': 7, 'D-CAL-REFUSED/iii:event-delete:redirect_refused': 1, 'D-CAL-INSPECTED/D1': 30,
    'D-CAL-INSPECTED/D1:old-write-refused:conflict': 2, 'D-CAL-INSPECTED/D10': 6, 'D-ETAG512/delete_event:etag_widened': 23,
    'D-ETAG512/respond:etag_widened': 10, 'D-ETAG512/update_event:etag_widened': 23, 'D-SCOPES/calendar-writes:per-scope': 3,
    'D-SCOPES/calendar-writes:old-refused-new-allowed': 2 }),
  inspected: 2_774,
};
/**
 * The DEFAULT budget's coverage minimums: three quarters of what it measured when pinned, rounded down (the 'CALDIFF DEFAULT
 * coverage' log line prints measured/minimum), 1 where it measured 3 or fewer (a scenario provides the path); re-derived
 * when the realistic layer, the new scenarios and the four new redirect fault kinds were added. Successes, measured:
 * list_calendars 148, list_events 282 (with items 156), get_event 197 (instances 18), create_event 325 (into a given
 * calendar 148, the default 177; gate allow 19, stripped 17, none 289), update_event 227 (all 195, this 32), delete_event
 * 133 (all 91, this 42), respond 150 (series 138, instance 12).
 */
const MIN_COVERAGE: Record<string, number> = {
  'comparisons': 1971, 'tool:list_calendars': 163, 'tool:list_events': 383, 'tool:get_event': 253, 'tool:create_event': 405,
  'tool:update_event': 342, 'tool:delete_event': 227, 'tool:respond': 195, 'ok:list_calendars': 111, 'ok:list_events': 211,
  'ok:list_events:items': 117, 'ok:get_event': 147, 'ok:get_event:instance': 13, 'ok:create_event': 243, 'ok:create_event:calendarId': 111,
  'ok:create_event:default': 132, 'ok:create_event:gate:allow': 14, 'ok:create_event:gate:stripped': 12, 'ok:create_event:gate:none': 216,
  'ok:update_event': 170, 'ok:update_event:all': 146, 'ok:update_event:this': 24, 'ok:delete_event': 99, 'ok:delete_event:all': 68,
  'ok:delete_event:this': 31, 'ok:respond': 112, 'ok:respond:series': 103, 'ok:respond:instance': 9, 'err:invalid_input': 238,
  'err:not_found': 102, 'err:conflict': 42, 'err:gate_refused': 62, 'err:readonly_calendar': 18, 'err:daily_cap_reached': 13,
  'err:too_large': 18, 'err:unsupported': 9, 'err:upstream_unavailable': 192, 'err:upstream_auth_failed': 18, 'err:circuit_open': 18,
  'err:disabled': 45, 'err:outcome_unknown': 15, 'err:internal': 79, 'reason:upstream_unavailable{deadline}': 54,
  'reason:upstream_unavailable{network}': 14, 'reason:upstream_unavailable{timeout}': 8,
  'reason:upstream_unavailable{redirect_rejected}': 21, 'reason:upstream_unavailable{too_many_redirects}': 10,
  'reason:upstream_unavailable{server_busy}': 9, 'reason:upstream_unavailable{server_error}': 8,
  'reason:upstream_unavailable{unexpected_status}': 19, 'reason:upstream_unavailable{etag_missing}': 1,
  'reason:upstream_unavailable{xml_invalid}': 12, 'reason:upstream_unavailable{xml_rejected}': 6,
  'reason:upstream_unavailable{xml_unexpected}': 7, 'reason:upstream_unavailable{discovery_invalid}': 8,
  'reason:upstream_unavailable{principal_missing}': 3, 'reason:upstream_unavailable{home_missing}': 1,
  'reason:upstream_unavailable{ical_invalid}': 7, 'reason:too_large{dav_response}': 8, 'reason:too_large{backup_too_large}': 1,
  'reason:internal{backup_failed}': 12, 'reason:internal{state_method_missing}': 43, 'reason:internal{policy_unavailable}': 7,
  'reason:not_found{not_invited}': 8, 'reason:gate_refused{shared_calendar}': 27, 'reason:gate_refused{participants_not_allowlisted}': 32,
  'reason:gate_refused{organizer_not_allowlisted}': 1, 'reason:gate_refused{draft_only}': 1,
  'reason:gate_refused{participant_mismatch}': 1, 'reason:disabled{read_only}': 5, 'reason:unsupported{recurrence_unsafe}': 1,
  'reason:unsupported{multiple_uids}': 6, 'reason:unsupported{organizer_unavailable}': 1, 'log:warn:upstream:ical_skipped': 61,
  'log:warn:upstream:expansion_limit': 1, 'log:warn:upstream:series_skipped:listing_budget': 1,
  'log:warn:upstream:series_skipped:rrule_unsatisfiable': 56, 'log:warn:upstream:series_skipped:rrule_multiple': 12,
  'log:warn:upstream:vtimezone_unsafe': 62, 'log:warn:upstream:zone_cap': 7, 'log:warn:upstream:href_skipped': 17,
  'log:warn:upstream:network': 79, 'log:warn:upstream:timeout': 27, 'log:warn:upstream:redirect_rejected': 12,
  'log:warn:upstream:propfind': 204, 'log:warn:upstream:report': 28, 'log:warn:upstream:get': 37, 'log:warn:upstream:put': 24,
  'log:warn:upstream:delete': 21, 'log:warn:quota:calendar-writes': 24, 'log:warn:quota:deletes': 5,
  'log:error:upstream:backup_failed': 12, 'log:error:config:policy_unavailable': 7, 'log:warn:gate:calendar_write': 41,
  'log:warn:gate:update': 15, 'log:warn:gate:delete': 9, 'log:warn:gate:respond': 8, 'log:error:gate:assert_participants': 1,
  'log:info:gate:create': 244, 'log:info:gate:update': 170, 'log:info:gate:delete': 99, 'log:info:gate:respond': 112, 'fault:dav:401': 12,
  'fault:dav:403': 10, 'fault:dav:404': 14, 'fault:dav:409': 9, 'fault:dav:412': 15, 'fault:dav:413': 12, 'fault:dav:429': 9,
  'fault:dav:429-ra': 10, 'fault:dav:500': 12, 'fault:dav:502': 9, 'fault:dav:503': 39, 'fault:dav:503-ra': 8,
  'fault:dav:503-ra-long': 9, 'fault:dav:503-ra-date': 10, 'fault:dav:504': 13, 'fault:dav:500-always': 12, 'fault:dav:503-always': 12,
  'fault:dav:busy-then-412': 11, 'fault:dav:timeout': 15, 'fault:dav:timeout-always': 12, 'fault:dav:network': 39,
  'fault:dav:network-always': 17, 'fault:dav:network-after': 12, 'fault:dav:body-error': 8, 'fault:dav:redirect-partition': 16,
  'fault:dav:redirect-path': 13, 'fault:dav:redirect-foreign': 14, 'fault:dav:redirect-contacts': 12, 'fault:dav:redirect-entry': 14,
  'fault:dav:redirect-respelled': 11, 'fault:dav:redirect-owner': 14, 'fault:dav:redirect-account': 15, 'fault:dav:redirect-loop': 12,
  'fault:dav:truncated': 12, 'fault:dav:malformed': 11, 'fault:dav:doctype': 10, 'fault:dav:not-multistatus': 12,
  'fault:dav:oversized': 11, 'fault:dav:weak-etag': 12, 'fault:dav:no-etag': 13, 'fault:dav:latin1-etag': 7, 'fault:dav:deadline': 35,
  'fault:dav:aborted': 12, 'fault:state:error': 49, 'fault:state:missing': 53, 'fault:state:type': 49,
};
/** The FULL budget's success minimums per seed: three quarters of the smallest seed's value, rounded down (measured, seeds
 *  1-6, each run in a process of its own, with the realistic layer and the four new redirect fault kinds: 17.5 to 18.8 s
 *  per seed, 23 to 24 s per process, and 1.01 to 1.05 GB of workerd and node memory at the peak). */
const FULL_MIN_SUCCESS_PER_SEED: Readonly<Record<string, number>> = {
  'ok:list_calendars': 93,              // 138 124 136 132 124 149
  'ok:list_events': 210,                // 280 283 308 325 296 321
  'ok:list_events:items': 82,           // 110 134 142 164 133 166
  'ok:get_event': 119,                  // 173 180 171 163 166 159
  'ok:get_event:instance': 8,           // 17 17 27 11 19 23
  'ok:create_event': 138,               // 215 200 215 196 194 184
  'ok:create_event:calendarId': 60,     // 94 98 91 92 81 83
  'ok:create_event:default': 75,        // 121 102 124 104 113 101
  'ok:create_event:gate:allow': 3,      // 12 9 17 17 5 15
  'ok:create_event:gate:stripped': 4,   // 27 19 16 12 6 17
  'ok:create_event:gate:none': 114,     // 176 172 182 167 183 152
  'ok:update_event': 84,                // 136 122 112 127 150 146
  'ok:update_event:all': 44,            // 74 83 59 88 85 77
  'ok:update_event:this': 29,           // 62 39 53 39 65 69
  'ok:delete_event': 57,                // 76 108 112 84 91 102
  'ok:delete_event:all': 41,            // 55 69 76 70 59 81
  'ok:delete_event:this': 10,           // 21 39 36 14 32 21
  'ok:respond': 48,                     // 71 86 69 72 71 65
  'ok:respond:series': 40,              // 55 76 63 54 60 57
  'ok:respond:instance': 4,             // 16 10 6 18 11 8
};

/** Every cell of the realistic matrix that is missing, not equal, or (a core form) where the old side did not succeed,
 *  by name (a route regression fails here naming the cell, not by a count). */
function realisticProblems(s: Stats): string[] {
  const out: string[] = [];
  for (const op of REALISTIC_OPS) {
    for (const [form] of REALISTIC_FORMS) {
      const name = realisticCell(op, form);
      const v = s.scenarioVerdicts.get(name);
      if (v === undefined) out.push(`${name}: no scenario`);
      // Tool side: a form the id grammar refuses ('!' in a name) is refused by both, the tool's before any storage read.
      else if (v.verdict !== 'equal' && !(TOOL_SIDE && !CORE_FORMS.includes(form) && !v.oldOk && v.verdict.startsWith('D-SCHEMA(id)/'))) out.push(`${name}: ${v.verdict}`);
      else if (CORE_FORMS.includes(form) && !v.oldOk) out.push(`${name}: the old side did not succeed (${v.oldError ?? '?'})`);
    }
  }
  return out;
}
/** The equal controls, by name prefix: each prefix must match scenarios, all equal; `ok`: the old side succeeded in each. */
const EQUAL_CONTROLS: readonly (readonly [string, boolean])[] = [
  ['hidden-text-', true], ['hidden-end-typed-', true], ['cap-100-', true], ['cap-get-', true], ['cap-delete-all-', true],
  ['strict-d9s-cap-101-repeated-update', true], ['strict-d9s-cap-101-repeated-delete-one', true], ['email-separated-', true],
  ['email-no-attendees-', true], ['events-guard-items', true], ['events-percent-names', true], ['get-percent-', true], ['update-percent-', true],
  ['delete-percent-', true], ['realistic-respond-stale-home', false], ['realistic-respond-expired-home', true],
  ['realistic-respond-other-partition-home', true], ['list-shadow-calendar', true], ['fold-text-', true], ['scheme-param-', true],
  ['get-whole-path-accepted', true], ['get-whole-path-no-stray', true], ['get-whole-path-stray-no-dot', true], ['stale-etag-', false],
  // D6b D-FIX-ALARM (both sides share stripEmailAlarms): the second of two adjacent EMAIL alarms is stripped now, so the
  // old write over a weak-tag server is refused by the server on both sides alike (was D8:old-write-refused:conflict).
  ['strict-refused-write-d8-', false],
  // D6b: the etag bound's edges that both sides treat alike (256: read, then conflict; 513: refused by both).
  ['etag-len-256-', false], ['etag-len-513-', false],
];
/** The declared scenarios, by name prefix and the `class/shape` prefix each must be declared under (every match). */
const DECLARED_SCENARIOS: readonly (readonly [string, string])[] = [
  ['strict-fold-', 'D-CAL-INSPECTED/D1'], ['strict-scheme-', 'D-CAL-INSPECTED/D1'], ['get-whole-path-refused', 'D-CAL-REFUSED/ii:event-get:path_double_encoding:R4e'],
  ['strict-refused-write-d1-', 'D-CAL-INSPECTED/D1:old-write-refused:conflict'],
  ['strict-refused-write-d9-', 'D-CAL-INSPECTED/D9:old-write-refused:conflict'],
  // D6b: an etag of 257 or 512 characters (the old bound 256, the new 512).
  ['etag-len-257-', 'D-ETAG512/'], ['etag-len-512-', 'D-ETAG512/'],
  // D6b D-FIX-HOME: a cached home of another shape is dropped and discovered once on the new side too.
  ['list-stale-other-shape', 'D-FIX-HOME/'], ['events-stale-other-shape', 'D-FIX-HOME/'], ['create-default-stale-other-shape', 'D-FIX-HOME/'],
];
function declaredProblems(s: Stats): string[] {
  const out: string[] = [];
  for (const [prefix, shape] of DECLARED_SCENARIOS) {
    const hits = [...s.scenarioVerdicts].filter(([name]) => name.startsWith(prefix));
    if (hits.length === 0) out.push(`${prefix}: no scenario`);
    // The fold scenarios rebuild a BEGIN (D10) or an ATTENDEE (D1): either shape of a hidden line.
    for (const [name, v] of hits) if (!v.verdict.startsWith(shape) && !(shape === 'D-CAL-INSPECTED/D1' && v.verdict === 'D-CAL-INSPECTED/D10')) out.push(`${name}: ${v.verdict}`);
  }
  return out;
}
function controlProblems(s: Stats): string[] {
  const out: string[] = [];
  for (const [prefix, ok] of EQUAL_CONTROLS) {
    const hits = [...s.scenarioVerdicts].filter(([name]) => name.startsWith(prefix));
    if (hits.length === 0) out.push(`${prefix}: no scenario`);
    for (const [name, v] of hits) {
      if (v.verdict !== 'equal') out.push(`${name}: ${v.verdict}`);
      else if (ok && !v.oldOk) out.push(`${name}: the old side did not succeed (${v.oldError ?? '?'})`);
    }
  }
  return out;
}

/** The case of a named coverage scenario. */
async function scenarioNamed(name: string): Promise<Scenario> {
  const s = (await coverageScenarios()).find((x) => x.c.sub === `scenario:${name}`);
  if (s === undefined) throw new Error(`no scenario ${name}`);
  return s;
}

describe('the calendar service against the frozen old service: randomized comparison', () => {
  it(`DEFAULT budget: ${DEFAULT_SEEDS} seeds x ${DEFAULT_CASES_PER_SEED} random cases and the coverage scenarios, no unclassified difference`, async () => {
    const s = new Stats();
    const t0 = Date.now();
    for (const seed of SEEDS.slice(0, DEFAULT_SEEDS)) await runDefaultSeed(seed, s);
    const random = s.comparisons;
    const t1 = Date.now();
    for (const sc of await coverageScenarios()) await runScenario(sc, s);
    const cov = coverage(s);
    console.log(`${describeStats('DEFAULT', s, Date.now() - t0)}\nCALDIFF DEFAULT random comparisons=${random} in ${((t1 - t0) / 1000).toFixed(1)} s, `
      + `scenarios=${s.comparisons - random} in ${((Date.now() - t1) / 1000).toFixed(1)} s\nCALDIFF DEFAULT coverage (measured/minimum): ${
        Object.entries(cov).map(([k, v]) => `${k}=${v}/${MIN_COVERAGE[k] ?? '?'}`).join(' ')}\nCALDIFF DEFAULT fan-out examples:\n${
        [...s.fanOut].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `  ${k}: ${v.example}`).join('\n')}`);
    for (const d of s.unclassified.slice(0, 10)) console.log(`CALDIFF DEFAULT difference: ${d}`);
    for (const d of [...s.inspectorUnexplained, ...s.detectorUnrefused, ...s.judgeContradictions].slice(0, 10)) console.log(`CALDIFF DEFAULT judge finding: ${d}`);
    console.log(`CALDIFF DEFAULT declared cases:\n${s.declaredCases.map((d) => `  ${d}`).join('\n')}`);

    // FIRST, by name: every cell of the realistic matrix (each operation over each path form) has its scenario and is
    // equal, and the old side succeeded in every cell of a core form; every equal control (hidden text, the cap at 100,
    // EMAIL alarms the old stripping removes, the literal-percent names, the listing of guard-refused names) is equal.
    expect(realisticProblems(s)).toEqual([]);
    expect(controlProblems(s)).toEqual([]);
    // And by name: every hidden-fold and new-scheme scenario, and the whole-path rule e scenario, is declared as it must be.
    expect(declaredProblems(s)).toEqual([]);
    // No unclassified difference; every declared class and every shape at its pinned count (no shape outside the lists).
    expect(s.unclassified).toEqual([]);
    expect([...s.declaredShapes.keys()].filter((k) => !SHAPE_KEYS.includes(k))).toEqual([]);
    expect(shapeCounts(s)).toEqual(TOOL_SIDE ? TOOL_DECLARED : DEFAULT_DECLARED);
    // D6b stage 2: the tool layer's own classes (none on the facade side), pinned exactly.
    console.log(`CALDIFF DEFAULT tool classes: ${JSON.stringify(Object.fromEntries([...s.toolClasses].sort()))}`);
    expect(Object.fromEntries(s.toolClasses)).toEqual(TOOL_SIDE ? TOOL_STAGE2_PIN : {});
    for (const d of DECLARED_CLASSES) {
      expect(s.declared.get(d.id) ?? 0, d.id).toBe(TOOL_SIDE ? SHAPE_KEYS.filter((k) => k.startsWith(`${d.id}/`)).reduce((n, k) => n + TOOL_DECLARED[k]!, 0) : d.pinned);
      expect(d.pinned, `${d.id} = the sum of its shapes`).toBe(SHAPE_KEYS.filter((k) => k.startsWith(`${d.id}/`)).reduce((n, k) => n + DEFAULT_DECLARED[k]!, 0));
    }
    // The judge: every old event body through the real inspector and the independent detector; every refusal explained
    // by a strict shape, every detector hit refused; no request the facade sent is judged refused.
    expect({ inspected: s.inspected, explained: Object.fromEntries(s.explainedShapes), unexplained: s.inspectorUnexplained, unrefused: s.detectorUnrefused,
      contradictions: s.judgeContradictions }).toEqual({ inspected: DEFAULT_JUDGED.inspected, explained: DEFAULT_JUDGED.explained, unexplained: [], unrefused: [],
      contradictions: [] });
    // Never more than one request in flight, on either side; list_events within 4 + N on either side.
    expect(s.maxInFlight).toBe(1);
    expect(s.listEventsOverBound).toBe(0);
    // The fan-out maxima read from the old code, each reached exactly by a coverage scenario on both sides, never exceeded.
    for (const [k, max] of Object.entries(PLAN_FAN_OUT)) expect(s.fanOut.get(k)?.max, k).toBe(max);
    for (const [k, max] of Object.entries(PLAN_FAN_OUT)) expect(s.fanOutNew.get(k), `facade ${k}`).toBe(max);
    // The budget's size, exactly.
    expect({ comparisons: s.comparisons, random, perTool: Object.fromEntries(s.perTool) }).toEqual(DEFAULT_PIN);
    // The coverage minimums: every tool, every success shape, every error code and detail, every log event, every fault.
    expect(Object.keys(cov).sort()).toEqual(Object.keys(MIN_COVERAGE).sort());
    for (const [k, min] of Object.entries(MIN_COVERAGE)) expect(cov[k], k).toBeGreaterThanOrEqual(min);
  }, 900_000);

  it("the budgets' sizes come from the generator alone, and equal the pins", async () => {
    const perSeed: { comparisons: number; perTool: Record<string, number> }[] = [];
    for (const seed of SEEDS) perSeed.push(await plannedSize(seed, FULL_CHUNKS_PER_SEED, FULL_CASES_PER_CHUNK));
    const lastChunk = DEFAULT_CASES_PER_SEED - FULL_CASES_PER_CHUNK * Math.floor(DEFAULT_CASES_PER_SEED / FULL_CASES_PER_CHUNK);
    let random = 0;
    for (const seed of SEEDS.slice(0, DEFAULT_SEEDS)) random += (await plannedSize(seed, Math.ceil(DEFAULT_CASES_PER_SEED / FULL_CASES_PER_CHUNK), lastChunk)).comparisons;
    console.log(`CALDIFF planned: DEFAULT random=${random}; FULL per seed=${JSON.stringify(perSeed)}`);
    expect(random).toBe(DEFAULT_PIN.random);
    expect(perSeed).toEqual(FULL_PER_SEED);
    // The FULL totals as stated are the sums of the per-seed pins: comparisons, per tool, every declared shape, bodies
    // inspected (checked here, in every DEFAULT run, so no stated total can drift from the pins).
    const sum = (f: (i: number) => number): number => FULL_PER_SEED.reduce((n, _x, i) => n + f(i), 0);
    expect(sum((i) => FULL_PER_SEED[i]!.comparisons)).toBe(FULL_TOTALS.comparisons);
    expect(Object.fromEntries(TOOLS.map((t) => [t, sum((i) => FULL_PER_SEED[i]!.perTool[t] ?? 0)]))).toEqual(FULL_TOTALS.perTool);
    expect(Object.fromEntries(SHAPE_KEYS.map((k) => [k, sum((i) => FULL_JUDGED_PER_SEED[i]!.declared[k] ?? 0)]))).toEqual(FULL_TOTALS.declared);
    expect(sum((i) => FULL_JUDGED_PER_SEED[i]!.inspected)).toBe(FULL_TOTALS.inspected);
    expect(FULL_JUDGED_PER_SEED.map((x) => Object.keys(x.declared).sort())).toEqual(FULL_JUDGED_PER_SEED.map(() => [...SHAPE_KEYS].sort()));
  }, 300_000);

  it('the fan-out maxima, traced: the old side and the facade reach each one with exactly the requests the old code makes', async () => {
    // Each scenario on both sides: the facade makes the same logical requests, on the same routes, one at a time.
    const routesOf = async (name: string): Promise<readonly string[]> => {
      const c = (await scenarioNamed(name)).c;
      const old = await runOnce('old', c, NO_FAULTS);
      const neu = await runOnce('new', c, NO_FAULTS);
      expect(neu.routes, name).toEqual(old.routes);
      expect(neu.exchanges, name).toBe(old.exchanges);
      expect([old.maxInFlight, neu.maxInFlight], name).toEqual([1, 1]);
      return old.routes;
    };
    const traces: Record<string, readonly string[]> = {
      // A cached home that answers 404: the listing, rediscovery (principal, home set), the listing again.
      list_calendars: await routesOf('list-stale-cache'),
      // The same, then one query per event calendar of the listing (Home, Family, Holidays, Read only: N = 4).
      list_events: await routesOf('events-week-stale'),
      get_event: await routesOf('get-plain-cold'),
      'create_event:calendarId': await routesOf('create-in-home-cold'),
      'create_event:default': await routesOf('create-default-stale'),
      update_event: await routesOf('update-plain-cold'),
      'delete_event:this': await routesOf('delete-weekly-this-cold'),
      respond: await routesOf('respond-cold'),
      'delete_event:all': await routesOf('delete-plain-cold'),
    };
    console.log(`CALDIFF fan-out traces:\n${Object.entries(traces).map(([k, v]) => `  ${k} (${v.length}): ${v.join(' > ')}`).join('\n')}`);
    const discovery = ['principal', 'home-set'];
    const relist = ['home-list', ...discovery, 'home-list'];
    expect(traces).toEqual({
      list_calendars: relist,
      list_events: [...relist, 'events-query', 'events-query', 'events-query', 'events-query'],
      get_event: [...discovery, 'calendar-probe', 'event-get'],
      'create_event:calendarId': [...discovery, 'calendar-probe', 'event-create', 'event-etag'],
      'create_event:default': [...relist, 'calendar-probe', 'event-create', 'event-etag'],
      update_event: [...discovery, 'calendar-probe', 'event-get', 'event-put', 'event-etag'],
      'delete_event:this': [...discovery, 'calendar-probe', 'event-get', 'event-put', 'event-etag'],
      respond: [...discovery, 'calendar-probe', 'event-get', 'event-put', 'event-etag'],
      'delete_event:all': [...discovery, 'calendar-probe', 'event-get', 'event-delete'],
    });
    for (const [k, v] of Object.entries(traces)) expect(v.length, k).toBe(k === 'list_events' ? PLAN_FAN_OUT['list_events:discovery']! + 4 : PLAN_FAN_OUT[k]);
    // The per-call ceiling the new path declares sits far above every one of them.
    expect(REQUESTS_PER_CALL).toBe(1_000);
  }, 120_000);

  it('determinism: the same seed twice gives byte-identical records; another seed gives different ones', async () => {
    const records = async (seed: number): Promise<{ digests: string[]; declared: number; unclassified: number }> => {
      const s = new Stats();
      s.digests = [];
      await runRandomChunk(seed, 0, 60, s);
      for (const sc of (await coverageScenarios()).slice(0, 12)) await runScenario(sc, s);
      return { digests: s.digests, declared: s.count(s.declared, '') + s.count(s.toolClasses, ''), unclassified: s.unclassified.length };
    };
    const a = await records(SEEDS[0]!);
    const b = await records(SEEDS[0]!);
    const c = await records(SEEDS[1]!);
    console.log(`CALDIFF determinism: ${a.digests.length} comparisons per run; ${a.digests.join('').length} characters of records; declared ${a.declared}`);
    expect(a.digests.length).toBeGreaterThan(100);
    expect(b.digests).toEqual(a.digests);
    expect(c.digests).not.toEqual(a.digests);
    // Old against the facade: in every comparison the two sides' records are byte-identical too, except exactly the declared
    // differences (the other-shape stale home among the first scenarios), and nothing is unclassified.
    expect(a.unclassified).toBe(0);
    expect(a.declared).toBeGreaterThan(0);
    expect(a.digests.filter((d) => { const [old, neu] = d.split('\u0000'); return neu !== old; }).length).toBe(a.declared);
  }, 300_000);

  describe.runIf(FULL)('FULL budget (VITE_CAL_DIFF_FULL=1, one seed per process, --no-fsModuleCache)', () => {
    const full = new Stats();
    let seedsRun = 0;
    for (const [i, seed] of SEEDS.entries()) {
      it(`seed ${i + 1} of ${SEEDS.length}: ${FULL_CHUNKS_PER_SEED} chunks x ${FULL_CASES_PER_CHUNK} random cases, no unclassified difference`, async () => {
        const s = new Stats();
        const t0 = Date.now();
        for (let chunk = 0; chunk < FULL_CHUNKS_PER_SEED; chunk++) await runRandomChunk(seed, chunk, FULL_CASES_PER_CHUNK, s);
        console.log(describeStats(`FULL seed ${i + 1} (0x${seed.toString(16)})`, s, Date.now() - t0));
        for (const d of s.unclassified.slice(0, 10)) console.log(`CALDIFF FULL difference: ${d}`);
        for (const d of [...s.inspectorUnexplained, ...s.detectorUnrefused, ...s.judgeContradictions].slice(0, 10)) console.log(`CALDIFF FULL judge finding: ${d}`);
        console.log(`CALDIFF FULL seed ${i + 1} declared cases:\n${s.declaredCases.map((d) => `  ${d}`).join('\n')}`);
        full.mergeFrom(s);
        seedsRun++;
        expect(s.unclassified).toEqual([]);
        expect([...s.declaredShapes.keys()].filter((k) => !SHAPE_KEYS.includes(k))).toEqual([]);
        if (!TOOL_SIDE) expect(shapeCounts(s)).toEqual(FULL_JUDGED_PER_SEED[i]!.declared);
        // Tool side (VITE_DIFF_SIDE=tool): seed 1 only is pinned, apart (the other seeds assert zero unclassified above).
        else if (i === 0) {
          expect(shapeCounts(s)).toEqual({ ...FULL_JUDGED_PER_SEED[0]!.declared, 'D-CAL-REFUSED/iii:event-create:redirect_refused': 1 });
          expect(Object.fromEntries(s.toolClasses)).toEqual(FULL_TOOL_SEED1);
        }
        expect({ inspected: s.inspected, unexplained: s.inspectorUnexplained, unrefused: s.detectorUnrefused, contradictions: s.judgeContradictions })
          .toEqual({ inspected: FULL_JUDGED_PER_SEED[i]!.inspected, unexplained: [], unrefused: [], contradictions: [] });
        expect(s.maxInFlight).toBe(1);
        expect(s.listEventsOverBound).toBe(0);
        for (const [k, max] of Object.entries(PLAN_FAN_OUT)) expect(s.fanOut.get(k)?.max ?? 0, k).toBeLessThanOrEqual(max);
        for (const [k, max] of Object.entries(PLAN_FAN_OUT)) expect(s.fanOutNew.get(k) ?? 0, `facade ${k}`).toBeLessThanOrEqual(max);
        expect({ comparisons: s.comparisons, perTool: Object.fromEntries(s.perTool) }).toEqual(FULL_PER_SEED[i]);
        expect(Object.keys(FULL_MIN_SUCCESS_PER_SEED).sort()).toEqual([...SUCCESS_KEYS].sort());
        for (const [k, min] of Object.entries(FULL_MIN_SUCCESS_PER_SEED)) expect(s.successes.get(k) ?? 0, k).toBeGreaterThanOrEqual(min);
      }, 3_600_000);
    }
    it('totals: all six seeds in this process, no unclassified difference', () => {
      console.log(describeStats('FULL', full, 0));
      // Needs every seed in this process (a seed run alone with -t "seed N of 6" leaves this test out by name).
      expect(seedsRun).toBe(SEEDS.length);
      expect(full.unclassified).toEqual([]);
      expect(shapeCounts(full)).toEqual(FULL_TOTALS.declared);
      expect(full.comparisons).toBe(FULL_TOTALS.comparisons);
      expect(full.inspected).toBe(FULL_TOTALS.inspected);
    });
  });
});

// =====================================================================================================================
// Teeth: the comparison sees each kind of difference. Each adapter makes the NEW side deliberately faulty in one way;
// the comparison must report it as unclassified, naming what differed.

type StateApi = AppDeps['state'];
type Around = (name: string, call: (...a: unknown[]) => Promise<unknown>, args: unknown[]) => Promise<unknown>;
/** The state port with every call passed through `around` (which may add, hold back, or answer calls itself). */
function aroundState(inner: StateApi, around: Around): StateApi {
  return new Proxy(inner, {
    get(t, p) {
      const v: unknown = Reflect.get(t, p, t);
      if (typeof v !== 'function' || typeof p !== 'string') return v;
      return (...args: unknown[]): Promise<unknown> => around(p, (...a: unknown[]) => (v as (...x: unknown[]) => Promise<unknown>).apply(t, a), args);
    },
  });
}
type Level = 'info' | 'warn' | 'error';
type LogCall = (level: Level, e: Parameters<AppDeps['log']['info']>[0], f: Parameters<AppDeps['log']['info']>[1], n: number) => void;
/** The logger (as both deps.log and sctx.log) with every call passed through `call`; `n` counts calls from 0. */
const relog = (call: (inner: AppDeps['log']) => LogCall): Adapter['parts'] => (p) => {
  const inner = p.deps.log;
  const f = call(inner);
  let n = 0;
  const log: AppDeps['log'] = { info: (e, x) => f('info', e, x, n++), warn: (e, x) => f('warn', e, x, n++), error: (e, x) => f('error', e, x, n++) };
  return { deps: { ...p.deps, log }, sctx: { ...p.sctx, log } };
};
/** The egress with davFetch requests rewritten by `f` (given the request's index in the run). */
const rerequest = (f: (req: Parameters<AppDeps['egress']['davFetch']>[0], i: number) => Parameters<AppDeps['egress']['davFetch']>[0]): Adapter['parts'] => (p) => {
  let i = 0;
  const inner = p.deps.egress;
  return { deps: { ...p.deps, egress: { ...inner, davFetch: (req) => inner.davFetch(f(req, i++)) } }, sctx: p.sctx };
};

const ADAPTERS = {
  extraCacheRead: {
    name: 'an extra cache read',
    parts: (p) => {
      let done = false;
      return { deps: { ...p.deps, state: aroundState(p.deps.state, async (name, call, args) => {
        if (name === 'cacheGet' && !done) { done = true; await call(...args); }
        return call(...args);
      }) }, sctx: p.sctx };
    },
  },
  swappedStateCalls: {
    name: 'two storage calls swapped (the circuit check made before the first cache read)',
    parts: (p) => {
      const inner = p.deps.state;
      let early: Promise<unknown> | null = null;
      let used = false;
      return { deps: { ...p.deps, state: aroundState(inner, async (name, call, args) => {
        if (name === 'cacheGet' && early === null) {
          early = inner.checkCircuitFor('icloud', await secretFingerprint(p.deps.env, 'APPLE_APP_PASSWORD'));
          await early;
        } else if (name === 'checkCircuitFor' && early !== null && !used) {
          used = true;
          return early;
        }
        return call(...args);
      }) }, sctx: p.sctx };
    },
  },
  headerReordered: {
    name: 'one request header reordered',
    parts: rerequest((req, i) => (i === 0 && req.headers !== undefined ? { ...req, headers: Object.fromEntries(Object.entries(req.headers).reverse()) } : req)),
  },
  headerCase: {
    name: 'one header value changed in letter case',
    parts: rerequest((req, i) => (i === 0 && req.headers?.['Content-Type'] !== undefined
      ? { ...req, headers: { ...req.headers, 'Content-Type': req.headers['Content-Type'].replace('utf-8', 'UTF-8') } } : req)),
  },
  bodyByte: {
    name: 'one body byte changed (in the PRODID of a PUT, which the server stores without reading)',
    parts: rerequest((req) => {
      if (req.method !== 'PUT' || req.body === undefined) return req;
      const at = req.body.indexOf('PRODID:-//') + 'PRODID:-//'.length;
      return { ...req, body: `${req.body.slice(0, at)}${req.body[at]!.toUpperCase()}${req.body.slice(at + 1)}` };
    }),
  },
  logDropped: { name: 'a log line dropped', parts: relog((inner) => (level, e, f, n) => { if (n > 0) inner[level](e, f); }) },
  logAdded: {
    name: 'a log line added',
    parts: relog((inner) => (level, e, f, n) => {
      inner[level](e, f);
      if (n === 0) inner.info('gate', { cid: f?.cid, decision: 'none', reason: 'extra' });
    }),
  },
  logFieldChanged: { name: 'a log line with one field changed', parts: relog((inner) => (level, e, f, n) => inner[level](e, n === 0 ? { ...f, reason: 'changed' } : f)) },
  resultKeyReordered: {
    name: 'a result key reordered',
    service: (svc) => ({ ...svc, createEvent: async (i) => { const { eventId, ...rest } = await svc.createEvent(i); return { ...rest, eventId }; } }),
  },
  errorDetailChanged: {
    name: 'an error detail changed',
    service: (svc) => ({
      ...svc,
      updateEvent: async (i) => {
        try {
          return await svc.updateEvent(i);
        } catch (e) {
          if (e instanceof BridgeError) throw new BridgeError(e.code, { ...e.detail, reason: 'changed' });
          throw e;
        }
      },
    }),
  },
  quotaAfterWrite: {
    name: 'the quota charge moved after the write',
    parts: (p) => {
      const held: (() => Promise<unknown>)[] = [];
      const state = aroundState(p.deps.state, async (name, call, args) => {
        if (name !== 'countQuota') return call(...args);
        held.push(() => call(...args));
        return { used: 0 };
      });
      const inner = p.deps.egress;
      const egress = {
        ...inner,
        davFetch: async (req: Parameters<AppDeps['egress']['davFetch']>[0]) => {
          try {
            return await inner.davFetch(req);
          } finally {
            if (req.method === 'PUT' || req.method === 'DELETE') for (const h of held.splice(0)) await h();
          }
        },
      };
      return { deps: { ...p.deps, state, egress }, sctx: p.sctx };
    },
  },
  etagAfter: { name: 'the after-state changed: one stored ETag', after: (p) => { const r = [...p.dav.resources.values()][0]; if (r !== undefined) r.etag = '"tampered"'; } },
  resourceAfter: { name: 'the after-state changed: one stored resource', after: (p) => { const r = [...p.dav.resources.values()][0]; if (r !== undefined) r.body += 'X-TAMPERED:1\r\n'; } },
  otherUid: {
    name: 'a different UID drawn',
    service: (svc) => ({ ...svc, createEvent: async (i) => { crypto.randomUUID(); return svc.createEvent(i); } }),
  },
  extraClockRead: {
    name: 'an extra read of deps.now()',
    service: (svc, p) => ({ ...svc, createEvent: async (i) => { p.deps.now(); return svc.createEvent(i); } }),
  },
  refusesWrite: {
    name: 'a write refused before the wire (as an enforcing checker would refuse it), though nothing judged it refusable',
    parts: (p) => {
      const inner = p.deps.egress;
      return {
        deps: {
          ...p.deps,
          egress: {
            ...inner,
            davFetch: async (req: Parameters<AppDeps['egress']['davFetch']>[0]) => {
              if (req.method !== 'PUT') return inner.davFetch(req);
              p.sctx.log.warn('upstream', { cid: p.sctx.correlationId, route: 'event-create', code: 'route_refused', reason: 'path_noncanonical_escape' });
              throw new BridgeError('internal', { reason: 'route_refused' });
            },
          },
        },
        sctx: p.sctx,
      };
    },
  },
} satisfies Record<string, Adapter>;

interface Tooth { readonly adapter: Adapter; readonly scenario: string; readonly fields: readonly RecField[]; readonly only?: boolean }
/** Each tooth: the adapter, the scenario it runs on, and the fields that must differ (`only`: exactly these). */
const TEETH: readonly Tooth[] = [
  { adapter: ADAPTERS.extraCacheRead, scenario: 'list-cold', fields: ['state', 'timeline'] },
  // The timeline names a state call by its position only, so a swap shows in the state list (where the arguments are).
  { adapter: ADAPTERS.swappedStateCalls, scenario: 'get-plain-cold', fields: ['state'], only: true },
  // The wire delivers headers sorted by name, so only the egress-level record (headers as an ordered list) can see this.
  { adapter: ADAPTERS.headerReordered, scenario: 'list-cold', fields: ['egress'], only: true },
  { adapter: ADAPTERS.headerCase, scenario: 'list-cold', fields: ['egress', 'wire'], only: true },
  { adapter: ADAPTERS.bodyByte, scenario: 'create-attendee-allowed', fields: ['egress', 'wire', 'after'], only: true },
  { adapter: ADAPTERS.logDropped, scenario: 'events-week-cold', fields: ['logs', 'timeline'] },
  { adapter: ADAPTERS.logAdded, scenario: 'events-week-cold', fields: ['logs', 'timeline'] },
  { adapter: ADAPTERS.logFieldChanged, scenario: 'events-week-cold', fields: ['logs'], only: true },
  { adapter: ADAPTERS.resultKeyReordered, scenario: 'create-attendee-allowed', fields: ['outcome'], only: true },
  { adapter: ADAPTERS.errorDetailChanged, scenario: 'update-stale-etag', fields: ['outcome'], only: true },
  { adapter: ADAPTERS.quotaAfterWrite, scenario: 'create-attendee-allowed', fields: ['timeline'], only: true },
  { adapter: ADAPTERS.etagAfter, scenario: 'create-attendee-allowed', fields: ['after'], only: true },
  { adapter: ADAPTERS.resourceAfter, scenario: 'update-plain-cold', fields: ['after'], only: true },
  { adapter: ADAPTERS.otherUid, scenario: 'create-attendee-allowed', fields: ['outcome', 'egress', 'wire', 'after', 'draws', 'timeline'] },
  { adapter: ADAPTERS.extraClockRead, scenario: 'create-attendee-allowed', fields: ['timeline'], only: true },
  { adapter: ADAPTERS.refusesWrite, scenario: 'create-put-faults', fields: ['outcome', 'egress', 'wire', 'logs', 'after'] },
];

/** Runs every tooth through one comparison with `classifier`; returns each tooth's verdict and its description line. */
async function runTeeth(classifier?: Classifier): Promise<{ tooth: Tooth; verdict: Verdict; line: string }[]> {
  const out: { tooth: Tooth; verdict: Verdict; line: string }[] = [];
  for (const tooth of TEETH) {
    const s = new Stats();
    const { verdict } = await compareCase((await scenarioNamed(tooth.scenario)).c, NO_FAULTS, s, { adapter: tooth.adapter, ...(classifier === undefined ? {} : { classifier }) });
    out.push({ tooth, verdict, line: s.unclassified[0] ?? '' });
  }
  return out;
}

describe('the comparison has teeth: a deliberately faulty new side is an unclassified difference, named by what differed', () => {
  it('every tooth is red, for the right reason', async () => {
    const results = await runTeeth();
    console.log(`CALDIFF teeth:\n${results.map((r) => `  ${r.tooth.adapter.name}: ${r.verdict.kind === 'unclassified' ? r.verdict.fields.join(',') : r.verdict.kind}`).join('\n')}`);
    for (const { tooth, verdict, line } of results) {
      expect(verdict.kind, tooth.adapter.name).toBe('unclassified');
      if (verdict.kind !== 'unclassified') continue;
      if (tooth.only === true) expect([...verdict.fields].sort(), tooth.adapter.name).toEqual([...tooth.fields].sort());
      else for (const f of tooth.fields) expect(verdict.fields, `${tooth.adapter.name}: ${f}`).toContain(f);
      expect(line, tooth.adapter.name).toContain(`differs in ${verdict.fields.join(',')}`);
    }
    // The same scenarios without an adapter are equal (the teeth measure the adapters, not the scenarios).
    for (const name of new Set(TEETH.map((t) => t.scenario))) expect((await compareCase((await scenarioNamed(name)).c, NO_FAULTS, new Stats())).verdict, name).toEqual({ kind: 'equal' });
  }, 120_000);
});

// =====================================================================================================================
// The classifier's teeth: a classifier that accepts any refusal, one that ignores log lines and one that ignores the
// after-state each let a tooth through, so the test above would fail under any of them; D-CAL-REFUSED itself is strict.

/** Accepts any difference whose new side ends in an error as a refusal. */
const acceptsAnyRefusal: Classifier = (_c, old, neu) => {
  const v = classify(old, neu);
  return v.kind === 'unclassified' && neu.outcome.startsWith('err ') ? { kind: 'declared', id: 'D-CAL-REFUSED', shape: 'any refusal' } : v;
};
/** Compares everything but the log lines (and their places on the timeline). */
const ignoresLogs: Classifier = (_c, old, neu) => {
  const strip = (r: Rec): Rec => ({ ...r, logs: '', timeline: r.events.filter((e) => !e.startsWith('L#')).join(' ') });
  return classify(strip(old), strip(neu));
};
/** Compares everything but the after-state. */
const ignoresAfter: Classifier = (_c, old, neu) => classify({ ...old, after: '' }, { ...neu, after: '' });

/**
 * A copy of an old-side record with one more storage call `call` at timeline position `pos` (later calls renumbered):
 * `inside`, it belongs to the request exchange starting at `pos` (inside that request's window); otherwise it comes just
 * before that exchange (every exchange start from `pos` on moves one place later).
 */
function withOldStateCall(r: Rec, pos: number, call: string, inside: boolean): Rec {
  const m = r.events.slice(0, pos).filter((e) => e.startsWith('S#')).length;
  const bump = (s: string): string => s.replace(/^([Ss])#(\d+)/, (_x, p: string, n: string) => `${p}#${Number(n) >= m ? Number(n) + 1 : Number(n)}`);
  const events = [...r.events.slice(0, pos), `S#${m}`, ...r.events.slice(pos).map(bump)];
  const state = r.state === '' ? [] : r.state.split('\n');
  const at = state.findIndex((l) => { const x = /^S#(\d+) /.exec(l); return x !== null && Number(x[1]) >= m; });
  const bumped = state.map(bump);
  const withCall = at < 0 ? [...bumped, `S#${m} ${call}`] : [...bumped.slice(0, at), `S#${m} ${call}`, ...bumped.slice(at)];
  const requests = r.requests.map((q) => ({ ...q, exchangeAt: q.exchangeAt > pos || (q.exchangeAt === pos && !inside) ? q.exchangeAt + 1 : q.exchangeAt }));
  return { ...r, events, timeline: events.join(' '), state: withCall.join('\n'), requests };
}

describe('the classifier has teeth', () => {
  it('each broken classifier lets a tooth through that the real one reports', async () => {
    const leaks = async (c: Classifier): Promise<string[]> => (await runTeeth(c)).filter((r) => r.verdict.kind !== 'unclassified').map((r) => r.tooth.adapter.name);
    const any = await leaks(acceptsAnyRefusal);
    const logs = await leaks(ignoresLogs);
    const after = await leaks(ignoresAfter);
    console.log(`CALDIFF classifier teeth: accepts any refusal lets through [${any.join('; ')}]; ignores log lines [${logs.join('; ')}]; ignores the after-state [${after.join('; ')}]`);
    expect(any).toContain(ADAPTERS.refusesWrite.name);
    expect(any).toContain(ADAPTERS.errorDetailChanged.name);
    expect(logs).toEqual([ADAPTERS.logDropped.name, ADAPTERS.logAdded.name, ADAPTERS.logFieldChanged.name]);
    expect([...after].sort()).toEqual([ADAPTERS.etagAfter.name, ADAPTERS.resourceAfter.name].sort());
  }, 300_000);

  it('D-CAL-REFUSED: the real judge declares exactly the refusal the enforcing path makes, and nothing else', async () => {
    // A request the old client sends that the declaration does not admit: a GET of an event whose file name starts with a
    // dot (the old client's path rules allow it; every route's item pattern refuses a leading '.'). It is get_event's second
    // request (the probe of 'home' comes first), so everything before it is identical on both sides.
    const base = scDav();
    const world: CaseSpec = {
      ...(await scenarioNamed('get-plain-cold')).c, label: 'judged hidden event', sub: 'judged:hidden', state: { cache: 'valid', quotas: [], backups: 'empty', circuit: 'closed' },
      dav: { ...base, resources: [...base.resources, { cal: 0, name: '.hidden.ics', ics: base.resources[0]!.ics.replace('PLAIN-2', 'HIDDEN-1') }] },
      input: JSON.stringify({ eventId: sid('.hidden.ics') }),
    };
    const hOld = await runOnce('old', world, NO_FAULTS);
    const hNeu = await runOnce('new', world, NO_FAULTS);
    expect(hOld.outcome.startsWith('ok ')).toBe(true);
    // Not judged yet: the seam refuses nothing it has not judged.
    expect(classify(hOld, hNeu).kind).toBe('unclassified');
    const summary = await judgeOldSide(hOld);
    expect(summary.refused).toEqual(['request:event-get:route_refused:path_unmatched']);
    expect(hOld.requests.map((q) => REQUEST_JUDGE(q).refused)).toEqual([false, true]);
    expect(classify(hOld, hNeu)).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:event-get:path_unmatched' });
    // The same refusal with one more log line, or one more storage call, before it: not the declared class.
    const extraGateLine: Adapter = { name: 'an extra line', parts: relog((inner) => (level, e, f, n) => { inner[level](e, f); if (n === 0) inner.info('gate', { cid: f?.cid, decision: 'none', reason: 'extra' }); }) };
    expect(classify(hOld, await runOnce('new', world, NO_FAULTS, extraGateLine)).kind).toBe('unclassified');
    expect(classify(hOld, await runOnce('new', world, NO_FAULTS, ADAPTERS.extraCacheRead)).kind).toBe('unclassified');

    // A refusal the checker does NOT make is never accepted: the real judge accepts create-put-faults' PUT, so a new side
    // that refuses it (as an enforcing checker would) stays unclassified.
    const cp = (await scenarioNamed('create-put-faults')).c;
    const cpOld = await runOnce('old', cp, NO_FAULTS);
    await judgeOldSide(cpOld);
    expect(cpOld.requests.every((q) => !REQUEST_JUDGE(q).refused)).toBe(true);
    expect(classify(cpOld, await runOnce('new', cp, NO_FAULTS, ADAPTERS.refusesWrite)).kind).toBe('unclassified');

    // A stub judge (in this test only, never in a budget) that refuses get-plain-cold's GET of the client's event, and a
    // faulty new side that refuses that GET before the wire with a refusal line and an error of its choosing.
    const c = (await scenarioNamed('get-plain-cold')).c;
    const plain = await runOnce('old', c, NO_FAULTS);
    // The real checker accepts plain.ics, so the stub's refusals need an old record whose read names an encoded control
    // character (formOf reads the form from the request alone): the GET's URL and the client's path respelled
    // (`plain.ics` as `a%09b.ics`, metadata the comparison never compares; everything compared is the old run's).
    const respell = (s: string): string => s.replace('plain.ics', 'a%09b.ics');
    const old: Rec = { ...plain, requests: plain.requests.map((q) => (q.method === 'GET' ? { ...q, url: respell(q.url) } : q)),
      origin: { ...plain.origin, clientPaths: plain.origin.clientPaths.map(respell) } };
    const stub =(method: string, rule: string, route = 'event-get'): RequestJudge => (q) => (q.method === method
      ? { refused: true, at: 'request', route, code: 'route_refused', rule } : { refused: false });
    const refusesGet = (rule: string, error: BridgeError = new BridgeError('internal', { reason: 'route_refused' })): Adapter => ({
      name: `the GET refused before the wire under ${rule}`,
      parts: (p) => ({ deps: { ...p.deps, egress: { ...p.deps.egress, davFetch: async (req) => {
        if (req.method !== 'GET') return p.deps.egress.davFetch(req);
        p.sctx.log.warn('upstream', { cid: p.sctx.correlationId, route: 'event-get', code: 'route_refused', reason: rule });
        throw error;
      } } }, sctx: p.sctx }),
    });
    const control = await runOnce('new', c, NO_FAULTS, refusesGet('path_encoded_control'));
    const getJudge = stub('GET', 'path_encoded_control');
    // A listed combination (a client id's event, event-get, path_encoded_control): the declared class, under that shape.
    expect(classify(old, control, getJudge)).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:event-get:path_encoded_control' });
    // The same judge and line over the read of plain.ics, which holds no encoded control character: the rule without the
    // request's own form is not admitted.
    expect(classify(plain, control, getJudge).kind).toBe('unclassified');
    // The refusal of a legacy spelling is never the class, even with a judge that claims it and a line that matches: those
    // spellings must keep working, so it stays a defect.
    expect(classify(old, await runOnce('new', c, NO_FAULTS, refusesGet('path_noncanonical_escape')), stub('GET', 'path_noncanonical_escape')).kind).toBe('unclassified');
    // A combination not on the closed list (event-get under path_char): unclassified, though judge and line agree.
    expect(classify(old, await runOnce('new', c, NO_FAULTS, refusesGet('path_char')), stub('GET', 'path_char')).kind).toBe('unclassified');
    // The ceiling's rule claimed for a request that is not over the ceiling: unclassified.
    expect(classify(old, await runOnce('new', c, NO_FAULTS, refusesGet('requests_capped')), stub('GET', 'requests_capped')).kind).toBe('unclassified');
    // Not under another rule than the line names, not when the judge refuses another request.
    expect(classify(old, control, stub('GET', 'path_unmatched')).kind).toBe('unclassified');
    expect(classify(old, control, stub('PROPFIND', 'path_encoded_control', 'calendar-probe')).kind).toBe('unclassified');
    // The error compared EXACTLY: one detail field more, or another reason, is not the class.
    const withField = await runOnce('new', c, NO_FAULTS, refusesGet('path_encoded_control', new BridgeError('internal', { reason: 'route_refused', field: 'eventId' })));
    expect(classify(old, withField, getJudge).kind).toBe('unclassified');
    const hostRefused = await runOnce('new', c, NO_FAULTS, refusesGet('path_encoded_control', new BridgeError('internal', { reason: 'host_refused' })));
    expect(classify(old, hostRefused, getJudge).kind).toBe('unclassified');
    // The after-state compared: the same refusal with one stored ETag changed afterwards is not the class.
    const tampered: Adapter = { name: 'the refusal, then a stored ETag changed', parts: refusesGet('path_encoded_control').parts!, after: ADAPTERS.etagAfter.after };
    expect(classify(old, await runOnce('new', c, NO_FAULTS, tampered), getJudge).kind).toBe('unclassified');
    // Nor when anything else also differs before the refusal: an extra cache read, an extra log line.
    const both: Adapter = { name: 'an extra cache read, then the refusal', parts: (p) => refusesGet('path_encoded_control').parts!({ ...p, ...ADAPTERS.extraCacheRead.parts(p) }) };
    expect(classify(old, await runOnce('new', c, NO_FAULTS, both), getJudge).kind).toBe('unclassified');
    const extraLine: Adapter = {
      name: 'an extra log line, then the refusal',
      parts: (p) => {
        const q = refusesGet('path_encoded_control').parts!(p);
        const davFetch = async (req: Parameters<AppDeps['egress']['davFetch']>[0]): Promise<Awaited<ReturnType<AppDeps['egress']['davFetch']>>> => {
          if (req.method === 'GET') p.sctx.log.info('gate', { cid: p.sctx.correlationId, decision: 'none', reason: 'extra' });
          return q.deps.egress.davFetch(req);
        };
        return { deps: { ...q.deps, egress: { ...q.deps.egress, davFetch } }, sctx: q.sctx };
      },
    };
    expect(classify(old, await runOnce('new', c, NO_FAULTS, extraLine), getJudge).kind).toBe('unclassified');
  }, 120_000);

  it('the expected errors are literals, equal to what the recorder writes for each freshly built error', () => {
    for (const [code, reason] of EXPECTED_ERRORS) {
      const key = reason === null ? code : `${code}{${reason}}`;
      expect(EXPECTED_OUTCOMES[key], key).toBe(errorOutcome(new BridgeError(code as 'internal', reason === null ? {} : { reason })));
    }
    expect(Object.keys(EXPECTED_OUTCOMES).sort()).toEqual(EXPECTED_ERRORS.map(([c, r]) => (r === null ? c : `${c}{${r}}`)).sort());
  });

  it('D-CAL-REFUSED at a first request: only that request\'s circuit check is excused, nothing else', async () => {
    // D6b D-FIX-HOME: a cached home of another shape is no longer refused; the new side drops it and discovers the home
    // once, as the old code did after its 404, and both sides end with the discovered home cached.
    const stale = (await scenarioNamed('list-stale-other-shape')).c;
    const sOld = await runOnce('old', stale, NO_FAULTS);
    const sNeu = await runOnce('new', stale, NO_FAULTS);
    const cacheLine = (r: Rec): string => r.after.split('\n').find((l) => l.startsWith('C dav:caldav=')) ?? '';
    expect([sOld.outcome === sNeu.outcome, cacheLine(sOld).includes('/123/calendars/'), cacheLine(sNeu)]).toEqual([true, true, cacheLine(sOld)]);
    // A nested id with the home cached (moved here from that scenario): the old client's first request (the probe) after its
    // circuit check; the new side refuses the probe before any client call.
    const c = (await scenarioNamed('get-nested-id-breaker-fails')).c;
    const old = await runOnce('old', c, NO_FAULTS);
    const neu = await runOnce('new', c, NO_FAULTS);
    await judgeOldSide(old);
    const entry = old.events.indexOf('E#0');
    const window = old.events.slice(old.requests[0]!.exchangeAt, entry);
    expect(window.length).toBe(1);
    const k = Number(window[0]!.slice(2));
    expect(old.state.split('\n')[k]).toMatch(new RegExp(`^S#${k} checkCircuitFor\\(`));
    expect(classify(old, neu)).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:calendar-probe:path_unmatched' });
    // An EXTRA old-side storage call that is not that circuit check, before the refused request (outside its exchange) or
    // inside it: unclassified. So is a window whose one storage call is another method, or a cut moved to include an
    // earlier event.
    expect(classify(withOldStateCall(old, k, 'cacheGet(["dav:caldav"])', false), neu).kind).toBe('unclassified');
    expect(classify(withOldStateCall(old, k, 'cacheGet(["dav:caldav"])', true), neu).kind).toBe('unclassified');
    const renamed: Rec = { ...old, state: old.state.replace(new RegExp(`^S#${k} checkCircuitFor\\(`, 'm'), `S#${k} checkCircuit(`) };
    expect(classify(renamed, neu).kind).toBe('unclassified');
    const widened: Rec = { ...old, requests: old.requests.map((q, i) => (i === 0 ? { ...q, exchangeAt: q.exchangeAt - 1 } : q)) };
    expect(classify(widened, neu).kind).toBe('unclassified');
    // A new side that skips one of the old side's storage calls before the refusal (its first cache read): unclassified.
    const skipsRead: Adapter = {
      name: 'the first cache read skipped',
      parts: (p) => {
        let done = false;
        return { deps: { ...p.deps, state: aroundState(p.deps.state, async (name, call, args) => {
          if (name === 'cacheGet' && !done) { done = true; return null; }
          return call(...args);
        }) }, sctx: p.sctx };
      },
    };
    expect(classify(old, await runOnce('new', c, NO_FAULTS, skipsRead)).kind).toBe('unclassified');
    // The after-state compared: the old side went on (it dropped the stale entry, discovered the home again, noted the
    // breaker), so its cache and breaker rows may differ; a stored resource changed on the new side may not.
    expect(classify(old, await runOnce('new', c, NO_FAULTS, ADAPTERS.etagAfter)).kind).toBe('unclassified');
  }, 120_000);

  it('D-CAL-REFUSED for a redirect hop: declared only as the judge refuses that hop and the new side ends exactly there', async () => {
    const sc = await scenarioNamed('update-put-faults');
    const putAt = async (kind: 'redirect-contacts' | 'redirect-partition'): Promise<{ old: Rec; f: Parameters<typeof runOnce>[2] }> => {
      const base = await runOnce('old', sc.c, NO_FAULTS);
      const q = base.requests.find((x) => x.method === 'PUT')!;
      const f = { dav: { at: q.wireAt, kind }, state: null } as const;
      const old = await runOnce('old', sc.c, f);
      await judgeOldSide(old);
      return { old, f };
    };
    // The contacts host: the old side followed the redirect and wrote there; the product's hop re-check refuses that hop.
    const contacts = await putAt('redirect-contacts');
    const put = contacts.old.requests.find((x) => x.method === 'PUT')!;
    expect(put.hops.length).toBe(2);
    expect(REQUEST_JUDGE(put)).toEqual({ refused: true, at: 'hop', route: 'event-put', code: 'upstream_unavailable', rule: 'redirect_refused', hop: 1 });
    const real = await runOnce('new', sc.c, contacts.f);
    expect(classify(contacts.old, real)).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'iii:event-put:redirect_refused' });
    const line = JSON.stringify({ level: 'warn', event: 'upstream', cid: 'cid-cal-diff-0001', route: 'event-put', code: 'upstream_unavailable', reason: 'redirect_refused' });
    const rejected = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
    // A new side that refuses the ORIGINAL request where the judge refuses only the hop: unclassified.
    const refusesPut: Adapter = {
      name: 'the PUT itself refused',
      parts: (p) => ({ deps: { ...p.deps, egress: { ...p.deps.egress, davFetch: async (req) => {
        if (req.method !== 'PUT') return p.deps.egress.davFetch(req);
        p.sctx.log.warn('upstream', { cid: p.sctx.correlationId, route: 'event-put', code: 'upstream_unavailable', reason: 'redirect_refused' });
        throw rejected();
      } } }, sctx: p.sctx }),
    };
    expect(classify(contacts.old, await runOnce('new', sc.c, contacts.f, refusesPut)).kind).toBe('unclassified');
    // A new side that FOLLOWED the hop (and then refused): unclassified.
    const followsHop: Adapter = {
      name: 'the hop followed, then refused',
      parts: (p) => ({ deps: { ...p.deps, egress: { ...p.deps.egress, davFetch: async (req) => {
        if (req.onRedirect === undefined) return p.deps.egress.davFetch(req);
        const followed = { service: req.service, method: req.method, url: req.url, ...(req.headers !== undefined ? { headers: req.headers } : {}),
          ...(req.body !== undefined ? { body: req.body } : {}), timeoutMs: req.timeoutMs, maxResponseBytes: req.maxResponseBytes };
        await p.deps.egress.davFetch(followed).catch(() => undefined);
        p.sctx.log.warn('upstream', { cid: p.sctx.correlationId, route: 'event-put', code: 'upstream_unavailable', reason: 'redirect_refused' });
        throw rejected();
      } } }, sctx: p.sctx }),
    };
    const followed = await runOnce('new', sc.c, contacts.f, followsHop);
    expect(followed.requests.find((x) => x.method === 'PUT')!.hops.length).toBe(2);
    expect(classify(contacts.old, followed).kind).toBe('unclassified');
    // A hop the judge ALLOWS (another partition of the same service, same path) that the new side nevertheless refused,
    // with exactly the shape of a refused hop: unclassified.
    const partition = await putAt('redirect-partition');
    expect(partition.old.requests.every((x) => !REQUEST_JUDGE(x).refused)).toBe(true);
    const refusesEveryHop: Adapter = {
      name: 'every hop refused',
      parts: (p) => ({ deps: { ...p.deps, egress: { ...p.deps.egress, davFetch: async (req) => {
        if (req.onRedirect === undefined) return p.deps.egress.davFetch(req);
        let asked = false;
        try {
          return await p.deps.egress.davFetch({ ...req, onRedirect: () => { asked = true; return false; } });
        } catch (e) {
          if (asked) p.sctx.log.warn('upstream', { cid: p.sctx.correlationId, route: 'event-put', code: 'upstream_unavailable', reason: 'redirect_refused' });
          throw e;
        }
      } } }, sctx: p.sctx }),
    };
    const refusedAnyway = await runOnce('new', sc.c, partition.f, refusesEveryHop);
    expect(refusedAnyway.logLines.at(-1)).toBe(line);
    expect(classify(partition.old, refusedAnyway).kind).toBe('unclassified');
    expect(classify(partition.old, await runOnce('new', sc.c, partition.f)).kind).toBe('equal');
  }, 180_000);

  it('D-CAL-REFUSED before a breaker: open, failing and older-credential breakers, each a named sub-shape, strictly', async () => {
    // The breaker open: the old client answers circuit_open from its check before the probe; the new side refuses the
    // probe before its client is reached. The request is the control run's (the breaker closed). (D6b D-FIX-HOME: moved from
    // list-stale-other-shape-breaker-open, whose cached home the new side now drops and rediscovers, to the (ii) scenario.)
    const open = (await scenarioNamed('get-nested-id-breaker-open')).c;
    const oOld = await runOnce('old', open, NO_FAULTS);
    const oNeu = await runOnce('new', open, NO_FAULTS);
    await judgeOldSide(oOld);
    expect([oOld.requests.length, oOld.outcome, oNeu.outcome]).toEqual([0, EXPECTED_OUTCOMES.circuit_open, EXPECTED_OUTCOMES['internal{route_refused}']]);
    // Without the control run there is no request to judge: unclassified.
    expect(classify(oOld, oNeu).kind).toBe('unclassified');
    const oControl = await runOnce('old', { ...open, state: { ...open.state, circuit: 'closed' } }, NO_FAULTS);
    await judgeOldSide(oControl);
    expect(classify(oOld, oNeu, REQUEST_JUDGE, oControl)).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:calendar-probe:path_unmatched:breaker-open' });
    // A control run of another world (an event the routes admit): unclassified.
    const otherControl = await runOnce('old', { ...open, input: JSON.stringify({ eventId: sid('plain.ics') }), state: { ...open.state, circuit: 'closed' } }, NO_FAULTS);
    await judgeOldSide(otherControl);
    expect(classify(oOld, oNeu, REQUEST_JUDGE, otherControl).kind).toBe('unclassified');
    // A new side with one more log line, or an old side whose breaker check changed a table: unclassified.
    expect(classify(oOld, await runOnce('new', open, NO_FAULTS, ADAPTERS.logAdded), REQUEST_JUDGE, oControl).kind).toBe('unclassified');
    expect(classify({ ...oOld, stateWrites: oOld.stateWrites.map((x, i) => (i === oOld.stateWrites.length - 1 ? ['circuit'] : x)) }, oNeu, REQUEST_JUDGE, oControl).kind)
      .toBe('unclassified');

    // The breaker check failing, each fault kind: the old side answers that failure's internal error; compareCase makes
    // the control run (without the failing storage call) and declares the sub-shape.
    const fails = await scenarioNamed('get-nested-id-breaker-fails');
    const fBase = await runOnce('old', fails.c, NO_FAULTS);
    const kinds: string[] = [];
    for (const f of fails.faults(fBase)) {
      const s = new Stats();
      const { old, verdict } = await compareCase(fails.c, f, s);
      kinds.push(`${f.state!.kind}:${old.outcome === EXPECTED_OUTCOMES.internal ? 'internal' : old.outcome === EXPECTED_OUTCOMES['internal{state_method_missing}'] ? 'state_method_missing' : '?'}`);
      expect(verdict, f.state!.kind).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:calendar-probe:path_unmatched:breaker-check-failed' });
      expect(s.controlRuns).toBe(1);
    }
    expect(kinds).toEqual(['error:internal', 'missing:state_method_missing', 'type:state_method_missing']);

    // A breaker opened under an older credential: the old client's check resets it (that storage call changed the
    // breaker's row), then probes; the new side refuses the probe and leaves the breaker as it was.
    const other = (await scenarioNamed('get-nested-id-breaker-other-credential')).c;
    const rOld = await runOnce('old', other, NO_FAULTS);
    const rNeu = await runOnce('new', other, NO_FAULTS);
    await judgeOldSide(rOld);
    const window = rOld.events.slice(rOld.requests[0]!.exchangeAt, rOld.events.indexOf('E#0'));
    expect(window.length).toBe(1);
    expect(rOld.stateWrites[Number(window[0]!.slice(2))]).toEqual(['circuit']);
    const breakerRow = (r: Rec): string => r.after.split('\n').filter((l) => l.startsWith('K ')).join('\n');
    expect(breakerRow(rOld)).not.toBe(breakerRow(rNeu));
    expect(classify(rOld, rNeu)).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:calendar-probe:path_unmatched:breaker-reset-deferred' });
    // The same record claiming the check changed nothing: the breaker's row is then an unexplained after-state difference.
    expect(classify({ ...rOld, stateWrites: rOld.stateWrites.map(() => []) }, rNeu).kind).toBe('unclassified');
  }, 120_000);

  it('the breaker reset is only deferred: the next call that reaches the transport performs it, and both worlds are then equal', async () => {
    // Two calls on one world per side: the refused probe of a nested id under a breaker opened with an older credential,
    // then a read of the plain event (a fresh service instance, as the tool layer makes one per call).
    const first = (await scenarioNamed('get-nested-id-breaker-other-credential')).c;
    const second: CaseSpec = { ...first, label: 'then a read of the plain event', input: JSON.stringify({ eventId: sid('plain.ics') }) };
    const twoCalls = async (side: 'old' | 'new'): Promise<[Rec, Rec]> => {
      const one = await runOnce(side, first, NO_FAULTS);
      return [one, await runOnce(side, second, NO_FAULTS, null, one.world)];
    };
    const [o1, o2] = await twoCalls('old');
    const [n1, n2] = await twoCalls('new');
    const breakerRow = (r: Rec): string => r.after.split('\n').filter((l) => l.startsWith('K ')).join('\n');
    expect(breakerRow(o1)).not.toBe(breakerRow(n1));
    // The second call: every recorded field equal on both sides, the whole world after it equal, and the reset made by the
    // new side's breaker check in this call (that storage call changed the breaker's row; the old side's changed nothing).
    expect(REC_FIELDS.filter((f) => o2[f] !== n2[f])).toEqual([]);
    expect(o2.outcome.startsWith('ok ')).toBe(true);
    const check = (r: Rec): readonly string[] => r.stateWrites[r.state.split('\n').findIndex((l) => / checkCircuitFor\(/.test(l))] ?? ['?'];
    expect([check(o2), check(n2)]).toEqual([[], ['circuit']]);
  }, 120_000);

  it('D-CAL-INSPECTED: declared only as the inspector and the detector agree and the new side ends exactly before the write', async () => {
    const sc = (await scenarioNamed('strict-d2-non-ascii-name-update')).c;
    const old = await runOnce('old', sc, NO_FAULTS);
    const neu = await runOnce('new', sc, NO_FAULTS);
    expect((await judgeOldSide(old)).explained).toEqual(['D2']);
    expect(classify(old, neu)).toEqual({ kind: 'declared', id: 'D-CAL-INSPECTED', shape: 'D2' });
    // What the new side has done when the inspector refuses, as the old side did it before its write: the cache read, the
    // breaker check, the reading (probe and GET, the breaker noted after the first answer), the gate's decision (no I/O),
    // the quota charge and the backup; then exactly the error and the one refusal line.
    expect(neu.state.split('\n').map((l) => /^S#\d+ (\w+)\(/.exec(l)?.[1])).toEqual(['cacheGet', 'checkCircuitFor', 'noteAuthFor', 'countQuota', 'putBackup']);
    expect(neu.routes).toEqual(['calendar-probe', 'event-get']);
    expect(neu.outcome).toBe(EXPECTED_OUTCOMES['internal{inspector_refused}']);
    expect(neu.logLines.at(-1)).toBe(JSON.stringify({ level: 'warn', event: 'upstream', cid: 'cid-cal-diff-0001', route: 'event-put', code: 'inspector_refused', reason: 'unparseable' }));
    // Afterwards only the event's stored resource line differs (its body and ETag): the backup and the counters are equal.
    const only = (a: string, b: string): string[] => { const x = new Set(b.split('\n')); return a.split('\n').filter((l) => !x.has(l)).map((l) => l.slice(0, l.indexOf(' ', 2))); };
    expect([only(old.after, neu.after), only(neu.after, old.after)]).toEqual([['R /123/calendars/home/d2-non-ascii-name.ics'], ['R /123/calendars/home/d2-non-ascii-name.ics']]);
    // An inspector refusal the detector does not explain: a finding of the judge, and unclassified.
    const blind = await runOnce('old', sc, NO_FAULTS);
    expect((await judgeOldSide(blind, () => null)).unexplained.length).toBe(1);
    expect(classify(blind, neu).kind).toBe('unclassified');
    // The detector's shape under another rule than the inspector's: a finding, and unclassified.
    const otherRule = await runOnce('old', sc, NO_FAULTS);
    expect((await judgeOldSide(otherRule, () => ({ shape: 'D8', rule: 'forbidden_field' }))).unexplained.length).toBe(1);
    expect(classify(otherRule, neu).kind).toBe('unclassified');
    // The right shape with one more storage call, or one fewer (the quota charge skipped), before the refusal: unclassified.
    expect(classify(old, await runOnce('new', sc, NO_FAULTS, ADAPTERS.extraCacheRead)).kind).toBe('unclassified');
    const skipsQuota: Adapter = { name: 'the quota charge skipped', parts: (p) => ({ deps: { ...p.deps, state: aroundState(p.deps.state,
      async (name, call, args) => (name === 'countQuota' ? { used: 0 } : call(...args))) }, sctx: p.sctx }) };
    expect(classify(old, await runOnce('new', sc, NO_FAULTS, skipsQuota)).kind).toBe('unclassified');
    // The client error differing by one detail field: unclassified.
    const reworded: Adapter = { name: 'the refusal with another reason', service: (svc) => ({ ...svc, updateEvent: async (i) => {
      try {
        return await svc.updateEvent(i);
      } catch (e) {
        if (e instanceof BridgeError) throw new BridgeError(e.code, { reason: 'unparseable' });
        throw e;
      }
    } }) };
    expect(classify(old, await runOnce('new', sc, NO_FAULTS, reworded)).kind).toBe('unclassified');
    // A new side that refused AFTER the write was sent (here: the refused body sent anyway, then the refusal): unclassified.
    const put = old.requests.find((q) => q.method === 'PUT')!;
    const sendsThenRefuses: Adapter = { name: 'the write sent, then refused', service: (svc, p) => ({ ...svc, updateEvent: async (i) => {
      try {
        return await svc.updateEvent(i);
      } catch (e) {
        await p.deps.egress.davFetch({ service: 'caldav', method: 'PUT', url: put.url, headers: Object.fromEntries(put.headers), ...(put.body === undefined ? {} : { body: put.body }),
          timeoutMs: put.timeoutMs, maxResponseBytes: put.maxResponseBytes }).catch(() => undefined);
        throw e;
      }
    } }) };
    const sent = await runOnce('new', sc, NO_FAULTS, sendsThenRefuses);
    expect(sent.requests.some((q) => q.method === 'PUT')).toBe(true);
    expect(classify(old, sent).kind).toBe('unclassified');
    // The refusal exactly, but another resource's ETag changed afterwards: unclassified.
    expect(classify(old, await runOnce('new', sc, NO_FAULTS, ADAPTERS.etagAfter)).kind).toBe('unclassified');
    // A detector hit on a body the new side nevertheless wrote (an equal write, with a detector that sees a shape in every
    // body): the comparison is equal, and the judge reports the hit, so a budget fails on it.
    const s = new Stats();
    const { verdict } = await compareCase((await scenarioNamed('update-plain-cold')).c, NO_FAULTS, s, { detector: () => ({ shape: 'D2', rule: 'unparseable' }) });
    expect(verdict).toEqual({ kind: 'equal' });
    expect(s.detectorUnrefused.length).toBe(1);
  }, 120_000);

  it('D-CAL-CEILING: declared only at the first request over the ceiling, exactly', async () => {
    const c = (await scenarioNamed('events-request-ceiling')).c;
    const old = await runOnce('old', c, NO_FAULTS);
    const neu = await runOnce('new', c, NO_FAULTS);
    await judgeOldSide(old);
    expect([old.exchanges, neu.exchanges, old.outcome.startsWith('ok ')]).toEqual([1_001, 1_000, true]);
    expect(neu.outcome).toBe(EXPECTED_OUTCOMES['internal{route_refused}']);
    const capped = JSON.stringify({ level: 'warn', event: 'upstream', cid: 'cid-cal-diff-0001', route: 'events-query', code: 'route_refused', reason: 'requests_capped' });
    expect(neu.logLines.at(-1)).toBe(capped);
    expect(classify(old, neu)).toEqual({ kind: 'declared', id: 'D-CAL-CEILING', shape: 'events-query:requests_capped' });
    // A new side that stops one request earlier with the same line and error: unclassified.
    const earlier: Adapter = {
      name: 'the ceiling one request early',
      parts: (p) => {
        let i = 0;
        return { deps: { ...p.deps, egress: { ...p.deps.egress, davFetch: async (req) => {
          if (i++ === 998) {
            p.sctx.log.warn('upstream', { cid: p.sctx.correlationId, route: 'events-query', code: 'route_refused', reason: 'requests_capped' });
            throw new BridgeError('internal', { reason: 'route_refused' });
          }
          return p.deps.egress.davFetch(req);
        } } }, sctx: p.sctx };
      },
    };
    expect(classify(old, await runOnce('new', c, NO_FAULTS, earlier)).kind).toBe('unclassified');
    // The refusal at the right request with another rule on its line: unclassified.
    const otherRule: Adapter = { name: 'the ceiling line with another rule', parts: relog((inner) => (level, e, f) => inner[level](e, f?.reason === 'requests_capped' ? { ...f, reason: 'path_unmatched' } : f)) };
    expect(classify(old, await runOnce('new', c, NO_FAULTS, otherRule)).kind).toBe('unclassified');
  }, 180_000);

  it('a generator without successful writes fails the coverage minimums', async () => {
    // The first 60 random cases of seed 1 with the write family switched off: every write fails before any I/O.
    const s = new Stats();
    const r = rng(SEEDS[0]! * 7919);
    for (let i = 0; i < 60; i++) {
      const c = await genCase(r, i);
      await runCase({ ...c, env: { ...c.env, CAP_CALENDAR_WRITE: 'false' } }, s);
    }
    const cov = coverage(s);
    const failing = Object.entries(MIN_COVERAGE).filter(([k, min]) => (cov[k] ?? 0) < min).map(([k]) => k);
    for (const k of ['ok:create_event', 'ok:update_event', 'ok:delete_event', 'ok:respond']) expect(failing, k).toContain(k);
  }, 120_000);
});

// =====================================================================================================================
// Direct assertions: the legacy guards end to end, the deadline sub-shape, the detector against the real inspector, and
// the teeth of the detector and of the realistic matrix.

const CIDV = 'cid-cal-diff-0001';
/** The direct detector-against-inspector differential's size (seeded random logical lines). */
const RANDOM_LINES = 20_000;
/** The refusal line the connector handles write for `route`, `code` and `rule`. */
const refusalLineOf = (route: string, rule: string, code = 'route_refused'): string => JSON.stringify({ level: 'warn', event: 'upstream', cid: CIDV, route, code, reason: rule });
/** One comparison of a named scenario (with `fault`, the scenario's fault variant of that index). */
async function compareNamed(name: string, fault: number | null = null): Promise<{ old: Rec; neu: Rec; verdict: Verdict }> {
  const sc = await scenarioNamed(name);
  const faults = fault === null ? NO_FAULTS : sc.faults(await runOnce('old', sc.c, NO_FAULTS))[fault]!;
  return compareCase(sc.c, faults, new Stats());
}
const methodsOf = (r: Rec): string[] => r.state.split('\n').map((l) => /^S#\d+ (\w+)\(/.exec(l)?.[1] ?? '').filter((x) => x !== '');

describe('the legacy guards of the path and header spellings, end to end', () => {
  it('each guard rule refuses a name the old code served: the exact client error, the exact refusal line, the declared shape', async () => {
    const seen: string[] = [];
    for (const [g, n] of GUARD_ITEMS) {
      const { old, neu, verdict } = await compareNamed(`get-guard-${g}-${n}`);
      const rule = g.startsWith('R2') ? 'path_percent_invalid' : 'path_double_encoding';
      expect(old.outcome.startsWith('ok '), n).toBe(true);
      expect(neu.outcome, n).toBe(EXPECTED_OUTCOMES['internal{route_refused}']);
      expect(neu.logLines.at(-1), n).toBe(refusalLineOf('event-get', rule));
      expect(verdict, n).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: `ii:event-get:${rule}:${g}` });
      seen.push(g);
    }
    for (const [g, seg] of GUARD_CALENDARS) {
      const rule = g.startsWith('R2') ? 'path_percent_invalid' : 'path_double_encoding';
      // The calendar's event read: refused at the calendar's probe.
      const get = await compareNamed(`get-guard-calendar-${g}`);
      expect([get.old.outcome.startsWith('ok '), get.neu.outcome, get.neu.logLines.at(-1)], seg)
        .toEqual([true, EXPECTED_OUTCOMES['internal{route_refused}'], refusalLineOf('calendar-probe', rule)]);
      expect(get.verdict, seg).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: `ii:calendar-probe:${rule}:${g}` });
      // The WHOLE listing of events fails at that calendar's query (the old code listed its event).
      const list = await compareNamed(`events-guard-calendar-${g}`);
      expect([list.old.outcome.startsWith('ok '), list.old.outcome.includes(sid('g.ics', seg)), list.neu.outcome, list.neu.logLines.at(-1)], seg)
        .toEqual([true, true, EXPECTED_OUTCOMES['internal{route_refused}'], refusalLineOf('events-query', rule)]);
      expect(list.verdict, seg).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: `iv:events-query:${rule}:${g}` });
      seen.push(g);
    }
    expect([...new Set(seen)].sort()).toEqual(['R2a', 'R2b', 'R2c', 'R2d', 'R2e', 'R4a', 'R4b', 'R4c', 'R4d', 'R4e']);
  }, 180_000);

  it('a guard-refused event is LISTED by calendar_list_events on both sides, but its read, update and deletion fail', async () => {
    const list = await compareNamed('events-guard-items');
    expect(list.verdict).toEqual({ kind: 'equal' });
    for (const [, n] of GUARD_ITEMS) expect(list.neu.outcome.includes(sid(n)), n).toBe(true);
    for (const name of ['update-guard-R4a', 'delete-guard-R4a']) {
      const { old, neu, verdict } = await compareNamed(name);
      expect(old.outcome.startsWith('ok '), name).toBe(true);
      // Refused at the read that comes before the write: no quota charged, no backup taken.
      expect([neu.outcome, neu.logLines.at(-1), neu.routes], name).toEqual([EXPECTED_OUTCOMES['internal{route_refused}'],
        refusalLineOf('event-get', 'path_double_encoding'), ['calendar-probe']]);
      expect(methodsOf(neu).filter((m) => m === 'countQuota' || m === 'putBackup'), name).toEqual([]);
      expect(verdict, name).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:event-get:path_double_encoding:R4a' });
    }
  }, 120_000);

  it('a C1 control character in the server\'s entity tag fails an update after the quota and the backup were taken', async () => {
    const { old, neu, verdict } = await compareNamed('update-c1-etag', 0);
    console.log(`CALDIFF c1-etag: old outcome ${old.outcome.split('\n')[0]}; old routes ${old.routes.join(' > ')}; new routes ${neu.routes.join(' > ')}`);
    expect(old.requests.find((q) => q.method === 'PUT')?.headers.find(([h]) => h.toLowerCase() === 'if-match')?.[1]).toBe(C1_ETAG);
    if (TOOL_SIDE) {
      // Tool side: the etag argument carries the C1 character, which the tool's schema refuses (invalid_input{etag}) before
      // any quota, backup, request or log line: D-SCHEMA, not the request checker's refusal of the PUT.
      expect(neu.outcome).toBe(errorOutcome(new BridgeError('invalid_input', { field: 'etag' })));
      expect([neu.state, neu.egress, neu.wire, neu.logs, neu.requests.length, neu.timeline]).toEqual(['', '', '', '', 0, 'END']);
      expect(verdict).toEqual({ kind: 'tool', id: 'D-SCHEMA', shape: 'update_event' });
      return;
    }
    expect([neu.outcome, neu.logLines.at(-1)]).toEqual([EXPECTED_OUTCOMES['internal{route_refused}'], refusalLineOf('event-put', 'header_value_control')]);
    expect(methodsOf(neu)).toEqual(expect.arrayContaining(['countQuota', 'putBackup']));
    expect(neu.requests.some((q) => q.method === 'PUT')).toBe(false);
    expect(verdict).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'v:event-put:header_value_control:c1-etag' });
  }, 60_000);

  it('the literal-percent names the guards accept are equal and served on both sides; guardRuleOf reads the documented examples', async () => {
    for (const n of PERCENT_ITEMS) {
      for (const op of ['get', 'update', 'delete']) {
        const { old, verdict } = await compareNamed(`${op}-percent-${n}`);
        expect([verdict.kind, old.outcome.startsWith('ok ')], `${op} ${n}`).toEqual(['equal', true]);
      }
    }
    for (const seg of PERCENT_CALENDARS) expect((await compareNamed(`get-percent-calendar-${seg}`)).verdict, seg).toEqual({ kind: 'equal' });
    // The doc comment's examples (and this file's guard names), each read by the independent guard reader.
    const at = (s: string): string | null => guardRuleOf(`/123/calendars/home/${s}`);
    for (const s of ['100%25.ics', '50%25off.ics', 'pct%25-3.ics', '100%257', '%25a/x.ics', 'x%25', '%25%25', 'abc%2540google.com.ics', 'a%2541',
      'a%257E', 'a%2520b', '%25%2541', 'caf%E9/x.ics', 'caf%E91/x.ics', '%E9t%E9']) expect(at(s), s).toBeNull();
    expect(['%252F', '%25%32%46', '%250D', '%25C0%25AF'].map(at)).toEqual(['R4a', 'R4a', 'R4a', 'R4a']);
    expect(['%25u002e', '%25U002E', '%25%75002e', '%25u'].map(at)).toEqual(['R4b', 'R4b', 'R4b', 'R4b']);
    expect(['%25%E92F', '%252%E9F'].map(at)).toEqual(['R4c', 'R4c']);
    expect(['%25%2532F', '%252%2546', '%25%2541%2542', '%25%2575'].map(at)).toEqual(['R4d', 'R4d', 'R4d', 'R4d']);
    expect(['%2520..', '%2520.%253B', '%2520%2520.', '..;%2541', '%2520'].map(at)).toEqual(['R4e', 'R4e', 'R4e', 'R4e', 'R4e']);
    expect(['..%E9', '%C2a..'].map(at)).toEqual(['R2d', 'R2e']);
    for (const [g, n] of GUARD_ITEMS) expect(at(n), n).toBe(g);
    for (const [g, seg] of GUARD_CALENDARS) expect(guardRuleOf(`/123/calendars/${seg}/`), seg).toBe(g);
    // Rule e across segments: the worked paths as the guard reader reads them.
    expect(['%F1%2541/a..%3Bx.ics', 'a%2540/..%3Bx.ics', 'x%F1%2541/a..%3Bx.ics', '%F1%2541/a%2520/E1.ics'].map((p) => guardRuleOf(`/123/calendars/${p}`)))
      .toEqual(['R4e', null, null, null]);
  }, 180_000);

  it('rule e across segments: the worked path refused end to end, its neighbours as the routes read them', async () => {
    const refused = await compareNamed('get-whole-path-refused');
    expect([refused.old.outcome.startsWith('ok '), refused.neu.outcome, refused.neu.logLines.at(-1), refused.neu.routes])
      .toEqual([true, EXPECTED_OUTCOMES['internal{route_refused}'], refusalLineOf('event-get', 'path_double_encoding'), ['calendar-probe']]);
    expect(refused.verdict).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:event-get:path_double_encoding:R4e' });
    // An item that starts with a dot, and a nested calendar: refused by the route patterns (path_unmatched), not rule e.
    expect((await compareNamed('get-whole-path-dot-item')).verdict).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:event-get:path_unmatched' });
    expect((await compareNamed('get-whole-path-nested')).verdict).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:calendar-probe:path_unmatched' });
    for (const name of ['get-whole-path-accepted', 'get-whole-path-no-stray', 'get-whole-path-stray-no-dot']) {
      const { old, verdict } = await compareNamed(name);
      expect([verdict.kind, old.outcome.startsWith('ok ')], name).toEqual(['equal', true]);
    }
  }, 60_000);
});

describe('the deadline already passed when the next request is one the checker refuses', () => {
  it('the old code answered upstream_unavailable{deadline} silently; the new path refuses: a named sub-shape, strictly', async () => {
    // D6b D-FIX-HOME: the (i) row (list-stale-other-shape-deadline-at-start) left this list; the new side no longer refuses a
    // cached home of another shape (it drops it and discovers, as the old code did), so that scenario is D-FIX-HOME now.
    // The strict checks below moved from it to the (ii) scenario at the start, with the same steps.
    for (const [name, fault, shape] of [
      ['get-nested-id-deadline-at-start', null, 'ii:calendar-probe:path_unmatched:deadline-passed'],
      ['get-nested-id-deadline-passes', 0, 'ii:calendar-probe:path_unmatched:deadline-passed'],
      ['get-nested-id-deadline-passes', 1, 'ii:calendar-probe:path_unmatched:deadline-passed']] as const) {
      const { old, neu, verdict } = await compareNamed(name, fault);
      const route = shape.split(':')[1]!;
      expect([old.outcome, old.logLines.length === 0 || !old.logLines.at(-1)!.includes('route_refused')], name).toEqual([EXPECTED_OUTCOMES['upstream_unavailable{deadline}'], true]);
      expect([neu.outcome, neu.logLines.at(-1)], name).toEqual([EXPECTED_OUTCOMES['internal{route_refused}'], refusalLineOf(route, 'path_unmatched')]);
      expect(verdict, `${name} ${fault}`).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape });
    }
    // Strict: no control run, a control run of another world, or an old side whose outcome is not the deadline: not declared.
    const c = (await scenarioNamed('get-nested-id-deadline-at-start')).c;
    const old = await runOnce('old', c, NO_FAULTS);
    const neu = await runOnce('new', c, NO_FAULTS);
    const control = await runOnce('old', { ...c, budgetMs: 120_007 }, NO_FAULTS);
    await judgeOldSide(control);
    expect(classify(old, neu, REQUEST_JUDGE, control)).toEqual({ kind: 'declared', id: 'D-CAL-REFUSED', shape: 'ii:calendar-probe:path_unmatched:deadline-passed' });
    expect(classify(old, neu).kind).toBe('unclassified');
    // A control run of another world (an event the routes admit).
    const other = await runOnce('old', { ...c, budgetMs: 120_007, input: JSON.stringify({ eventId: sid('plain.ics') }) }, NO_FAULTS);
    await judgeOldSide(other);
    expect(classify(old, neu, REQUEST_JUDGE, other).kind).toBe('unclassified');
    expect(classify({ ...old, outcome: EXPECTED_OUTCOMES['internal{route_refused}']! }, neu, REQUEST_JUDGE, control).kind).toBe('unclassified');
    expect(classify({ ...old, deadlinePassedAt: -1 }, neu, REQUEST_JUDGE, control).kind).toBe('unclassified');
    expect(classify(old, await runOnce('new', c, NO_FAULTS, ADAPTERS.logAdded), REQUEST_JUDGE, control).kind).toBe('unclassified');
  }, 120_000);
});

describe('the independent detector against the real inspector', () => {
  const LS = String.fromCodePoint(0x2028);
  const PS = String.fromCodePoint(0x2029);
  const cp = (...x: number[]): string => String.fromCodePoint(...x);
  /** A body whose one event carries `lines` (raw logical lines, nothing escaped). */
  const bodyWith = (lines: readonly string[]): string => vcal([['BEGIN:VEVENT', 'UID:T-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20261120T100000Z',
    'SUMMARY:x', ...lines, 'END:VEVENT']]);
  const desc = (t: string): string[] => [`DESCRIPTION:${t}`];
  const email = ['BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT30M', 'DESCRIPTION:x', 'END:VALARM'];
  /** [label, the event's lines, the expected shape or null]. */
  const CASES: readonly (readonly [string, readonly string[], StrictShape | null])[] = [
    ['quoted address', desc(`Notes${LS}Attendee: "x@evil.example"`), 'D1'], ['angle address', desc(`${LS}Organizer: Jane <jane@evil.example>`), 'D1'],
    ['list form', desc(`${LS}Attendee: Jane, bob@evil.example`), 'D1'], ['urn', desc(`${cp(0x0d)}ATTENDEE:urn:uuid:1`), 'D1'],
    ['http', desc(`${cp(0x85)}Attendee: see http://evil.example/p/`), 'D1'], ['inside a word', desc(`${LS}Attendee: turn: left`), 'D1'],
    // (f) blanks, hidden breaks included, between an opening mark and a principal's path.
    ['path after a mark and a no-break space', desc(`${LS}Attendee: <${cp(0xa0)}/123/principal/>`), 'D1'],
    ['path after a mark and a hidden break', desc(`${LS}Attendee: <${PS}/123/principal/>`), 'D1'],
    ['path after mixed marks and blanks', desc(`${LS}Attendee:${cp(0xfeff)}( ' ${cp(0x3000)}/p/`), 'D1'],
    ['path after a quote, COLON differs', desc(`${LS}Attendee;CN="a:b":"/p/"`), 'D1'],
    ['dotted capital I in the name', desc(`${LS}ORGAN${cp(0x130)}ZER: jane@evil.example`), 'D1'],
    ['dotted capital I in the scheme', desc(`${LS}Attendee: MA${cp(0x130)}LTO:x`), 'D1'],
    ['a break in the parameters', desc(`${LS}Attendee; see list below${PS}Bob`), 'D1'],
    ['mailto: ending at COLON', desc(`${LS}Attendee;X=mailto:x`), 'D1'],
    // The fold reading's worked examples E1-E7 (E3 with a real fold in the physical text) and the new scheme words.
    ['E1', desc(`x${LS} ATT${cp(0x0d)} ENDEE:mailto:a@b.example`), 'D1'], ['E2', desc(`x${LS}ATT${LS}${LS} ENDEE:a@b.example`), 'D1'],
    ['E3', desc(`x${LS}ATT${LS}\r\n ENDEE:mailto:a@b.example`), 'D1'], ['E4', desc(`Agenda${LS}ATT${LS} ENDEE:mailto:outsider@evil.example`), 'D1'],
    ['E5', desc(`Agenda${LS} continued text`), null], ['E6', desc(`x${LS}Attendee: Jane${LS}Call bob@example.com`), null],
    ['E7', desc(`x${LS}Att${LS} endee;CN=a${LS} b:Jane`), 'D1'], ['fold BEGIN', desc(`Room 4${PS}BE${PS}\tGIN:VALARM`), 'D10'],
    ['a fold in the address', desc(`${LS}Attendee: bob${LS} @evil.example`), 'D1'],
    ['tel:', desc(`${LS}Attendee: tel:+15550100`), 'D1'], ['sip:', desc(`${LS}Attendee: sip:bob`), 'D1'], ['sips:', desc(`${LS}Attendee: SIPS:bob`), 'D1'],
    ['hotel: (over-refused on purpose)', desc(`${LS}Attendee: see hotel: Hilton`), 'D1'], ['tel: in the parameters', desc(`${LS}Attendee;X=tel:x`), null],
    ['no address', desc(`${LS}Organizer: Jane`), null], ['a path after a word', desc(`${LS}Attendee: Jane, /123/principal/`), null],
    ['not a participant name', desc(`${LS}Attendees: ann@example.org`), null], ['split by a second break', desc(`${LS}Attendee: bob${PS}@evil.example`), null],
    ...([`${LS}begin: the meeting at ten`, `${cp(0x0d)}Begin: 9:00`, `${cp(0x0b)}BEGIN:VEVENT`, `${LS}begin:valarm`, `${LS}BEGIN:`, `${LS}BEGIN;X=1:VALARM`,
      `${LS}x.begin:valarm`, `${LS}Begin : later`, `${LS}BEG${cp(0x131)}N:VALARM`, `${LS}BEG${cp(0x130)}N:VALARM`, `${LS}${cp(0x09)}BEGIN:VALARM`]
      .map((t) => [`hidden BEGIN ${JSON.stringify(t)}`, desc(t), 'D10'] as const)),
    ...([`${LS}Begin 9am`, `${LS}Beginning: now`, `${LS}Beginner: yes`, `${LS}rebegin: x`, `${LS}x-begin: y`, 'Notes BEGIN:VALARM', `${LS}End: 10:00`,
      `${LS}END:VALARM`, `${LS}end: 7pm`, `${LS}end 7pm`].map((t) => [`text ${JSON.stringify(t)}`, desc(t), null] as const)),
    ['100 parameters', [capLine(100, false)], null], ['101 parameters', [capLine(101, false)], 'D9'], ['101 repeated', [capLine(101, true)], 'D9'],
    ['joined MEMBER values count once', [`X-M;MEMBER="a","b"${capLine(99, false).slice('X-CAP'.length)}`], null],
    ['two adjacent EMAIL alarms', [...email, ...email], 'D8'], ['a later EMAIL action', ['BEGIN:VALARM', 'ACTION:DISPLAY', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'END:VALARM'], 'D8'],
    ['a grouped EMAIL action', ['BEGIN:VALARM', 'X.ACTION:EMAIL', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', 'END:VALARM'], 'D8'],
    ['an EMAIL value with blanks', ['BEGIN:VALARM', 'ACTION: email ', 'TRIGGER:-PT5M', 'END:VALARM'], 'D8'],
    ['a DISPLAY alarm', ['BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', 'END:VALARM'], null],
  ];
  const write = { kind: 'attendee' as const, mode: 'write' as const, allowed: [] as string[], notify: false };
  const inspect = (body: string, mode: 'write' | 'respond', snapshot: string | null): string | null => {
    const snap = snapshot === null ? null : runParser(INSPECTORS, 'ics-participants', new TextEncoder().encode(snapshot), () => 0);
    const o = runInspector(INSPECTORS, 'ics-participants', { route: 'event-put', method: 'PUT', pathname: '/123/calendars/home/t.ics', query: {},
      body: new TextEncoder().encode(body) }, { outbound: { ...write, mode }, self: ['owner@icloud.com'], snapshot: snap, resolved: [], composed: [] }, () => 0);
    return o.ok ? null : o.rule;
  };

  it('agree on every case of the final specification (hidden lines, hidden BEGIN, the cap, EMAIL alarms)', () => {
    const wrong: string[] = [];
    for (const [label, ls, shape] of CASES) {
      const body = bodyWith(ls);
      const got = [detectStrictShape(body, { tool: 'update_event', snapshot: null })?.shape ?? null, inspect(body, 'write', null)];
      const want = [shape, shape === null ? null : SHAPE_RULE[shape]];
      if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${label}: detector/inspector ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
    }
    expect(wrong).toEqual([]);
    // D9S: a response whose own body is under the cap over a snapshot over it.
    const snapshot = bodyWith([capLine(101, true)]);
    const response = bodyWith([capLine(1, true)]);
    expect([detectStrictShape(response, { tool: 'respond', snapshot })?.shape, inspect(response, 'respond', snapshot)]).toEqual(['D9S', 'body_mismatch']);
    expect([detectStrictShape(response, { tool: 'respond', snapshot: response }), inspect(response, 'respond', response)]).toEqual([null, null]);
  });

  it(`agree on ${RANDOM_LINES.toLocaleString('en')} seeded random lines over an adversarial alphabet, built as physical text (real folds occur)`, () => {
    const r = rng(0xf01dd1ff);
    const cuts = (w: string): string[] => Array.from({ length: w.length - 1 }, (_, k) => [w.slice(0, k + 1), w.slice(k + 1)]).flat();
    const alphabet: readonly string[] = [
      ...[0x0d, 0x0b, 0x0c, 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029].map((c) => cp(c)), ' ', '\t', cp(0xa0), '\r\n ', '\r\n\t',
      ...['BEGIN', 'ATTENDEE', 'ORGANIZER'].flatMap((w) => [w, w.toLowerCase(), ...cuts(w)]), `ORGAN${cp(0x130)}ZER`, `BEG${cp(0x131)}N`, 'Attendee',
      ';', ':', '"', '@', '/', '<', '(', 'mailto:', 'urn:', 'http:', 'https:', 'tel:', 'sip:', 'sips:', '.', 'a', 'x', 'Jane', 'b.example',
    ];
    const stats = { refused: 0, passed: 0 };
    const wrong: string[] = [];
    const breaks = [0x0d, 0x0b, 0x0c, 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029].map((c) => cp(c));
    /** A separator a name or an address may be cut by: pairs, runs of several breaks, real folds beside blanks, single
     *  blanks, nothing. */
    const sep = (): string => r.pick(['', '', ' ', '\t', cp(0xa0), '\r\n ', '\r\n\t', `${r.pick(breaks)} `, `${r.pick(breaks)}\t`,
      `${r.pick(breaks)}${r.pick(breaks)} `, r.pick(breaks), `${r.pick(breaks)}\r\n `, ` ${r.pick(breaks)}\r\n\t`, `\r\n ${r.pick(breaks)}`]);
    const cut = (w: string): string => {
      let out = w;
      for (let k = r.int(0, 2); k > 0; k--) {
        const at = r.int(1, Math.max(1, out.length - 1));
        out = `${out.slice(0, at)}${sep()}${out.slice(at)}`;
      }
      return out;
    };
    /** A structured line: text, a break, blanks, a name cut by separators, blanks, a delimiter, parameters, a value. */
    const structured = (): string => {
      let s = r.pick(['', 'Agenda', 'x', 'Notes ']) + r.pick(breaks) + (r.chance(0.3) ? sep() : '');
      s += cut(r.pick(['BEGIN', 'begin', 'ATTENDEE', 'Attendee', 'ORGANIZER', `ORGAN${cp(0x130)}ZER`, `BEG${cp(0x131)}N`, 'x.begin', 'ATTENDEES', 'END']));
      s += r.chance(0.2) ? sep() : '';
      const d = r.pick([':', ':', ';', ' ', '']);
      s += d;
      if (d === ';') {
        for (let k = r.int(0, 3); k > 0; k--) s += r.pick(['CN=a', 'X="q:r"', 'ROLE=CHAIR', '@', 'mailto:', 'tel:', sep(), ';']);
        s += r.pick([':', ':', '']);
      }
      for (let k = r.int(0, 6); k > 0; k--) {
        s += r.pick(['Jane', ' ', 'bob', '@', 'evil.example', 'mailto:', 'urn:', 'http:', 'https:', 'tel:', 'sip:', 'sips:', 'hotel:', '/', '<', '(',
          '"', "'", sep(), cut('mailto:'), cut('@evil')]);
      }
      return s;
    };
    for (let i = 0; i < RANDOM_LINES; i++) {
      let text: string;
      if (r.chance(0.75)) text = structured();
      else {
        // A breaker first more often than not, then the alphabet freely.
        const parts = r.chance(0.7) ? [r.pick(breaks)] : [];
        for (let k = r.int(1, 14); k > 0; k--) parts.push(r.pick(alphabet));
        text = parts.join('');
      }
      const body = vcal([['BEGIN:VEVENT', 'UID:T-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20261120T100000Z', `DESCRIPTION:x${text}`, 'END:VEVENT']]);
      const det = detectStrictShape(body, { tool: 'update_event', snapshot: null })?.rule ?? null;
      const ins = inspect(body, 'write', null);
      if (det !== ins) wrong.push(`${JSON.stringify(`DESCRIPTION:x${text}`)}: detector ${det ?? 'passes'}, inspector ${ins ?? 'passes'}`);
      if (ins === null) stats.passed++;
      else stats.refused++;
    }
    console.log(`CALDIFF random lines: ${RANDOM_LINES} lines, inspector refused ${stats.refused}, passed ${stats.passed}; disagreements ${wrong.length}`);
    expect(wrong.sort((a, b) => a.length - b.length).slice(0, 5)).toEqual([]);
    // Both outcomes occur in numbers (the alphabet exercises the rule both ways).
    expect(Math.min(stats.refused, stats.passed)).toBeGreaterThan(RANDOM_LINES / 10);
  }, 300_000);

  it('D-CAL-INSPECTED Dn:old-write-refused: the server refused the old write (412 -> conflict); identical after-state, strictly', async () => {
    const { old, neu, verdict } = await compareNamed('strict-refused-write-d1-weak-tag-update');
    const put = old.requests.at(-1)!;
    expect([put.method, put.answer?.status, put.hops.length, /"code":"conflict"/.test(old.outcome)]).toEqual(['PUT', 412, 1, true]);
    expect([neu.outcome, neu.logLines.at(-1), neu.requests.some((q) => q.method === 'PUT')])
      .toEqual([EXPECTED_OUTCOMES['internal{inspector_refused}'], refusalLineOf('event-put', 'unparseable', 'inspector_refused'), false]);
    expect(old.after).toBe(neu.after);
    expect(verdict).toEqual({ kind: 'declared', id: 'D-CAL-INSPECTED', shape: 'D1:old-write-refused:conflict' });
    // Strict: any after-state difference, or an old outcome outside the closed list, is unclassified.
    expect(classify(old, { ...neu, after: `${neu.after}\nX` }).kind).toBe('unclassified');
    const odd = old.outcome.replace(/"code":"conflict"/g, '"code":"internal"');
    expect(classify({ ...old, outcome: odd }, neu).kind).toBe('unclassified');
    // The stale tag (names no version): the old code answers conflict itself, before any write, and so does the new path.
    const stale = await compareNamed('stale-etag-d1-stale-update');
    expect([stale.verdict.kind, stale.old.requests.some((q) => q.method === 'PUT')]).toEqual(['equal', false]);
  }, 60_000);

  it('teeth: each shape switched off in the detector leaves its scenario unexplained and unclassified, by name', async () => {
    const without = (off: StrictShape): Detector => (body, ctx) => {
      const d = detectStrictShape(body, ctx);
      return d?.shape === off ? null : d;
    };
    for (const [shape, name] of [['D1', 'strict-d1-quoted-update'], ['D10', 'strict-d10-begin-text-update'], ['D9', 'strict-d9-cap-101-update'],
      // D6b D-FIX-ALARM: D8 moved from strict-d8-two-adjacent-email-alarms-update (equal now: both sides strip both alarms) to
      // a D8 shape the fix leaves (an EMAIL action after the alarm's first ACTION).
      ['D9S', 'strict-d9s-cap-101-repeated-respond'], ['D8', 'strict-d8-later-email-action-update']] as const) {
      const s = new Stats();
      const { verdict } = await compareCase((await scenarioNamed(name)).c, NO_FAULTS, s, { detector: without(shape) });
      expect(verdict.kind, name).toBe('unclassified');
      expect(s.inspectorUnexplained.length, name).toBe(1);
      expect(s.inspectorUnexplained[0], name).toContain(`scenario ${name} `);
      expect(s.unclassified[0], name).toContain(`scenario ${name} `);
      // With the whole detector: declared under that shape.
      expect((await compareCase((await scenarioNamed(name)).c, NO_FAULTS, new Stats())).verdict, name).toEqual({ kind: 'declared', id: 'D-CAL-INSPECTED', shape });
    }
  }, 120_000);

  it('teeth of the realistic matrix: a new side that refuses one cell\'s read fails the matrix assertion naming that cell', async () => {
    const cell = realisticCell('get_event', 'uuid-upper');
    const refusesGet: Adapter = { name: 'every GET refused', parts: (p) => ({ deps: { ...p.deps, egress: { ...p.deps.egress, davFetch: async (req) => {
      if (req.method !== 'GET') return p.deps.egress.davFetch(req);
      p.sctx.log.warn('upstream', { cid: p.sctx.correlationId, route: 'event-get', code: 'route_refused', reason: 'path_unmatched' });
      throw new BridgeError('internal', { reason: 'route_refused' });
    } } }, sctx: p.sctx }) };
    const s = new Stats();
    await runScenario(await scenarioNamed(cell), s, { adapter: refusesGet });
    expect(realisticProblems(s)).toContain(`${cell}: unclassified`);
    const ok = new Stats();
    await runScenario(await scenarioNamed(cell), ok);
    expect(realisticProblems(ok).filter((x) => x.startsWith(`${cell}:`))).toEqual([]);
  }, 60_000);
});

// VITE_DIFF_SIDE=tool (test/unit/gateway/tool-sides.ts): the new side is the service driven through the tool core. Everything
// above then runs unchanged against the same frozen old service with the same pinned numbers; this guard shows that calls DO
// go through runToolCore (a side that silently fell back to the facade for every call would pass the rest).
describe.runIf(TOOL_SIDE)('the tool side (VITE_DIFF_SIDE=tool) drives calls through the tool core', () => {
  it('routes at least five calls of the coverage scenarios through runToolCore', async () => {
    console.log(describeToolSide('calendar (every call of this file before the guard)'));
    resetToolSideStats();
    const s = new Stats();
    for (const sc of await coverageScenarios()) {
      await compareCase(sc.c, NO_FAULTS, s);
      if (toolSideStats().routedTotal >= 5) break;
    }
    console.log(describeToolSide('calendar'));
    expect(toolSideStats().routedTotal).toBeGreaterThanOrEqual(5);
  }, 120_000);
});
