// The randomized comparison of the two linked work-mail services (Microsoft 365 through Graph, Gmail through the Gmail
// API): the frozen copies of the old services (test/oracle/linked-graph-head.ts and linked-gmail-head.ts, src/linked/graph.ts
// and gmail.ts as they were at commit 20dd784) against the live modules src/linked/graph.ts and gmail.ts, which are facades
// over runLinkedMailCall, the category operations and the graph-mail and gmail-mail connectors, behind handles that
// enforce each connector's declaration and its per-call request ceiling. Nothing of this can be exercised on the live
// deployment, so this comparison is the proof that the facades behave as the old services did except for the declared
// differences below. test/unit/linked/differential-harness.ts says what one comparison drives and compares, how faults are
// placed on side A (the old code) by position and on side B (the new code) on the same logical request, and what the
// comparison cannot see (the 14 modules both sides share; constructed worlds, not real providers).
//
// SHARED RENDERING. The unsubscribe step changed modules UNDER both sides: the MIME parser, the HTML-to-text conversion
// (link markers, body choice, head and tail) and mailrest/common.ts (messageFromParsed appends `unsubscribe` last;
// synthesizeAndParse keeps the List-Unsubscribe headers of a rebuilt message; plainSnippet turns the reserved brackets
// into guillemets). The frozen copies call them from the tree, so these changes appear on both sides alike: no class and
// no projection is needed, and this comparison checks the old ORCHESTRATION over the CURRENT rendering, not the
// rendering of 20dd784. The 18 newsletter scenarios (harness newsletterScenarios: 11 Graph reads, 7 raw and 4 rebuilt,
// and 1 Graph search; 5 Gmail reads, 3 raw and 2 rebuilt, and 1 Gmail search; added to the coverage scenarios, drawing
// from no random stream, their messages in no random pool) make every rule occur; the test 'the newsletter scenarios'
// asserts what each shows. They moved exactly these pins: DEFAULT comparisons 2,900 -> 2,918 (+18, one fault-free
// comparison each, all equal, so no class count moved); the old side's API requests 16,293 -> 16,349 (+56, none
// refused); the self-check 1,681 -> 1,699 comparisons (+18). FULL runs random cases only, so no FULL pin moved.
// The 6 body edge scenarios (harness bodyEdgeScenarios: Graph raw reads of the plain-part newsletter, of the 84,996-
// character report at maxChars 100,000 and of a mixed-case mailto unsubscribe address, a Graph rebuilt read of the latter,
// and a Gmail raw and a rebuilt read of it; added to the coverage scenarios likewise) then moved: DEFAULT comparisons
// 2,918 -> 2,924 (+6, all equal, no class moved); the old side's API requests 16,349 -> 16,366 (+17, none refused); the
// self-check 1,699 -> 1,705 (+6), now asserted exactly (SELF_CHECK_COMPARISONS). Equality proves the orchestration only:
// the test 'the body edge scenarios' asserts each rule's output with literals written out. This comparison does see the
// rendered result (a compared outcome holds the shared renderer's output), so the result-size cap's cut of the report is
// compared on both sides; the never-rendered wholeText flag is compared in the canonical and JSON parts.
//
// BUDGETS. A budget's size depends only on the seeds, the generators and the frozen code with the modules it shares, never
// on the code under test (fault variants are placed on side A's run). Each chunk of a seed runs its random cases, then 10
// index-form searches (harness genIndexCase) and 6 guard cases (genGuardCase), each kind on a random stream of its own.
//  - DEFAULT, part of the normal unit suite: the self-check (the frozen copies against themselves over SELF_CHECK_CASES
//    random cases of seed 1 with that chunk's index-form and guard cases, and every coverage scenario: zero differences,
//    so the harness is deterministic); then DEFAULT_CASES random cases of chunk 0 of the first DEFAULT_SEEDS seeds with
//    their index-form and guard cases and fault variants, and the coverage scenarios (harness coverageScenarios), frozen
//    against live; then the classifier's teeth and the structural tests below.
//      node_modules/.bin/vitest run --maxWorkers=1 test/unit/linked/linked-differential.test.ts
//    Measured (scratch container, 4 GB machine): self-check 1,705 comparisons in 13 s; DEFAULT 2,924 comparisons in 23 s;
//    the whole file 41 s; the vitest process tree (node and workerd) peaked at about 890 MB when last measured (before
//    the body edge scenarios).
//  - FULL, opt-in: FULL_CHUNKS_PER_SEED chunks of FULL_CASES_PER_CHUNK random cases per seed, each chunk with its index-form
//    and guard cases, with their fault variants, one seed per process (each seed asserts its own pins):
//      VITE_LINKED_DIFF_BUDGET=full node_modules/.bin/vitest run --no-fsModuleCache --maxWorkers=1 \
//        -t "seed 1 of 6" test/unit/linked/linked-differential.test.ts
//    (seeds 2 to 6 likewise; check that at least 1.5 GB is free before each). Measured, comparisons, time and peak of the
//    process tree: seed 1 15,618 in 124 s, 995 MB; seed 2 15,588 in 122 s, 985 MB; seed 3 15,900 in 132 s, 1,053 MB;
//    seed 4 15,323 in 116 s, 992 MB; seed 5 15,236 in 116 s, 985 MB; seed 6 15,446 in 126 s, 1,077 MB. The variable is read
//    through import.meta.env, which vitest inlines when it transforms this file and then caches, so --no-fsModuleCache is
//    REQUIRED with it: without it the variable is ignored when the transform is cached, and when it is not, 'full' is
//    cached into the transform and later plain runs run the FULL budget until this file changes. Delete any .vitest/
//    directory a run leaves behind.
//
// RESULT: zero unclassified differences in the DEFAULT budget and in all six FULL seeds; side B writes zero observe-decorator
// lines (the decorator sees only targets the handles already checked) and zero request-ceiling refusals in every budget.
// The old side's traffic is checked against the REAL checker in the DEFAULT budget (harness checkOldTraffic): of its 16,349
// API requests, 261 are refused, each in a comparison whose class accounts for the new side not sending it (124 in
// D-REFUSED comparisons, 113 server links followed as given in D-R3 comparisons, 24 message-list requests the new side never
// reached in D-INDEX-FORM comparisons, none unattributed); every one of the new side's 107 refusal lines there is reproduced
// by the real checker (route, code and rule) for a request the old side sent or the case's input builds; the new side
// never sent a request the checker refuses. The largest folder walk (66 requests, graph-mail's ceiling), the largest Graph
// search (61), the largest Gmail search (52, gmail-mail's ceiling) and the largest Gmail listing (51) run on the new side
// exactly as on the old.
//
// THE DECLARED CLASSES, each rule as implemented on its harness function (a difference counts under the first class in
// this order whose rule it meets, else under the first exact combination, else it is unclassified and fails), why the
// difference exists, and its counts, DEFAULT | FULL seeds 1 to 6. The documents record the declared differences in
// docs/GATEWAY-CONTRACTS.md C§21.9.
//  D-DANGLE        153 | 665 677 654 713 611 595 (isDangle). The old code's fan-outs keep issuing requests after the call
//    has failed (Graph's listing, whose walk goes on beside its six well-known reads; Gmail's workers for label counts and
//    per-hit metadata); the new code's handles end with the call. The same error on both sides; nothing the old side
//    issued before its call was decided (Rec.issued) may be missing; plain form (DEFAULT 129; FULL 517 500 440 551 453
//    434): storage, draws and after-state equal; token form, where the missing requests refreshed a token of their own
//    (14; 93 107 154 106 92 105, and 1 in seed 6 through the stale-token form): rotation writes may be missing and the
//    after-state may show only fewer refreshes (fewerRefreshes: the new side's stored refresh token is the one the token
//    endpoint accepts and its token check afterwards succeeds whenever the old side's does); no request missing (10; 55 70
//    60 56 66 55): only status lines of requests completed after the decision are missing. Traced: random case #11
//    gmail:list with a redirect at request 6, which decides the call while the old code's other count workers go on.
//  D-R3            119 | 1165 1034 1434 1161 908 1181 (isR3, classifyRebuiltRun). A Graph folder listing's next page is
//    requested on our own base from the link's $skiptoken (else a $skip of 1 to 6 digits), never as the server spelled the
//    link, and a link with no usable token ends the level with an `info` line (`code` page, `reason` truncated). Bytes form
//    (116; 1055 942 1312 1058 852 1108): the same requests with each link the old code followed as given replaced by its
//    exact rebuild, all else equal; traced: scenario graph-paging-skiptoken. Rebuilt run (3; 110 92 122 103 56 73): where
//    the old code's continuation after such a link differs (it loops on a link with no token until its walk limit, fails
//    in its egress on a link off the user's mailbox path, or lists the extra folders of a malformed $skip), the new side
//    must equal a third run of the FROZEN code over the same world with every listing link served the way the new code
//    reads it (linkAsNewCodeReadsIt; same fault on the same logical request), apart from its page lines and the listing
//    answers' link spelling, or differ from that run by exactly one other class (counted as D-R3+<class>); traced:
//    scenario graph-paging-notoken, where the old code follows `?$top=100` back to the same page sixty times and fails
//    with too_large{too_many_folders} while the new code ends the level and lists what it has, as the frozen code does
//    when that link is served as no link. The extra runs cost 3 runs in the DEFAULT budget and 73 to 135 per FULL seed.
//    So results CAN differ in this class: after a link with no usable token, or a hostile link, the old code could fail,
//    or list more folders (from a malformed $skip), where the new code succeeds, having rebuilt the link or ended the level.
//  D-REFUSED       116 | 312 265 339 309 275 316 (isRefused). The handles enforce the declarations, and the old code sent
//    requests the real checker refuses: ids with '%', '\', a control character, '.' or '..', an empty or slash-only id, an
//    over-long id or target, an id decoding into a sibling route in any letter case or into a dot-like segment, a forged
//    cursor page token. The new side answers exactly internal{route_refused}, with one refusal line whose route and rule
//    the real checker reproduces (reproduces) for the request the old side sent there (plain: 78; 138 92 156 119 103 115),
//    or after work still in flight (in flight: 28; 140 126 150 151 137 165, plus 8 8 2 5 5 10 through the stale-token
//    form), or for the request the case's own input builds where the old side failed on its token first (before the token:
//    1; 22 28 20 18 25 26), or with a vault resend only one side completed (dangling vault work: 0; 0 0 2 0 0 0); storage a
//    prefix of the old side's apart from rotation writes and later-page link reads, the after-state as fewerRefreshes
//    allows. Skipped (9; 4 11 9 16 5 0): a folder whose id has no container local is left out of a listing with a
//    skip_malformed line, all else equal. Traced: random case #34 m365:get (a message id with '%', sent by the old code as
//    `%25`, refused by the new code before any token: path_double_encoding); scenario graph-index-list-2 (skipped).
//  D-LOG            45 | 181 165 143 181 162 152 (isLog). Log lines only: the checked connector's internal_error line
//    {connector, tool, method, reason: connector_error, errName: the kind of value} in place of the old facade's
//    internal_error {reason: <tool>, errName} for the same throw (the same call, tool, a method that tool calls, the same
//    kind of value), and the handle's deadline and end-of-call lines. Traced: random case #52 gmail:search with a deadline
//    fault at request 3; the lone-surrogate folder of scenario graph-odd-folder-search.
//  D-GMAIL-DATE      1 | 12 5 12 8 15 12 (isGmailDate). Gmail search reads a null received time where the old code threw on
//    an absurd internal date with no parseable Date header. Traced: scenario gmail-search-big-date.
//  D-PROTO-NAME      4 | 27 13 25 26 14 11 (isProtoName). A Gmail folder argument naming an Object.prototype property is
//    an ordinary unknown label name on the new side (the label list, then not_found{folder}) where the old code took the
//    inherited value as a label id. Traced: scenario gmail-search-folder-constructor.
//  D-OUTPUT-INVALID  1 | 0 0 0 0 0 0 (isOutputInvalid). A value the mail data model refuses ends in
//    upstream_unavailable{connector_output_invalid}. Traced: scenario gmail-list-huge-count (scenarios run in DEFAULT only).
//  D-INDEX-FORM     47 | 149 174 169 148 145 185 (isIndexForm). A Graph search in a folder whose id is outside
//    [!-~]{1,512} and has a UTF-8 form: the new code's container local for it is `ix:` and the base64url of the id (C§21.3),
//    the old code's cursor folder reference was `id:<id>`, and no local exceeds 1,000 characters. Cursor (11; 12 10 9 2 2 1):
//    the first page's next cursor carries the `ix:` form where the old one carried `id:` (both versions refuse that cursor
//    on the next page); traced: scenario graph-index-search-0, a 513-character id. Cap (34; 132 155 157 144 141 174, plus 2;
//    5 9 3 2 2 10 through the stale-token form): for an id of 748 UTF-8 bytes and more the new side answers a bare internal
//    error before the message list the old side requested; traced: scenario graph-index-search-2, a 748-character id.
//  Combinations (exact decompositions): D-R3+D-DANGLE 1 | 77 109 79 67 80 79; D-R3+D-LOG 2 | 29 20 32 18 10 34;
//    D-R3+D-REFUSED 2 | 70 70 72 37 76 69; D-LOG+D-DANGLE 0 | 3 2 1 1 2 0.
//
// THE STALE-TOKEN FORM (harness staleAfterRefusedWrite; counted on its own: 2 | 13 18 5 7 8 21). The token vault keeps a
// refreshed token in memory for the rest of the call; when the store refuses its rotation write, the stored refresh token is
// stale, and only a later refresh in the same call repairs it. The old code repairs it when it sends a further request that
// needs its own refresh; the new code, which legitimately does not send that request (refused by the checker, or a folder
// it cannot address), may leave it stale, and the owner then has to link that account again. Accepted only when the same
// storage fault refused the new side's last rotation write and the old side's identical write at the same position, with
// the same line on both sides, and the new side's token state is exactly the old side's after the same number of
// refreshes. Traced: random case #1 m365:search/index-two with a storage fault (null) at storage call 1.
//
// COVERAGE. MIN_COVERAGE holds three quarters (rounded down, at least 1) of what the DEFAULT budget measured (the 'LDIFF
// DEFAULT coverage' line prints measured/minimum), on side A's outcomes, which a passing run shows side B matched or
// differed from only by a declared class; a change to the harness or the seeds that thins the budget fails there instead
// of passing vacuously. Measured before the newsletter scenarios (which only add to these): 2,900 comparisons; successes per tool m365 list 322, search 172, get 133, attachment 21;
// gmail list 293, search 118, get 49, attachment 1 (scenario gmail-attachment-0); every request fault fired 62 to 81 times,
// every storage fault 98 to 131 times.
import { describe, expect, it } from 'vitest';
import { MIDDLE_MARKER } from '../../../src/core/body-text';
import { BridgeError } from '../../../src/core/errors';
import { LINK_MARKERS } from '../../../src/core/link-render';
import * as NL from '../../fixtures/mail/mime/newsletters';
import { encodeCursor, encodeM365MessageId } from '../../../src/core/ids';
import { statusError } from '../../../src/gateway/oauth/access';
import { describeToolSide, resetToolSideStats, TOOL_SIDE, toolSideStats } from '../gateway/tool-sides';
import {
  BASIC_ROOTS, checkerAnswer, checkerRefuses, CID, classify, compareCase, coverageScenarios, describeStats, errorOutcome, expectedRebuild, faultsForB,
  formsOf, FULL_CASES_PER_CHUNK, FULL_CHUNKS_PER_SEED, gmsg, graphWorld, indexForm, INDEX_IDS, LINES, linkAsNewCodeReadsIt, NEW_SIDE,
  matchingClasses, needsRebuiltRun, NO_FAULTS, okOutcome, ORACLE_SIDE, pathOf, REC_FIELDS, REQ_FAULTS, runOnce, runRandomChunk, runScenario,
  scenario, SEEDS, STATE_FAULTS, Stats, TOOLS, PROVIDERS, verbatimPath, newsletterScenarios, NL_LONG_VALUE, NL_LONG_VALUE_REBUILT_EXPECTED,
  bodyEdgeScenarios, NL_NOTE_MAILTO_EXPECTED, fixAttClass,
  type CaseLike, type CaseSpec, type DeclaredClass, type Faults, type Rec, type Side,
} from './differential-harness';

const BUDGET: 'default' | 'full' = (import.meta as { env?: Record<string, string | undefined> }).env?.VITE_LINKED_DIFF_BUDGET === 'full' ? 'full' : 'default';
/** Side B: the live modules, the facades (with VITE_DIFF_SIDE=tool: the same modules driven through the tool core). */
const SIDE_B: Side = NEW_SIDE;

const DEFAULT_SEEDS = 2;
const DEFAULT_CASES = 150;
const SELF_CHECK_CASES = 60;
/** The self-check's size, pinned exactly: 1,681 before the 18 newsletter scenarios, 1,699 before the 6 body edge
 *  scenarios (one comparison each). */
const SELF_CHECK_COMPARISONS = 1705;

/** The DEFAULT budget, pinned exactly (the header explains every count). `comparisons` was 2,900 before the 18
 *  newsletter scenarios and 2,918 before the 6 body edge scenarios (one fault-free comparison each, all equal, so no
 *  class moved). */
const DEFAULT_PIN = {
  comparisons: 2924,
  classes: {
    'D-DANGLE': 153, 'D-GMAIL-DATE': 1, 'D-INDEX-FORM': 47, 'D-LOG': 45, 'D-OUTPUT-INVALID': 1, 'D-PROTO-NAME': 4, 'D-R3': 119, 'D-R3+D-DANGLE': 1,
    'D-R3+D-LOG': 2, 'D-R3+D-REFUSED': 2, 'D-REFUSED': 116,
  } as Record<string, number>,
  staleTokens: 2,
  rebuiltRuns: 3,
};
/** The old side's traffic in the DEFAULT budget against the real checker (pinned). `apiRequests` was 16,293 before the
 *  newsletter scenarios added their 56 and 16,349 before the body edge scenarios added their 17 (none refused; the tests
 *  'the newsletter scenarios' and 'the body edge scenarios' pin the 56 and the 17). */
const DEFAULT_TRAFFIC = { apiRequests: 16366, refused: 261, by: { 'D-INDEX-FORM': 24, 'D-R3': 113, 'D-REFUSED': 124 } as Record<string, number>, refusalLines: 107 };
/**
 * D6b stage 2, the TOOL side (VITE_DIFF_SIDE=tool, projectToLegacy), pinned separately. Against DEFAULT_PIN: D-LOG 45 → 44
 * (one case's input is refused by the tool schema first: D-SCHEMA); and the stage-2 classes (harness stage2Class):
 * D-SCHEMA, inputs the tool schema refuses (bad maxChars, since, limit, unknown keys, malformed ids), refused invalid_input
 * with no effect; D-SCHEMA(id), ids the schema's shape admits that the tool layer's decoder refuses, the old side refusing
 * too; D-ROLE, an m365 search for a role word the account lacks: not_found{folder} → unsupported{folder_role_missing} (plan
 * section 2 row 4). The traffic: the old requests refused by the real checker in D-SCHEMA comparisons are accounted for by
 * the new side sending none.
 */
const TOOL_DEFAULT_PIN = {
  comparisons: 2924,
  classes: {
    'D-DANGLE': 153, 'D-GMAIL-DATE': 1, 'D-INDEX-FORM': 47, 'D-LOG': 44, 'D-OUTPUT-INVALID': 1, 'D-PROTO-NAME': 4, 'D-R3': 119, 'D-R3+D-DANGLE': 1,
    'D-R3+D-LOG': 2, 'D-R3+D-REFUSED': 2, 'D-REFUSED': 116, 'D-ROLE': 17, 'D-SCHEMA': 125, 'D-SCHEMA(id)': 4,
  } as Record<string, number>,
  staleTokens: 2,
  rebuiltRuns: 3,
};
const TOOL_DEFAULT_TRAFFIC = { apiRequests: 16366, refused: 261, by: { 'D-INDEX-FORM': 24, 'D-R3': 113, 'D-REFUSED': 124 } as Record<string, number>, refusalLines: 107 };
/** The FULL budget per seed: comparisons, classes, the stale-token form and the rebuilt runs (the header gives times).
 *  D6b stage 2 added one class to every seed, D-FIX-ATT (harness fixAttClass): the binary-attachment refusal of mail_get_attachment
 *  gained a fixed hint, so an `attachment` comparison whose old outcome is unsupported{binary_attachment} and whose new outcome is
 *  exactly that plus the hint differs in that one field and nothing else: 12, 1, 12, 5, 5, 13 comparisons (m365 and gmail; the
 *  DEFAULT budget reaches none). Nothing else moved: the comparisons and every other count are the pre-stage-2 pins. */
const FULL_PER_SEED: readonly { readonly comparisons: number; readonly classes: Record<string, number>; readonly staleTokens: number; readonly rebuiltRuns: number }[] = [
  { comparisons: 15_618, staleTokens: 13, rebuiltRuns: 123, classes: { 'D-DANGLE': 665, 'D-FIX-ATT': 12, 'D-GMAIL-DATE': 12, 'D-INDEX-FORM': 149, 'D-LOG': 181, 'D-LOG+D-DANGLE': 3,
    'D-PROTO-NAME': 27, 'D-R3': 1165, 'D-R3+D-DANGLE': 77, 'D-R3+D-LOG': 29, 'D-R3+D-REFUSED': 70, 'D-REFUSED': 312 } },
  { comparisons: 15_588, staleTokens: 18, rebuiltRuns: 94, classes: { 'D-DANGLE': 677, 'D-FIX-ATT': 1, 'D-GMAIL-DATE': 5, 'D-INDEX-FORM': 174, 'D-LOG': 165, 'D-LOG+D-DANGLE': 2,
    'D-PROTO-NAME': 13, 'D-R3': 1034, 'D-R3+D-DANGLE': 109, 'D-R3+D-LOG': 20, 'D-R3+D-REFUSED': 70, 'D-REFUSED': 265 } },
  { comparisons: 15_900, staleTokens: 5, rebuiltRuns: 135, classes: { 'D-DANGLE': 654, 'D-FIX-ATT': 12, 'D-GMAIL-DATE': 12, 'D-INDEX-FORM': 169, 'D-LOG': 143, 'D-LOG+D-DANGLE': 1,
    'D-PROTO-NAME': 25, 'D-R3': 1434, 'D-R3+D-DANGLE': 79, 'D-R3+D-LOG': 32, 'D-R3+D-REFUSED': 72, 'D-REFUSED': 339 } },
  { comparisons: 15_323, staleTokens: 7, rebuiltRuns: 103, classes: { 'D-DANGLE': 713, 'D-FIX-ATT': 5, 'D-GMAIL-DATE': 8, 'D-INDEX-FORM': 148, 'D-LOG': 181, 'D-LOG+D-DANGLE': 1,
    'D-PROTO-NAME': 26, 'D-R3': 1161, 'D-R3+D-DANGLE': 67, 'D-R3+D-LOG': 18, 'D-R3+D-REFUSED': 37, 'D-REFUSED': 309 } },
  { comparisons: 15_236, staleTokens: 8, rebuiltRuns: 74, classes: { 'D-DANGLE': 611, 'D-FIX-ATT': 5, 'D-GMAIL-DATE': 15, 'D-INDEX-FORM': 145, 'D-LOG': 162, 'D-LOG+D-DANGLE': 2,
    'D-PROTO-NAME': 14, 'D-R3': 908, 'D-R3+D-DANGLE': 80, 'D-R3+D-LOG': 10, 'D-R3+D-REFUSED': 76, 'D-REFUSED': 275 } },
  { comparisons: 15_446, staleTokens: 21, rebuiltRuns: 73, classes: { 'D-DANGLE': 595, 'D-FIX-ATT': 13, 'D-GMAIL-DATE': 12, 'D-INDEX-FORM': 185, 'D-LOG': 152, 'D-PROTO-NAME': 11,
    'D-R3': 1181, 'D-R3+D-DANGLE': 79, 'D-R3+D-LOG': 34, 'D-R3+D-REFUSED': 69, 'D-REFUSED': 316 } },
];

/**
 * D6b stage 2, the TOOL side at the FULL budget, seed 1 only (measured, one process; unclassified 0; the comparisons are the
 * facade side's 15,618). Against FULL_PER_SEED[0]: D-DANGLE 665 -> 663, D-LOG 181 -> 178, D-PROTO-NAME 27 -> 26, D-R3 1,165 ->
 * 1,156 and rebuilt runs 123 -> 132 (comparisons the tool side's own classes take first: the tool schema refuses their input,
 * or a role word the account lacks answers differently), and the tool side's own classes: D-SCHEMA 1,045 (inputs the tool schema
 * refuses: bad ids, limits, since, unknown keys, malformed cursors), D-SCHEMA(id) 8, D-ROLE 25 (a role word the account lacks:
 * unsupported{folder_role_missing}) and D-CURSOR-LONG 21: two generated m365 searches (#942, #1343) with their fault variants,
 * each with a forged p1 cursor carrying a 4,000-character page token (5,421-5,427 characters). Today's code takes a p1 cursor up
 * to 8,192 characters; a `p2.` row never holds a position over 4,096 (plan section 3 and risk 4: the cap could truncate a real
 * Graph skiptoken), so no handle can stand for such a cursor and the core refuses the one the projection mints, as a malformed
 * stored state, invalid_input{cursor}, before any storage call, request or log line (nothing is sent upstream). D-FIX-ATT 12 is
 * the facade side's.
 */
const TOOL_FULL_SEED1 = {
  comparisons: 15_618, staleTokens: 13, rebuiltRuns: 132,
  classes: {
    'D-CURSOR-LONG': 21, 'D-DANGLE': 663, 'D-FIX-ATT': 12, 'D-GMAIL-DATE': 12, 'D-INDEX-FORM': 149, 'D-LOG': 178, 'D-LOG+D-DANGLE': 3,
    'D-PROTO-NAME': 26, 'D-R3': 1156, 'D-R3+D-DANGLE': 77, 'D-R3+D-LOG': 29, 'D-R3+D-REFUSED': 70, 'D-REFUSED': 312, 'D-ROLE': 25,
    'D-SCHEMA': 1045, 'D-SCHEMA(id)': 8,
  } as Record<string, number>,
};

function coverage(s: Stats): Record<string, number> {
  const outcomeHas = (sub: string): number => { let n = 0; for (const [k, v] of s.outcomes) if (k.includes(sub)) n += v; return n; };
  const firedKind = (kind: string): number => { let n = 0; for (const [k, v] of s.fired) if (k.split(':')[1] === kind) n += v; return n; };
  const firedState = (kind: string): number => { let n = 0; for (const [k, v] of s.fired) if (k.endsWith(`:state:${kind}`)) n += v; return n; };
  const log = (key: string): number => s.logEvents.get(key) ?? 0;
  const c: Record<string, number> = { comparisons: s.comparisons };
  for (const p of PROVIDERS) for (const t of TOOLS) { c[`tool:${p}:${t}`] = s.perTool.get(`${p}:${t}`) ?? 0; c[`ok:${p}:${t}`] = s.successes.get(`ok:${p}:${t}`) ?? 0; }
  for (const k of REQ_FAULTS) c[`fault:${k}`] = firedKind(k);
  for (const k of STATE_FAULTS) c[`fault:state:${k}`] = firedState(k);
  for (const k of ['too_many_folders', 'relink_required', 'token_refused', '{linked_token}', 'linked_token_malformed', 'graph_malformed', 'gmail_malformed', 'redirect_rejected',
    '{timeout}', '{deadline}', '{network}', 'token_response}', '{graph_response}', '{gmail_response}', 'm365_throttled', 'gmail_throttled', 'linked_forbidden', 'account_not_linked',
    'state_unavailable', 'm365:search:ok:next:paged', 'gmail:search:ok:next:paged', 'm365:list:ok:big']) c[`outcome:${k}`] = outcomeHas(k);
  for (const k of ['info:upstream:refreshed', 'info:upstream:rotate_superseded', 'warn:upstream:rotate_store_failed', 'warn:upstream:unseal_failed', 'warn:upstream:status',
    'warn:upstream:route_unmatched', 'error:internal_error:linked_state', 'error:internal_error:mail_search', 'error:internal_error:mail_get']) c[`log:${k}`] = log(k);
  return c;
}

/** The DEFAULT budget's coverage minimums (see the header). */
const MIN_COVERAGE: Record<string, number> = {
  'comparisons': 2175, 'tool:m365:list': 504, 'ok:m365:list': 241, 'tool:m365:search': 408, 'ok:m365:search': 129,
  'tool:m365:get': 272, 'ok:m365:get': 99, 'tool:m365:attachment': 66, 'ok:m365:attachment': 15, 'tool:gmail:list': 452,
  'ok:gmail:list': 219, 'tool:gmail:search': 265, 'ok:gmail:search': 88, 'tool:gmail:get': 168, 'ok:gmail:get': 36,
  'tool:gmail:attachment': 36, 'ok:gmail:attachment': 1, 'fault:s400': 54, 'fault:s401': 54, 'fault:s403': 55,
  'fault:s404': 57, 'fault:s410': 51, 'fault:s413': 57, 'fault:s429': 54, 'fault:s429ra': 60,
  'fault:s500': 52, 'fault:s503': 50, 'fault:s503ra': 54, 'fault:s503x2': 52, 'fault:a401x2': 50,
  'fault:revoke': 54, 'fault:grant-other': 54, 'fault:malformed': 48, 'fault:array': 50, 'fault:badutf8': 53,
  'fault:empty': 55, 'fault:oversize': 50, 'fault:redirect': 46, 'fault:network': 60, 'fault:timeout': 54,
  'fault:slow': 50, 'fault:slowdeadline': 48, 'fault:deadline': 57, 'fault:state:error': 87, 'fault:state:missing': 73,
  'fault:state:type': 83, 'fault:state:null': 98, 'outcome:too_many_folders': 5, 'outcome:relink_required': 42, 'outcome:token_refused': 9,
  'outcome:{linked_token}': 93, 'outcome:linked_token_malformed': 22, 'outcome:graph_malformed': 29, 'outcome:gmail_malformed': 15, 'outcome:redirect_rejected': 46,
  'outcome:{timeout}': 54, 'outcome:{deadline}': 70, 'outcome:{network}': 60, 'outcome:token_response}': 8, 'outcome:{graph_response}': 21,
  'outcome:{gmail_response}': 18, 'outcome:m365_throttled': 16, 'outcome:gmail_throttled': 13, 'outcome:linked_forbidden': 46, 'outcome:account_not_linked': 83,
  'outcome:state_unavailable': 186, 'outcome:m365:search:ok:next:paged': 30, 'outcome:gmail:search:ok:next:paged': 1, 'outcome:m365:list:ok:big': 7, 'log:info:upstream:refreshed': 1383,
  'log:info:upstream:rotate_superseded': 24, 'log:warn:upstream:rotate_store_failed': 57, 'log:warn:upstream:unseal_failed': 1, 'log:warn:upstream:status': 444, 'log:warn:upstream:route_unmatched': 104,
  'log:error:internal_error:linked_state': 186, 'log:error:internal_error:mail_search': 9, 'log:error:internal_error:mail_get': 1,
};

function differing(s: Stats): number { let n = s.unclassifiedCount; for (const v of s.classes.values()) n += v; return n; }

describe('linked mail: the frozen copies against the live modules, randomized comparison', () => {
  it(`self-check: the frozen copies against themselves, zero differences`, async () => {
    const s = new Stats();
    const t0 = Date.now();
    await runRandomChunk(ORACLE_SIDE, ORACLE_SIDE, SEEDS[0]!, 0, SELF_CHECK_CASES, s);
    for (const sc of coverageScenarios()) await runScenario(ORACLE_SIDE, ORACLE_SIDE, sc, s);
    console.log(describeStats('SELF-CHECK', s, Date.now() - t0));
    for (const u of s.unclassified.slice(0, 5)) console.log(`LDIFF SELF-CHECK difference: ${u}`);
    expect(differing(s)).toBe(0);
    expect(s.comparisons).toBe(SELF_CHECK_COMPARISONS);
  }, 300_000);

  it(`DEFAULT budget: ${DEFAULT_SEEDS} seeds x ${DEFAULT_CASES} random cases, their index-form and guard cases, and the coverage scenarios: no unclassified difference, and the old side's traffic checked against the real checker`, async () => {
    const s = new Stats();
    s.checkTraffic = true;
    const t0 = Date.now();
    for (const seed of SEEDS.slice(0, DEFAULT_SEEDS)) await runRandomChunk(ORACLE_SIDE, SIDE_B, seed, 0, DEFAULT_CASES, s);
    for (const sc of coverageScenarios()) await runScenario(ORACLE_SIDE, SIDE_B, sc, s);
    const cov = coverage(s);
    console.log(`${describeStats('DEFAULT', s, Date.now() - t0)}\nLDIFF DEFAULT coverage (measured/minimum): ${Object.entries(cov).map(([k, v]) => `${k}=${v}/${MIN_COVERAGE[k] ?? '?'}`).join(' ')}`);
    for (const u of s.unclassified.slice(0, 10)) console.log(`LDIFF DEFAULT unclassified: ${u}`);
    for (const u of [...s.oldRefusedUnattributed, ...s.newRefusedSent, ...s.refusalLinesUnreproduced]) console.log(`LDIFF DEFAULT traffic: ${u}`);
    expect(s.unclassified).toEqual([]);
    expect(s.unclassifiedCount).toBe(0);
    expect(s.decoratorLinesB).toBe(0);
    expect(s.cappedLinesB).toBe(0);
    console.log(`LDIFF DEFAULT forms: ${JSON.stringify(Object.fromEntries([...s.forms].filter(([k]) => /^D-(SCHEMA|ROLE)/.test(k)).sort()))}`);
    console.log(`LDIFF DEFAULT traffic: ${JSON.stringify({ apiRequests: s.oldApiRequests, refused: s.oldRefused, by: Object.fromEntries(s.oldRefusedBy), refusalLines: s.refusalLinesChecked })}`);
    expect({ comparisons: s.comparisons, classes: Object.fromEntries(s.classes), staleTokens: s.staleTokens, rebuiltRuns: s.rebuiltRuns }).toEqual(TOOL_SIDE ? TOOL_DEFAULT_PIN : DEFAULT_PIN);
    // The old side's traffic: every API request it sent was put to the real checker; each one refused belongs to a
    // comparison whose class accounts for the new side not sending it; every refusal line of the new side in a refusal
    // class is reproduced by the real checker; the new side sent nothing the checker refuses.
    expect(s.oldRefusedUnattributed).toEqual([]);
    expect(s.oldRefusedUnattributedCount).toBe(0);
    expect(s.newRefusedSent).toEqual([]);
    expect(s.refusalLinesUnreproduced).toEqual([]);
    expect({ apiRequests: s.oldApiRequests, refused: s.oldRefused, by: Object.fromEntries(s.oldRefusedBy), refusalLines: s.refusalLinesChecked }).toEqual(TOOL_SIDE ? TOOL_DEFAULT_TRAFFIC : DEFAULT_TRAFFIC);
    expect(Object.keys(cov).sort()).toEqual(Object.keys(MIN_COVERAGE).sort());
    for (const [k, min] of Object.entries(MIN_COVERAGE)) expect(cov[k], k).toBeGreaterThanOrEqual(min);
  }, 300_000);

  describe.runIf(BUDGET === 'full')('FULL budget (VITE_LINKED_DIFF_BUDGET=full, --no-fsModuleCache)', () => {
    for (const [i, seed] of SEEDS.entries()) {
      it(`seed ${i + 1} of ${SEEDS.length}: ${FULL_CHUNKS_PER_SEED} chunks x ${FULL_CASES_PER_CHUNK} random cases and their index-form and guard cases, no unclassified difference`, async () => {
        const s = new Stats();
        const t0 = Date.now();
        for (let chunk = 0; chunk < FULL_CHUNKS_PER_SEED; chunk++) await runRandomChunk(ORACLE_SIDE, SIDE_B, seed, chunk, FULL_CASES_PER_CHUNK, s);
        console.log(`${describeStats(`FULL seed ${i + 1} (0x${seed.toString(16)})`, s, Date.now() - t0)}\nLDIFF FULL seed ${i + 1} coverage: ${Object.entries(coverage(s)).map(([k, v]) => `${k}=${v}`).join(' ')}`);
        for (const u of s.unclassified.slice(0, 10)) console.log(`LDIFF FULL unclassified: ${u}`);
        expect(s.unclassifiedCount).toBe(0);
        expect(s.decoratorLinesB).toBe(0);
        expect(s.cappedLinesB).toBe(0);
        expect({ comparisons: s.comparisons, classes: Object.fromEntries(s.classes), staleTokens: s.staleTokens, rebuiltRuns: s.rebuiltRuns }).toEqual(TOOL_SIDE ? TOOL_FULL_SEED1 : FULL_PER_SEED[i]);
      }, 3_600_000);
    }
  });
});

// =====================================================================================================================
// Helpers of the tests below: real runs of side A (and B), and synthetic variants of them.

function scenarioCase(name: string): CaseSpec {
  const sc = coverageScenarios().find((x) => x.c.sub === `scenario:${name}`);
  if (sc === undefined) throw new Error(`no scenario ${name}`);
  return sc.c;
}
/** `r` with some lists replaced, its compared strings rebuilt from them. */
function variant(r: Rec, o: Partial<Pick<Rec, 'egressList' | 'wireList' | 'logList' | 'stateList' | 'outcome'>>): Rec {
  const x: Rec = { ...r, ...o };
  return { ...x, egress: x.egressList.join('\n'), wire: x.wireList.join('\n'), logs: x.logList.join('\n'), state: x.stateList.join('\n') };
}
const line = (o: Record<string, unknown>): string => JSON.stringify(o);
async function oracleRun(name: string, faults: Faults = NO_FAULTS): Promise<{ c: CaseSpec; a: Rec }> {
  const c = scenarioCase(name);
  return { c, a: await runOnce(ORACLE_SIDE, c, faults) };
}
/** Real runs of both sides (B's request fault keyed on A's logical request, as in every budget). */
async function realPair(c: CaseSpec, faults: Faults = NO_FAULTS): Promise<{ a: Rec; b: Rec }> {
  const a = await runOnce(ORACLE_SIDE, c, faults);
  return { a, b: await runOnce(SIDE_B, c, faultsForB(faults, a)) };
}
function expectOnly(c: CaseLike, a: Rec, b: Rec, cls: DeclaredClass | null): void {
  expect(matchingClasses(c, a, b)).toEqual(cls === null ? [] : [cls]);
}
const refusedOutcome = errorOutcome(new BridgeError('internal', { reason: 'route_refused' }));
const refusal = (route: string, reason: string): string => line({ level: 'warn', event: 'upstream', cid: CID, route, code: 'route_refused', reason });
const ended = (route: string): string => line({ level: 'warn', event: 'upstream', cid: CID, route, code: 'session_closed', reason: 'ended' });
const skipLine = line({ level: 'info', event: 'upstream', cid: CID, route: 'folders', code: 'skip_malformed', reason: 'malformed', connector: 'graph-mail' });
const isTok = (e: string): boolean => /^(?:m365|google)-token /.test(e);
/** An egress entry answered otherwise (status and body hash). */
const reanswered = (e: string, answer: string): string => e.replace(/ => \S+$/, ` => ${answer}`);
/** The values a successful record returned (its outcome's json line). */
const jsonOutcome = (r: Rec): unknown[] => JSON.parse(/^json (.*)$/m.exec(r.outcome)![1]!) as unknown[];
/** A cursor's JSON state. */
function cursorState(cursor: string): { k: string; q: string; f: string; t: string } {
  const s = cursor.slice(3).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (x) => x.charCodeAt(0)))) as { k: string; q: string; f: string; t: string };
}
const relinkProbe = 'probe err BridgeError:{"code":"upstream_auth_failed","detail":{"reason":"relink_required"},"name":"BridgeError"}';

// =====================================================================================================================
// The request ceilings, the real checker, and the one transformation of D-R3's rebuilt run

describe('the per-call request ceilings are never reached by a legitimate call', () => {
  it('the largest folder walk (66 requests), the largest Graph search (61), the largest Gmail search (52) and the largest Gmail listing (51) run on the new side exactly as on the old', async () => {
    for (const [name, requests] of [['graph-60-requests', 66], ['graph-search-61-requests', 61], ['gmail-search-52-requests', 52], ['gmail-list-55', 51]] as const) {
      const { a, b } = await realPair(scenarioCase(name));
      expect(REC_FIELDS.filter((f) => a[f] !== b[f]), name).toEqual([]);
      expect(b.outcome.startsWith('ok'), name).toBe(true);
      expect(b.egressList.filter((e) => !isTok(e)).length, name).toBe(requests);
      expect(b.logList.filter(LINES.capped), name).toEqual([]);
    }
  }, 120_000);
});

describe('refusals are judged by the real checker (realChecker: the real declarations, compiled and bound as a linked call does it)', () => {
  it('ordinary targets a hand-written approximation once called refusable are accepted; the guards\' targets and server links as given are refused, with their rules', () => {
    expect(checkerRefuses('m365', '/v1.0/me/mailFolders/inbox/messages?$top=5')).toBe(false);
    expect(checkerRefuses('m365', '/v1.0/me/mailFolders/drafts/childFolders?$top=100')).toBe(false);
    expect(checkerRefuses('m365', `/v1.0/me/messages/${encodeURIComponent('$value')}?$select=id`)).toBe(false);
    expect(checkerRefuses('gmail', '/gmail/v1/users/me/labels/Label_1')).toBe(false);
    expect(checkerAnswer('m365', 'folder-children', '/v1.0/me/mailFolders/AQMk%252Fslash/childFolders?$top=100')).toMatchObject({ ok: false, rule: 'path_double_encoding' });
    expect(checkerAnswer('m365', 'folder-get', '/v1.0/me/mailFolders/x%2FMessages?$select=displayName')).toMatchObject({ ok: false, rule: 'path_encoded_separator' });
    expect(checkerAnswer('m365', 'message-meta', '/v1.0/me/messages/x%2F%24Value?$select=id')).toMatchObject({ ok: false, rule: 'path_encoded_separator' });
    expect(checkerAnswer('m365', 'messages-list', '/v1.0/me/mailFolders/.../messages?$top=1')).toMatchObject({ ok: false, rule: 'path_dot_segment' });
    expect(checkerRefuses('m365', "/v1.0/me/mailFolders('AQMkP0')/childFolders?$skiptoken=L1o2")).toBe(true);
    expect(checkerRefuses('m365', '/v1.0/users/victim/mailFolders?$skiptoken=L0o2')).toBe(true);
  });

  it('the guard ids: every comparison of the guard scenarios is equal or a refusal the real checker reproduces, and both guards occur (a sibling route in another letter case, a dot-like segment)', async () => {
    const rules = new Set<string>();
    const labels = new Set<string>();
    for (const sc of coverageScenarios().filter((x) => x.c.sub.startsWith('scenario:graph-guard-'))) {
      const { a, b } = await realPair(sc.c);
      const k = REC_FIELDS.every((f) => a[f] === b[f]) ? 'equal' : classify(sc.c, a, b);
      labels.add(String(k));
      for (const l of b.logList.filter(LINES.refusal)) rules.add(String((JSON.parse(l) as { reason: unknown }).reason));
    }
    expect([...labels].sort()).toEqual(['D-REFUSED', 'equal']);
    expect(rules.has('path_encoded_separator')).toBe(true);
    expect(rules.has('path_dot_segment')).toBe(true);
  }, 120_000);
});

describe('D-R3\'s rebuilt run reads every folder-listing link as the new code does (linkAsNewCodeReadsIt)', () => {
  it('a link already in the rebuilt form is unchanged; a link with a token on another path or with another spelling of the host becomes the rebuild; a link with no usable token becomes no link', () => {
    const base = '/v1.0/me/mailFolders/AQMkP0/childFolders';
    const select = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount&$top=100';
    const canonical = `https://graph.microsoft.com${base}?${select}&$skiptoken=L1o2`;
    expect(linkAsNewCodeReadsIt(base, canonical)).toBe(canonical);
    expect(linkAsNewCodeReadsIt(base, `https://graph.microsoft.com${base}?${select}&$skip=4`)).toBe(`https://graph.microsoft.com${base}?${select}&$skip=4`);
    for (const link of ['https://graph.microsoft.com/v1.0/users/victim/mailFolders?$skiptoken=L1o2', "https://graph.microsoft.com/v1.0/me/mailFolders('AQMkP0')/childFolders?$skiptoken=L1o2",
      'https://graph.microsoft.com:444/v1.0/me/mailFolders?$skiptoken=L1o2', 'https://GRAPH.microsoft.com/v1.0/x?%24skiptoken=L1o2']) {
      expect(linkAsNewCodeReadsIt(base, link), link).toBe(canonical);
    }
    for (const link of ['https://evil.example/v1.0/me/mailFolders?$skiptoken=L1o2', 'http://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken=L1o2', 'not a url', 7, null,
      `https://graph.microsoft.com${base}?$top=100`, `https://graph.microsoft.com${base}?$skip=02`]) {
      expect(linkAsNewCodeReadsIt(base, link), String(link)).toBeNull();
    }
    expect(linkAsNewCodeReadsIt(base, canonical)).toBe(`https://graph.microsoft.com${expectedRebuild(base, canonical)!}`);
  });
});

describe('the index-form ids straddle each threshold of the new code\'s container locals', () => {
  it('512 characters (the `id:` form), 747 and 748 UTF-8 bytes (an `ix:` local of at most 1,000 characters), 1,536 encoded characters (the message-list capture)', () => {
    const ix = (id: string): number => indexForm(id)!.length;
    expect(INDEX_IDS).toContain('x'.repeat(513));
    expect([ix('x'.repeat(747)), ix('x'.repeat(748))]).toEqual([999, 1001]);
    expect([ix(`${'a'.repeat(745)}${String.fromCodePoint(0xe9)}`), ix(`${'a'.repeat(746)}${String.fromCodePoint(0xe9)}`)]).toEqual([999, 1001]);
    expect([encodeURIComponent(String.fromCodePoint(0xe9).repeat(256)).length, encodeURIComponent(String.fromCodePoint(0xe9).repeat(257)).length]).toEqual([1536, 1542]);
    expect(indexForm(`lone${String.fromCodePoint(0xd800)}`)).toBeNull();
  });
});

// =====================================================================================================================
// The classifier has teeth. For each class: a genuine member (a real pair of runs, or a synthetic difference built from
// a real run of side A) matches that class and no other; a difference just outside the rule matches none. The probes an
// independent review used against an earlier, looser version of these rules (each was ACCEPTED there) are kept as
// '(review probe)' tests: each is unclassified.

describe('D-DANGLE', () => {
  it('a request the old side issued after its call was decided is not sent, an end-of-call line added: matches; a request issued before the decision missing: unclassified', async () => {
    const { c, a: a0 } = await oracleRun('graph-list-every-fault', { req: { at: 1, kind: 's404' }, state: null });
    expect(a0.outcome.startsWith('err')).toBe(true);
    expect(a0.issued).toBe(a0.egressList.length);
    // As the old fan-out does after the call has failed: one more request, which the new side does not send.
    const a = variant(a0, { egressList: [...a0.egressList, a0.egressList[2]!], wireList: [...a0.wireList, a0.wireList[2]!] });
    expectOnly(c, a, variant(a0, { logList: [...a0.logList, ended('well-known')] }), 'D-DANGLE');
    expectOnly(c, a, variant(a0, { egressList: a0.egressList.slice(1), wireList: a0.wireList.slice(1) }), null);
  }, 60_000);

  it('(review probe) a request dropped long before the failure that decided the call, after the first failed answer (an absent well-known folder\'s 404): unclassified', async () => {
    const free = await runOnce(ORACLE_SIDE, scenarioCase('graph-list-every-fault'), NO_FAULTS);
    const child = free.egressList.findIndex((e) => pathOf(e).includes('/childFolders'));
    const { c, a } = await oracleRun('graph-list-every-fault', { req: { at: child, kind: 's400' }, state: null });
    expect(a.outcome.startsWith('err')).toBe(true);
    expect(a.firstFailure).toBeLessThan(child);
    const k = a.firstFailure + 1;
    expect(k).toBeLessThan(a.issued);
    expect(answerIsOk(a.egressList[k]!)).toBe(true);
    expectOnly(c, a, variant(a, { egressList: a.egressList.filter((_, i) => i !== k), wireList: a.wireList.filter((_, i) => i !== k) }), null);
  }, 60_000);

  it('token form: the old side\'s dangling requests refreshed a token of their own: matches; B with a token request more, a rotation write the old side never made, another storage call missing, or a kept request answered otherwise: unclassified', async () => {
    const { c, a: a0 } = await oracleRun('graph-list-every-fault', { req: { at: 1, kind: 's404' }, state: null });
    const tok = a0.egressList[0]!;
    expect(isTok(tok)).toBe(true);
    const rotate = a0.stateList.find((s) => s.startsWith('linkRotate('))!;
    const refreshed = a0.logList.find((l) => l.includes('"reason":"refreshed"'))!;
    const [bytes, uuid, random] = a0.callDraws.split('/').map(Number);
    // After the failure, as a short-lived token makes the old code do: a late request with its own refresh, rotation,
    // refresh line and seal (12 random bytes); the old side's token endpoint and stored token move on accordingly.
    const a: Rec = {
      ...variant(a0, {
        egressList: [...a0.egressList, tok, a0.egressList[2]!], wireList: [...a0.wireList, a0.wireList[0]!, a0.wireList[2]!],
        stateList: [...a0.stateList, rotate], logList: [...a0.logList, refreshed],
      }),
      draws: 'later', callDraws: `${bytes! + 12}/${uuid}/${random}`, callRefreshes: a0.callRefreshes + 1, afterTokens: 'refresh=later',
      storedRefresh: 'm365-refresh-later', endpointRefresh: 'm365-refresh-later',
    };
    const b = variant(a0, { logList: [...a0.logList, ended('well-known')] });
    expectOnly(c, a, b, 'D-DANGLE');
    expect(formsOf(c, a, b, 'D-DANGLE')).toBe('D-DANGLE:token');
    expectOnly(c, a, variant(b, { egressList: [...a.egressList, tok], wireList: [...a.wireList, a0.wireList[0]!] }), null);
    expectOnly(c, a, variant(b, { stateList: [...a.stateList, rotate] }), null);
    expectOnly(c, a, variant(b, { stateList: b.stateList.filter((s) => !s.startsWith('linkGet(')) }), null);
    expectOnly(c, a, variant(b, { egressList: b.egressList.map((e, i) => (i === 2 ? reanswered(e, '200:1:00:00') : e)) }), null);
    // (review probe) the earlier token form freed the after-state and masked stored tokens: a rotation write of a garbage
    // refresh token on the new side, its token check failing with the re-link error, was accepted.
    const garbage = b.stateList.map((s) => (s.startsWith('linkRotate(') ? s.replace(/"s1\.[^"]*"/, '"s1.garbage.garbage"') : s));
    expectOnly(c, a, { ...variant(b, { stateList: garbage }), storedRefresh: 'garbage', afterProbe: relinkProbe }, null);
    // ... and with a sound stored token, the token check failing where the old side's succeeds.
    expectOnly(c, a, { ...b, afterProbe: relinkProbe }, null);
  }, 60_000);

  it('the kept requests may carry another token only in the token form', async () => {
    const { c, a: a0 } = await oracleRun('graph-list-every-fault', { req: { at: 1, kind: 's404' }, state: null });
    expect(a0.egressList.filter(isTok).length).toBe(1);
    const a = variant(a0, { egressList: [...a0.egressList, a0.egressList[2]!], wireList: [...a0.wireList, a0.wireList[2]!] });
    expectOnly(c, a, a0, 'D-DANGLE');
    expectOnly(c, a, variant(a0, { egressList: a0.egressList.map((e, i) => (i === 1 ? e.replace(/ bearer=#\d+/, ' bearer=#9') : e)) }), null);
  }, 60_000);

  it('no request missing: a late request\'s status line missing matches; the failing request\'s own line missing is unclassified', async () => {
    const { c, a: a0 } = await oracleRun('graph-list-every-fault', { req: { at: 1, kind: 's403' }, state: null });
    expect(a0.settled).toBeLessThan(a0.egressList.length);
    const late = a0.completion[a0.completion.length - 1]!;
    const status = line({ level: 'warn', event: 'upstream', cid: CID, upstream: 'graph', reason: 'status', status: 503 });
    const a = variant(a0, { egressList: a0.egressList.map((e, i) => (i === late ? reanswered(e, '503:62:00:00') : e)), logList: [...a0.logList, status] });
    expectOnly(c, a, variant(a, { logList: a0.logList }), 'D-DANGLE');
    const own = a0.logList.findIndex((l) => l.includes('"reason":"status"') && l.includes('"status":403'));
    expect(own).toBeGreaterThanOrEqual(0);
    expectOnly(c, a, variant(a, { logList: a.logList.filter((_, i) => i !== own) }), null);
  }, 60_000);
});

/** An egress entry answered with a 2xx. */
function answerIsOk(e: string): boolean { return / => 2\d\d:/.test(e); }

describe('D-R3', () => {
  it('bytes form: the next folder page rebuilt on the level base matches; any other bytes are unclassified', async () => {
    const { c, a } = await oracleRun('graph-paging-skiptoken');
    const l = a.links.find((x) => typeof x.link === 'string')!;
    const i = a.egressList.findIndex((e) => pathOf(e) === verbatimPath(l.link));
    expect(i).toBeGreaterThan(0);
    const rebuilt = expectedRebuild(l.base, l.link)!;
    const swap = (path: string): Rec => {
      const w = a.wireList.map((x) => x.replace(`https://graph.microsoft.com${verbatimPath(l.link)!} `, `https://graph.microsoft.com${path} `));
      return variant(a, { egressList: a.egressList.map((e, k) => (k === i ? e.replace(` ${pathOf(e)} `, ` ${path} `) : e)), wireList: w });
    };
    expectOnly(c, a, swap(rebuilt), 'D-R3');
    expectOnly(c, a, swap(`${rebuilt}&x=1`), null);
    // One page line per string link with no usable token (none here): a page line more is unclassified.
    expectOnly(c, a, variant(swap(rebuilt), { logList: [...a.logList, line({ level: 'info', event: 'upstream', cid: CID, code: 'page', reason: 'truncated', connector: 'graph-mail' })] }), null);
  }, 60_000);

  it('the rebuilt run: the old code loops on a link with no token until its walk limit, follows a link off the user\'s mailbox path into an egress refusal, or lists the extra folders of a malformed $skip; the new side equals the frozen code\'s run over the same world with the links read as the new code reads them', async () => {
    for (const style of ['notoken', 'otheruser', 'badskip']) {
      const c = scenarioCase(`graph-paging-${style}`);
      const { a, b } = await realPair(c);
      expect(matchingClasses(c, a, b), style).toEqual([]);
      expect(needsRebuiltRun(c, a), style).toBe(true);
      const cf = await runOnce(ORACLE_SIDE, c, faultsForB(NO_FAULTS, a), { normalizedLinks: true });
      expect(classify(c, a, b, cf), style).toBe('D-R3');
      expect(formsOf(c, a, b, 'D-R3', cf), style).toBe('D-R3:rebuilt-run');
    }
  }, 60_000);

  it('(review probes) after a link the old code followed as given, a new side that returns an empty listing, an invented folder or a not-found, makes an extra storage call, or sends a request the rebuilt run does not make: unclassified', async () => {
    const c = scenarioCase('graph-paging-notoken');
    const { a, b } = await realPair(c);
    const cf = await runOnce(ORACLE_SIDE, c, faultsForB(NO_FAULTS, a), { normalizedLinks: true });
    expect(classify(c, a, b, cf)).toBe('D-R3');
    const listing = (v: unknown[]): Rec => ({ ...b, outcome: okOutcome('m365', [['list', v]]) });
    expect(classify(c, a, listing([]), cf)).toBeNull();
    expect(classify(c, a, listing([...(jsonOutcome(b)[0] as unknown[]), { name: 'Invented', role: null, messages: 1, unseen: 0 }]), cf)).toBeNull();
    expect(classify(c, a, { ...b, outcome: errorOutcome(new BridgeError('not_found', { field: 'folder' })) }, cf)).toBeNull();
    expect(classify(c, a, variant(b, { stateList: [...b.stateList, 'linkGet(["m365"])'] }), cf)).toBeNull();
    expect(classify(c, a, variant(b, { egressList: [...b.egressList, b.egressList[1]!], wireList: [...b.wireList, b.wireList[1]!] }), cf)).toBeNull();
  }, 60_000);

  it('combination: a rebuilt page plus a dangling request decomposes into D-R3+D-DANGLE; with a request dropped before the failure the remainder is unclassified', async () => {
    const c = scenarioCase('graph-paging-skiptoken');
    const free = await runOnce(ORACLE_SIDE, c, NO_FAULTS);
    const lk = free.links.find((l) => typeof l.link === 'string')!;
    const i = free.egressList.findIndex((e) => pathOf(e) === verbatimPath(lk.link));
    const a0 = await runOnce(ORACLE_SIDE, c, { req: { at: i, kind: 's404' }, state: null });
    expect(a0.egressList[i]).toContain(' => 404:');
    const a = variant(a0, { egressList: [...a0.egressList, a0.egressList[2]!], wireList: [...a0.wireList, a0.wireList[2]!] });
    const rebuilt = expectedRebuild(lk.base, lk.link)!;
    const egress = a0.egressList.map((e, k) => (k === i ? e.replace(` ${pathOf(e)} `, ` ${rebuilt} `) : e));
    const wire = a0.wireList.map((w) => w.replace(`https://graph.microsoft.com${verbatimPath(lk.link)!} `, `https://graph.microsoft.com${rebuilt} `));
    const b = variant(a0, { egressList: egress, wireList: wire });
    expect(matchingClasses(c, a, b)).toEqual([]);
    expect(classify(c, a, b)).toBe('D-R3+D-DANGLE');
    expect(classify(c, a, variant(b, { egressList: egress.filter((_, k) => k !== 1), wireList: wire.filter((_, k) => k !== 1) }))).toBeNull();
  }, 60_000);
});

describe('D-REFUSED', () => {
  /** A real run of graph-odd-folder-0 (a folder id containing a literal '%2F', sent as `%252F`) and the request the real
   *  checker refuses in it, with the new side refusing exactly there (plain form). */
  async function plainPair(): Promise<{ c: CaseSpec; a: Rec; b: Rec; k: number }> {
    const { c, a } = await oracleRun('graph-odd-folder-0');
    const k = a.egressList.findIndex((e) => !isTok(e) && checkerRefuses('m365', pathOf(e)));
    expect(k).toBeGreaterThan(1);
    const b = variant(a, { egressList: a.egressList.slice(0, k), wireList: a.wireList.slice(0, k), outcome: refusedOutcome, logList: [refusal('folder-children', 'path_double_encoding')] });
    return { c, a, b, k };
  }

  it('plain form: the real checker refuses the old side\'s next request on the route and with the rule the refusal line names: matches; another rule, or a refusal of an ordinary request: unclassified', async () => {
    const { c, a, b } = await plainPair();
    expectOnly(c, a, b, 'D-REFUSED');
    expect(formsOf(c, a, b, 'D-REFUSED')).toBe('D-REFUSED:plain');
    expectOnly(c, a, variant(b, { logList: [refusal('folder-children', 'path_encoded_separator')] }), null);
    // A's continuation after the refused request is its own: a later page's link read and the old facade's line for a
    // value it threw (the case's tool) are allowed; any other storage call or line of A's is not.
    expectOnly(c, variant(a, { stateList: [...a.stateList, a.stateList[0]!] }), b, 'D-REFUSED');
    expectOnly(c, variant(a, { stateList: [...a.stateList, 'linkDelete(["m365"])'] }), b, null);
    const toolLine = (tool: string): string => line({ level: 'error', event: 'internal_error', cid: CID, reason: tool, errName: 'URIError' });
    expectOnly(c, variant(a, { logList: [...a.logList, toolLine('mail_list_folders')] }), b, 'D-REFUSED');
    expectOnly(c, variant(a, { logList: [...a.logList, toolLine('mail_search')] }), b, null);
    const plain = await oracleRun('graph-list-warm');
    expectOnly(plain.c, plain.a, variant(plain.a, { egressList: plain.a.egressList.slice(0, 1), wireList: plain.a.wireList.slice(0, 1), outcome: refusedOutcome,
      logList: [refusal('folder-children', 'path_double_encoding')] }), null);
  }, 60_000);

  it('(review probe) a new side refusing the ordinary inbox search, or a message whose id is "$value": a hand-written approximation of the checker once called these targets refusable; the real checker accepts them: unclassified', async () => {
    const { c, a } = await oracleRun('graph-search-pages');
    const k = a.egressList.findIndex((e) => pathOf(e).startsWith('/v1.0/me/mailFolders/inbox/messages?'));
    expect(k).toBeGreaterThan(0);
    expect(checkerRefuses('m365', pathOf(a.egressList[k]))).toBe(false);
    expectOnly(c, a, variant(a, { egressList: a.egressList.slice(0, k), wireList: a.wireList.slice(0, k), outcome: refusedOutcome, logList: [refusal('messages-list', 'path_unmatched')] }), null);
    const vc = scenario('probe-value-id', 'm365', 'get', graphWorld(BASIC_ROOTS(), { msgs: [gmsg(9, 'AQMkInbox', { id: '$value' })] }),
      async (s) => [['get', await s.get(encodeM365MessageId('$value'), { maxChars: 4000 })]]).c;
    const va = await runOnce(ORACLE_SIDE, vc, NO_FAULTS);
    const m = va.egressList.findIndex((e) => pathOf(e).startsWith('/v1.0/me/messages/%24value?'));
    expect(m).toBeGreaterThan(0);
    expect(checkerRefuses('m365', pathOf(va.egressList[m]))).toBe(false);
    expectOnly(vc, va, variant(va, { egressList: va.egressList.slice(0, m), wireList: va.wireList.slice(0, m), outcome: refusedOutcome,
      logList: [refusal('message-meta', 'path_unmatched')] }), null);
  }, 60_000);

  it('(review probes) the plain form: every storage call dropped with a broken token check afterwards, or an authentication failure carrying the refusal reason: unclassified', async () => {
    const { c, a, b } = await plainPair();
    expectOnly(c, a, { ...variant(b, { stateList: [] }), afterProbe: relinkProbe }, null);
    expectOnly(c, a, { ...b, afterProbe: relinkProbe }, null);
    expectOnly(c, a, variant(b, { outcome: errorOutcome(new BridgeError('upstream_auth_failed', { reason: 'route_refused' })) }), null);
  }, 60_000);

  it('in flight: work in flight when the new side refused completes after the refused request: matches; the new side omitting a request before it, or refusing a target the checker accepts: unclassified', async () => {
    const { c, a: a0 } = await oracleRun('graph-odd-folder-0');
    const k = a0.egressList.findIndex((e) => !isTok(e) && checkerRefuses('m365', pathOf(e)));
    const a = variant(a0, { egressList: [...a0.egressList, a0.egressList[2]!], wireList: [...a0.wireList, a0.wireList[2]!] });
    const drop = (x: string[], ...is: number[]): string[] => x.filter((_, j) => !is.includes(j));
    const b = variant(a, { egressList: drop(a.egressList, k), wireList: drop(a.wireList, k), outcome: refusedOutcome, logList: [...a0.logList.filter((l) => !LINES.decorator(l)), refusal('folder-children', 'path_double_encoding')] });
    expectOnly(c, a, b, 'D-REFUSED');
    expect(formsOf(c, a, b, 'D-REFUSED')).toBe('D-REFUSED:in-flight');
    expect(isTok(a.egressList[k - 1]!)).toBe(false);
    expectOnly(c, a, variant(b, { egressList: drop(a.egressList, k - 1, k), wireList: drop(a.wireList, k - 1, k) }), null);
    const plain = await oracleRun('graph-list-warm');
    const pa = variant(plain.a, { egressList: [...plain.a.egressList, plain.a.egressList[1]!], wireList: [...plain.a.wireList, plain.a.wireList[1]!] });
    const j = plain.a.egressList.length - 1;
    expectOnly(plain.c, pa, variant(pa, { egressList: drop(pa.egressList, j), wireList: drop(pa.wireList, j), outcome: refusedOutcome,
      logList: [...plain.a.logList, refusal('folder-children', 'path_double_encoding')] }), null);
  }, 60_000);

  it('before the token: the old side failed on the token first; the refused request, never sent, is built from the case\'s own input and refused by the real checker: matches; no refusable target in the case, an omitted API request, an old side that succeeded, or a route the case cannot address: unclassified', async () => {
    const { c, a } = await oracleRun('graph-odd-folder-0', { req: { at: 0, kind: 's400' }, state: null });
    expect(a.egressList.length).toBe(1);
    expect(isTok(a.egressList[0]!)).toBe(true);
    const b = variant(a, { egressList: [], wireList: [], outcome: refusedOutcome, logList: [refusal('folder-children', 'path_double_encoding')] });
    expectOnly(c, a, b, 'D-REFUSED');
    expect(formsOf(c, a, b, 'D-REFUSED')).toBe('D-REFUSED:before-token');
    const plain = await oracleRun('graph-list-every-fault', { req: { at: 0, kind: 's400' }, state: null });
    expectOnly(plain.c, plain.a, variant(plain.a, { egressList: [], wireList: [], outcome: refusedOutcome, logList: [refusal('folder-children', 'path_double_encoding')] }), null);
    const free = await oracleRun('graph-odd-folder-0');
    expectOnly(c, variant(a, { egressList: [free.a.egressList[1]!, ...a.egressList], wireList: [free.a.wireList[1]!, ...a.wireList] }), b, null);
    expectOnly(c, { ...a, outcome: okOutcome('m365', [['list', []]]) }, b, null);
    expectOnly(c, a, variant(b, { logList: [refusal('message-meta', 'path_double_encoding')] }), null);
  }, 60_000);

  it('before the token: an unusable token answer, an unopenable stored refresh token, the vault\'s deadline check: match; a failure that is not the vault\'s, or a refusal naming a route the listing cannot address: unclassified', async () => {
    const m = await oracleRun('graph-odd-folder-0', { req: { at: 0, kind: 'malformed' }, state: null });
    expect(m.a.outcome).toMatch(/^err BridgeError:\{"code":"upstream_unavailable","detail":\{"reason":"linked_token/);
    const mb = variant(m.a, { egressList: [], wireList: [], outcome: refusedOutcome, logList: [refusal('folder-children', 'path_double_encoding')] });
    expectOnly(m.c, m.a, mb, 'D-REFUSED');
    expectOnly(m.c, variant(m.a, { outcome: errorOutcome(new BridgeError('upstream_unavailable', { reason: 'graph_malformed' })) }), mb, null);
    const c: CaseSpec = { ...scenarioCase('graph-odd-folder-0'), link: 'otherkey' };
    const a = await runOnce(ORACLE_SIDE, c, NO_FAULTS);
    expect(a.egressList).toEqual([]);
    expect(a.logList.filter(LINES.unseal)).toHaveLength(1);
    const b = variant(a, { outcome: refusedOutcome, logList: [refusal('folder-children', 'path_double_encoding')] });
    expectOnly(c, a, b, 'D-REFUSED');
    expectOnly(c, a, variant(b, { logList: [refusal('attachments', 'path_double_encoding')] }), null);
    const free = await oracleRun('graph-odd-folder-0');
    const k = free.a.egressList.findIndex((e) => !isTok(e) && checkerRefuses('m365', pathOf(e)));
    const d = await oracleRun('graph-odd-folder-0', { req: { at: k - 1, kind: 'slowdeadline' }, state: null });
    expect(d.a.outcome).toMatch(/^err BridgeError:\{"code":"upstream_unavailable","detail":\{"reason":"deadline"/);
    const db = variant(d.a, { outcome: refusedOutcome, logList: [...d.a.logList, refusal('folder-children', 'path_double_encoding')] });
    expectOnly(d.c, d.a, db, 'D-REFUSED');
    expectOnly(d.c, d.a, variant(db, { egressList: [...d.a.egressList, free.a.egressList[1]!], wireList: [...d.a.wireList, free.a.wireList[1]!] }), null);
  }, 60_000);

  it('before the token: a search whose cursor carries a page token the checker refuses (the page request built with the query\'s own terms): matches; the same case without that cursor: unclassified', async () => {
    const { c, a } = await oracleRun('graph-search-kql', { req: { at: 0, kind: 's400' }, state: null });
    expect(a.egressList.length).toBe(1);
    const forged: CaseLike = { ...c, cursorArg: encodeCursor({ k: 'graph', q: '0123456789abcdef', f: 'id:AQMkClients', t: 'st:%ZZ' }) };
    const b = variant(a, { egressList: [], wireList: [], outcome: refusedOutcome, logList: [refusal('messages-list', 'query_percent_invalid')] });
    expectOnly(forged, a, b, 'D-REFUSED');
    expectOnly(c, a, b, null);
    expectOnly({ ...c, cursorArg: encodeCursor({ k: 'graph', q: '0123456789abcdef', f: 'id:AQMkClients', t: 'st:S5' }) }, a, b, null);
  }, 60_000);

  it('dangling vault work: the new side completes a vault resend the old side could not, the old side\'s failed token request standing for it: matches; a request that is no resend, a resend of a request answered 2xx, or a resend only the new side completes with no failed token request of the old side\'s: unclassified', async () => {
    const { c, a: a0 } = await oracleRun('graph-odd-folder-0');
    const first = a0.egressList.findIndex((e) => pathOf(e).includes('/childFolders'));
    expect(first).toBeGreaterThan(2);
    const w = first - 1;
    const prefix = a0.egressList.slice(0, first).map((e, i) => (i === w ? reanswered(e, '500:62:00:00') : e));
    const wireP = a0.wireList.slice(0, first);
    const tok = a0.egressList[0]!;
    const linkedToken = errorOutcome(new BridgeError('upstream_unavailable', { reason: 'linked_token', hint: 'Microsoft 365 sign-in is temporarily unavailable; retry later.' }));
    const a = variant(a0, { egressList: [...prefix, reanswered(tok, '404:24:00:00')], wireList: [...wireP, a0.wireList[0]!], outcome: linkedToken, logList: a0.logList });
    const resend = reanswered(a0.egressList[w]!.replace(/ bearer=#\d+/, ' bearer=#2'), '200:41:00:00');
    const b = variant(a0, { egressList: [...prefix, tok, resend], wireList: [...wireP, a0.wireList[0]!, a0.wireList[w]!], outcome: refusedOutcome,
      logList: [...a0.logList.filter((l) => !LINES.decorator(l)), refusal('folder-children', 'path_double_encoding')] });
    expectOnly(c, a, b, 'D-REFUSED');
    expect(formsOf(c, a, b, 'D-REFUSED')).toBe('D-REFUSED:dangling-vault');
    expectOnly(c, a, variant(b, { egressList: [...prefix, tok, a0.egressList[first]!] }), null);
    const ok = a0.egressList[w - 1]!;
    expect(isTok(ok)).toBe(false);
    expectOnly(c, a, variant(b, { egressList: [...prefix, tok, reanswered(ok.replace(/ bearer=#\d+/, ' bearer=#2'), '200:41:00:00')] }), null);
    expectOnly(c, variant(a, { egressList: [...prefix, tok] }), b, null);
  }, 60_000);

  it('skipped: only folders whose ids have no container local may be missing from the new listing, one per skip line, by name and counts, the rest identical: matches; the other folder of that name left out: unclassified', async () => {
    const { c, a: a0 } = await oracleRun('graph-list-warm');
    const listed = jsonOutcome(a0)[0] as { name: string; role: unknown; messages: number | null; unseen: number | null }[];
    expect(listed.length).toBeGreaterThan(2);
    const twin = { ...listed[0]!, role: null, messages: 77, unseen: 5 };
    const all = [...listed, twin];
    const a = { ...a0, outcome: okOutcome('m365', [['list', all]]), odd: [twin.name], skipped: [twin.name], skippedFolders: [{ name: twin.name, messages: 77, unseen: 5 }] };
    const b = { ...variant(a0, { logList: [...a0.logList, skipLine] }), outcome: okOutcome('m365', [['list', listed]]) };
    expectOnly(c, a, b, 'D-REFUSED');
    expect(formsOf(c, a, b, 'D-REFUSED')).toBe('D-REFUSED:skipped');
    expectOnly(c, a, { ...b, outcome: okOutcome('m365', [['list', all.filter((_, i) => i !== 0)]]) }, null);
  }, 60_000);

  it('(review probe) the skipped form when the old side failed: one skip line, an odd folder in the world and one failed request on the old side made a success with an invented folder, no requests, no storage and a broken token check acceptable: unclassified', async () => {
    const { c, a } = await oracleRun('graph-odd-folder-8', { req: { at: 1, kind: 'network' }, state: null });
    expect(a.outcome.startsWith('err')).toBe(true);
    expect(a.odd.length).toBeGreaterThan(0);
    expect(a.egressList.some((e) => e.includes(' => err '))).toBe(true);
    const b: Rec = { ...variant(a, { egressList: [], wireList: [], stateList: [], logList: [skipLine],
      outcome: okOutcome('m365', [['list', [{ name: 'Invented', role: null, messages: 1, unseen: 0 }]]]) }), afterProbe: relinkProbe };
    expectOnly(c, a, b, null);
  }, 60_000);
});

describe('D-LOG', () => {
  const sanitizer = (o: Record<string, unknown> = {}): string => line({ level: 'error', event: 'internal_error', cid: CID, connector: 'gmail-mail', tool: 'mail_get',
    method: 'fetchMessage', reason: 'connector_error', errName: 'error', ...o });

  it('the sanitizer\'s line for the same throw (same call, the case\'s tool, a method that tool calls, the same kind of thrown value) in place of the old facade\'s line: matches; (review probes) another tool, another kind of value, another call, a method the tool does not call, or another reason: unclassified', async () => {
    const { c, a } = await oracleRun('gmail-get-big-date');
    const i = a.logList.findIndex((l) => l.includes('"reason":"mail_get"'));
    expect(i).toBeGreaterThanOrEqual(0);
    const repl = (l2: string): Rec => variant(a, { logList: a.logList.map((l, k) => (k === i ? l2 : l)) });
    expectOnly(c, a, repl(sanitizer()), 'D-LOG');
    expectOnly(c, a, repl(sanitizer({ tool: 'mail_search' })), null);
    expectOnly(c, a, repl(sanitizer({ errName: 'other' })), null);
    expectOnly(c, a, repl(sanitizer({ cid: 'another-call' })), null);
    expectOnly(c, a, repl(sanitizer({ method: 'search' })), null);
    expectOnly(c, a, repl(sanitizer({ code: 'not_found' })), null);
    expectOnly(c, a, repl(line({ level: 'error', event: 'internal_error', cid: CID, reason: 'something_else', errName: 'RangeError' })), null);
  }, 60_000);

  it('combination: the sanitizer line plus a dangling request decomposes into D-LOG+D-DANGLE; a sanitizer line with no old line to pair is unclassified', async () => {
    const { c, a: a0 } = await oracleRun('graph-list-every-fault', { req: { at: 1, kind: 's404' }, state: null });
    const toolLine = line({ level: 'error', event: 'internal_error', cid: CID, reason: 'mail_list_folders', errName: 'TypeError' });
    const graphSanitizer = line({ level: 'error', event: 'internal_error', cid: CID, connector: 'graph-mail', tool: 'mail_list_folders', method: 'listContainers', reason: 'connector_error', errName: 'error' });
    const a = variant(a0, { egressList: [...a0.egressList, a0.egressList[2]!], wireList: [...a0.wireList, a0.wireList[2]!], logList: [...a0.logList, toolLine] });
    const b = variant(a0, { logList: [...a0.logList, graphSanitizer] });
    expect(matchingClasses(c, a, b)).toEqual([]);
    expect(classify(c, a, b)).toBe('D-LOG+D-DANGLE');
    expect(classify(c, variant(a0, { egressList: a.egressList, wireList: a.wireList }), b)).toBeNull();
  }, 60_000);
});

describe('D-GMAIL-DATE', () => {
  const okEmpty = okOutcome('gmail', [['search', { items: [], nextCursor: null }]]);
  const withoutDateLine = (r: Rec): string[] => r.logList.filter((l) => !(l.includes('"reason":"mail_search"') && l.includes('RangeError')));

  it('a search the old code failed on a huge internal date now succeeds: matches; with a request changed: unclassified', async () => {
    const { c, a } = await oracleRun('gmail-search-big-date');
    expect(a.outcome.startsWith('err BridgeError:{"code":"internal","detail":{}')).toBe(true);
    expect(withoutDateLine(a).length).toBe(a.logList.length - 1);
    expectOnly(c, a, variant(a, { outcome: okEmpty, logList: withoutDateLine(a) }), 'D-GMAIL-DATE');
    expectOnly(c, a, variant(a, { outcome: okEmpty, logList: withoutDateLine(a), egressList: a.egressList.slice(0, -1) }), null);
  }, 60_000);

  it('the new side meets a failure the old side\'s throw masked, its answer in the old side\'s record: matches; a failure whose answer is not there: unclassified', async () => {
    const { c, a: a0 } = await oracleRun('gmail-search-big-date');
    const last = a0.egressList.length - 1;
    const a = variant(a0, { egressList: a0.egressList.map((e, i) => (i === last ? reanswered(e, '403:2:00:00') : e)) });
    const answer = (status: number): string => errorOutcome(statusError('gmail', { status, headers: new Headers(), bytes: new Uint8Array(0) } as never));
    expectOnly(c, a, variant(a, { logList: withoutDateLine(a), outcome: answer(403) }), 'D-GMAIL-DATE');
    expectOnly(c, a, variant(a, { logList: withoutDateLine(a), outcome: answer(429) }), null);
  }, 60_000);

  it('the requests may differ in order only among entries none of which completed before the old side\'s call was decided: matches; an entry completed before it, or unequal multisets: unclassified', async () => {
    const { c, a: a0 } = await oracleRun('gmail-search-big-date');
    const n = a0.egressList.length;
    expect(n).toBeGreaterThanOrEqual(3);
    const a: Rec = { ...a0, completion: Array.from({ length: n }, (_, i) => i), settled: n - 2 };
    const swap = <T,>(x: T[]): T[] => [...x.slice(0, n - 2), x[n - 1]!, x[n - 2]!];
    const egress = swap(a.egressList).map((e, i) => (i === n - 2 && !isTok(e) ? e.replace(/ bearer=#\d+/, ' bearer=#7') : e));
    const b = variant(a, { egressList: egress, wireList: swap(a.wireList), outcome: okEmpty, logList: withoutDateLine(a) });
    expect(egress).not.toEqual(a.egressList);
    expectOnly(c, a, b, 'D-GMAIL-DATE');
    expectOnly(c, { ...a, settled: n - 1 }, b, null);
    expectOnly(c, a, variant(b, { egressList: egress.map((e, i) => (i === n - 1 ? reanswered(e, '200:1:00:00') : e)) }), null);
  }, 60_000);
});

describe('D-PROTO-NAME', () => {
  it('an inherited property name read as an ordinary (unknown) label name, in the real runs: matches; (review probes) a made-up result, an extra storage call, a request after the label list, or the same difference for an ordinary folder name: unclassified', async () => {
    const c = scenarioCase('gmail-search-folder-constructor');
    const { a, b } = await realPair(c);
    expect(b.outcome).toBe(errorOutcome(new BridgeError('not_found', { field: 'folder' })));
    expectOnly(c, a, b, 'D-PROTO-NAME');
    expectOnly(c, a, { ...b, outcome: okOutcome('gmail', [['search', { items: [], nextCursor: null }]]) }, null);
    expectOnly(c, a, variant(b, { stateList: [...b.stateList, 'linkGet(["gmail"])'] }), null);
    expectOnly(c, a, variant(b, { egressList: [...b.egressList, 'gmail /gmail/v1/users/me/messages?maxResults=3 bearer=#1 t=20000 max=2097152 => 200:0:0:0'],
      wireList: [...b.wireList, 'GET https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=3 [] body='] }), null);
    expectOnly({ ...c, folderArg: 'Nowhere' }, a, b, null);
  }, 60_000);
});

describe('D-OUTPUT-INVALID', () => {
  it('a value the model refuses ends in connector_output_invalid: matches; without such a value: unclassified', async () => {
    const { c, a } = await oracleRun('gmail-list-huge-count');
    expect(a.outcome.startsWith('ok')).toBe(true);
    const b = variant(a, { outcome: errorOutcome(new BridgeError('upstream_unavailable', { reason: 'connector_output_invalid' })),
      logList: [...a.logList, line({ level: 'error', event: 'upstream', cid: CID, connector: 'gmail-mail', tool: 'mail_list_folders', method: 'listContainers', code: 'upstream_unavailable', reason: 'connector_output_invalid' })] });
    expectOnly(c, a, b, 'D-OUTPUT-INVALID');
    expectOnly({ ...c, overCap: false }, a, b, null);
  }, 60_000);
});

describe('D-INDEX-FORM: a Graph search in a folder whose id needs the `ix:` container local', () => {
  it('cursor: the real runs for a folder id of 513 characters (its index form fits): matches; a cursor that also differs in its page token, or carries another folder\'s index form: unclassified', async () => {
    const c = scenarioCase(`graph-index-search-${INDEX_IDS.indexOf('x'.repeat(513))}`);
    const { a, b } = await realPair(c);
    expectOnly(c, a, b, 'D-INDEX-FORM');
    expect(formsOf(c, a, b, 'D-INDEX-FORM')).toBe('D-INDEX-FORM:cursor');
    const cursorA = (jsonOutcome(a)[0] as { nextCursor: string }).nextCursor;
    const cursorB = (jsonOutcome(b)[0] as { nextCursor: string }).nextCursor;
    expect(cursorState(cursorA).f).toBe(`id:${'x'.repeat(513)}`);
    expect(cursorState(cursorB).f).toBe(indexForm('x'.repeat(513)));
    const s = cursorState(cursorB);
    const recursor = (x: string): Rec => ({ ...b, outcome: b.outcome.split(cursorB).join(x) });
    expectOnly(c, a, recursor(encodeCursor({ k: 'graph', q: s.q, f: s.f, t: 'st:S9' })), null);
    expectOnly(c, a, recursor(encodeCursor({ k: 'graph', q: s.q, f: indexForm('y'.repeat(513))!, t: s.t })), null);
  }, 60_000);

  it('cap: the real runs for a folder id of 748 UTF-8 bytes (no local fits): matches; a new side that sends the message list anyway, or fails with another error: unclassified', async () => {
    const c = scenarioCase(`graph-index-search-${INDEX_IDS.indexOf('x'.repeat(748))}`);
    const { a, b } = await realPair(c);
    expect(b.outcome).toBe(errorOutcome(new BridgeError('internal')));
    expectOnly(c, a, b, 'D-INDEX-FORM');
    expect(formsOf(c, a, b, 'D-INDEX-FORM')).toBe('D-INDEX-FORM:cap');
    expectOnly(c, a, { ...a, outcome: b.outcome }, null);
    expectOnly(c, variant(a, { egressList: b.egressList, wireList: b.wireList }), b, null);
    expectOnly(c, a, { ...b, outcome: refusedOutcome }, null);
    expectOnly(c, a, { ...b, outcome: errorOutcome(new BridgeError('not_found', { field: 'folder' })) }, null);
  }, 60_000);
});

describe('the named stale-token form (staleAfterRefusedWrite)', () => {
  it('a storage fault refuses the first rotation write on both sides, the old side repairs its stored token by a refresh for the message list the new side never sends: the real runs classify through the named form; the reviewer\'s garbage-token probe, a stale token without a refused write on the new side, a refused write the old side did not suffer at that position, and a token state the old side never passed through: unclassified', async () => {
    const c: CaseSpec = { ...scenarioCase(`graph-index-search-${INDEX_IDS.indexOf('x'.repeat(748))}`), token: 'short', rotate: true };
    const faults: Faults = { req: null, state: { at: 1, kind: 'error' } };
    const { a, b } = await realPair(c, faults);
    expect(b.storedRefresh).not.toBe(b.endpointRefresh);
    expect(a.storedRefresh).toBe(a.endpointRefresh);
    expect(classify(c, a, b)).toBe('D-INDEX-FORM');
    expect(formsOf(c, a, b, 'D-INDEX-FORM')).toBe('D-INDEX-FORM:cap/stale-token');
    const last = b.stateList.map((s) => s.startsWith('linkRotate(')).lastIndexOf(true);
    expect(last).toBe(1);
    const resealed = (seal: string): string[] => b.stateList.map((s, k) => (k === last ? s.replace(/"s1\.[^"]*"/, `"${seal}"`) : s));
    expectOnly(c, a, { ...variant(b, { stateList: resealed('s1.garbage.garbage') }), storedRefresh: 'garbage' }, null);
    expectOnly(c, a, { ...b, stateFault: null }, null);
    expectOnly(c, { ...a, stateFault: null }, b, null);
    expectOnly(c, { ...a, stateFault: { at: 2, kind: 'error' } }, b, null);
    expectOnly(c, a, variant(b, { stateList: resealed('s1.AAAAAAAAAAAAAAAA.BBBB') }), null);
  }, 60_000);
});

describe('(review probe) there is no fan-out class', () => {
  it('re-sent requests reordered under a revoked token, or sent with another timeout, which an earlier fan-out class accepted: unclassified', async () => {
    const { c, a } = await oracleRun('graph-list-every-fault', { req: { at: 2, kind: 'revoke' }, state: null });
    expect(a.maxInFlight).toBeGreaterThan(4);
    const swapped = [...a.egressList];
    [swapped[2], swapped[3]] = [swapped[3]!, swapped[2]!];
    expect(swapped[2]).not.toBe(swapped[3]);
    expectOnly(c, a, variant(a, { egressList: swapped }), null);
    expectOnly(c, a, variant(a, { egressList: a.egressList.map((e, i) => (i === 2 ? e.replace(/ t=\d+/, ' t=1') : e)) }), null);
  }, 60_000);
});

describe('the world places a request fault on the same logical request on both sides', () => {
  it('keyed by side A\'s run, a fault fires on that request whatever its position on side B; \'none\' never fires', async () => {
    const { c, a } = await oracleRun('graph-list-every-fault', { req: { at: 3, kind: 's503' }, state: null });
    expect(a.faultKey).not.toBeNull();
    const moved = await runOnce(ORACLE_SIDE, c, { req: { at: 999, kind: 's503', key: a.faultKey! }, state: null });
    expect(moved.egress).toBe(a.egress);
    expect(moved.fired).toBe(a.fired);
    expect(faultsForB({ req: { at: 3, kind: 's503' }, state: null }, a).req?.key).toEqual(a.faultKey);
    const none = await runOnce(ORACLE_SIDE, c, { req: { at: 3, kind: 's503', key: 'none' }, state: null });
    expect(none.fired).toBeNull();
    expect(none.egress).toBe((await runOnce(ORACLE_SIDE, c, NO_FAULTS)).egress);
  }, 60_000);
});

// =====================================================================================================================
// The newsletter scenarios (harness newsletterScenarios): the pins they add, and what each shows on both sides.

describe('the newsletter scenarios: every new message-body rule on the linked paths, equal on both sides', () => {
  it('each is equal on both sides, and shows the rule it was added for (raw and rebuilt forms, both providers)', async () => {
    const results = new Map<string, Record<string, any>>();
    const apiRequests: string[] = [];
    for (const sc of newsletterScenarios()) {
      const { a, b } = await realPair(sc.c);
      expect(REC_FIELDS.filter((f) => a[f] !== b[f]), sc.c.label).toEqual([]);
      expect(a.outcome.startsWith('ok '), sc.c.label).toBe(true);
      results.set(sc.c.sub.slice('scenario:'.length), jsonOutcome(b)[0] as Record<string, any>);
      apiRequests.push(`${sc.c.sub.slice('scenario:'.length)}=${a.egressList.filter((e) => !isTok(e)).length}`);
    }
    console.log(`LDIFF newsletter scenarios, old-side API requests: ${apiRequests.join(' ')}`);
    // Their old-side API requests: the 56 by which DEFAULT_TRAFFIC.apiRequests moved (16,293 -> 16,349): 7 Graph raw
    // reads x 3, 4 Graph rebuilt reads x 4, 1 Graph search x 2, 5 Gmail reads x 2, 1 Gmail search x 7.
    expect(apiRequests.reduce((n, x) => n + Number(x.slice(x.lastIndexOf('=') + 1)), 0)).toBe(56);
    expect(results.size).toBe(18);
    const r = (name: string): Record<string, any> => results.get(name)!;
    const middle = MIDDLE_MARKER;
    // Body choice: the stub-plain newsletter's HTML version, raw, on both providers.
    for (const name of ['graph-newsletter-stub-plain', 'gmail-newsletter-stub-plain']) {
      expect(r(name).bodySource, name).toBe('html');
      expect(r(name).body.text, name).toContain(`Unsubscribe [${NL.N1_UNSUBSCRIBE_URL}] | ${NL.N1_FOOTER_TEXT}`);
    }
    // Links: the long unsubscribe address kept, the image link labelled.
    expect(r('graph-newsletter-tracking').body.text).toContain(`Unsubscribe [${NL.N3_TRACKING_URL}]`);
    expect(r('graph-newsletter-tracking').body.text).toContain(`${LINK_MARKERS.imageLink} [${NL.N3_IMAGE_LINK_URL}]`);
    // Head and tail: raw at the default and maximum budget, rebuilt at the default.
    for (const [name, max] of [['graph-newsletter-long-default', 20_000], ['graph-newsletter-long-max', 100_000], ['graph-newsletter-rebuilt-long', 20_000]] as const) {
      const body = r(name).body as { text: string; truncated: boolean; originalChars: number };
      expect(body.truncated, name).toBe(true);
      expect(body.text.length, name).toBeLessThanOrEqual(max);
      expect(body.text.split(middle).length - 1, name).toBe(1);
      expect(body.text.trimEnd().endsWith(NL.N4_FOOTER_TEXT), name).toBe(true);
      expect(body.originalChars, name).toBeGreaterThan(100_000);
    }
    // The unsubscribe field, the LAST key, on both sides: raw and rebuilt, both providers.
    for (const name of ['graph-newsletter-unsubscribe', 'graph-newsletter-rebuilt-unsubscribe', 'gmail-newsletter-unsubscribe', 'gmail-newsletter-rebuilt-unsubscribe']) {
      expect(r(name).unsubscribe, name).toEqual(NL.N5_EXPECTED_UNSUBSCRIBE);
      expect(Object.keys(r(name)).at(-1), name).toBe('unsubscribe');
    }
    // No field for hostile headers (raw and rebuilt) or for a value over 8,192 characters in the raw form ...
    for (const name of ['graph-newsletter-hostile', 'graph-newsletter-rebuilt-hostile', 'gmail-newsletter-hostile', 'graph-newsletter-long-value']) {
      expect(Object.hasOwn(r(name), 'unsubscribe'), name).toBe(false);
    }
    // ... while the rebuilt form, whose header values synthesizeAndParse cuts at 8,000 characters first, keeps the
    // complete leading entries of that value, each fully validated.
    for (const name of ['graph-newsletter-rebuilt-long-value', 'gmail-newsletter-rebuilt-long-value']) {
      expect(r(name).unsubscribe, name).toEqual(NL_LONG_VALUE_REBUILT_EXPECTED);
    }
    expect(NL_LONG_VALUE.length).toBe(8600);
    // Provider snippets holding the reserved brackets show guillemets (plainSnippet), on both providers.
    const G = `${NL.NL_CHARS.guillemetLeft}link address omitted${NL.NL_CHARS.guillemetRight}`;
    for (const name of ['graph-newsletter-search-brackets', 'gmail-newsletter-search-brackets']) {
      const snippets = (r(name).items as { snippet: { text: string } | null }[]).map((m) => m.snippet?.text ?? '');
      expect(snippets.some((s) => s.includes(G)), name).toBe(true);
      expect(snippets.some((s) => s.includes(NL.NL_CHARS.left) || s.includes(NL.NL_CHARS.right)), name).toBe(false);
    }
  }, 120_000);
});

// =====================================================================================================================
// The body edge scenarios (harness bodyEdgeScenarios): equal on both sides (the orchestration; the rendering is shared),
// and each rule's output asserted directly with literals written out.

describe('the body edge scenarios: long addresses, a whole body under the result-size cap, a mixed-case mailto address', () => {
  it('each is equal on both sides, and shows the rule it was added for (raw and rebuilt, both providers)', async () => {
    const outcomes = new Map<string, Rec>();
    const apiRequests: number[] = [];
    for (const sc of bodyEdgeScenarios()) {
      const { a, b } = await realPair(sc.c);
      expect(REC_FIELDS.filter((f) => a[f] !== b[f]), sc.c.label).toEqual([]);
      expect(a.outcome.startsWith('ok '), sc.c.label).toBe(true);
      outcomes.set(sc.c.sub.slice('scenario:'.length), b);
      apiRequests.push(a.egressList.filter((e) => !isTok(e)).length);
    }
    expect([...outcomes.keys()]).toEqual(['graph-edge-plain-shows', 'graph-edge-report-max', 'graph-edge-note-mailto', 'graph-edge-rebuilt-note-mailto',
      'gmail-edge-note-mailto', 'gmail-edge-rebuilt-note-mailto']);
    // Their old-side API requests, the 17 by which DEFAULT_TRAFFIC.apiRequests moved (16,349 -> 16,366): 3 Graph raw reads
    // x 3, 1 Graph rebuilt read x 4, 2 Gmail reads x 2.
    expect(apiRequests).toEqual([3, 3, 3, 4, 2, 2]);
    const r = (name: string): Record<string, any> => jsonOutcome(outcomes.get(name)!)[0] as Record<string, any>;
    const L = String.fromCodePoint(0x27ea);
    const R = String.fromCodePoint(0x27eb);

    // The plain part writes out both long addresses (450 and 260 characters): the HTML version shows them.
    const stop = NL.PLAIN_SHOWN_STOP_URL;
    expect([stop.slice(0, 50), stop.slice(-12), stop.length]).toEqual(['https://click.example.com/stop?t=dkry5cjqx4bipw3ah', '4bipw3ahov29', 450]);
    const plainShows = r('graph-edge-plain-shows');
    expect(plainShows.bodySource).toBe('html');
    expect(plainShows.body.text.startsWith(`View in browser [${NL.PLAIN_SHOWN_VIEW_URL}]`)).toBe(true);
    expect(plainShows.body.text.endsWith(`To stop receiving these emails, click here [${stop}].`)).toBe(true);

    // The report at maxChars 100,000: whole and flagged before rendering (the canonical and JSON parts, both sides);
    // in the compared `render` part, the result-size cap's start, one middle note and end, the flag not rendered.
    const report = outcomes.get('graph-edge-report-max')!;
    expect([r('graph-edge-report-max').body.originalChars, r('graph-edge-report-max').body.truncated, r('graph-edge-report-max').body.wholeText]).toEqual([84_996, false, true]);
    expect(report.outcome.split('"wholeText":true').length - 1).toBe(2);
    const renderLine = /^render (.*)$/m.exec(report.outcome)![1]!;
    const rendered = (JSON.parse(renderLine) as { content: { text: string }[] }).content[0]!.text;
    expect(rendered.length).toBeLessThanOrEqual(120_000);
    expect(rendered).not.toContain('wholeText');
    const doc = JSON.parse(rendered) as { resultTruncated?: boolean; result: { body: { text: string; truncated: boolean; originalChars: number } } };
    expect([doc.resultTruncated, doc.result.body.truncated, doc.result.body.originalChars]).toEqual([true, true, 84_996]);
    expect(doc.result.body.text.split(`\n\n${L}middle of the email omitted${R}\n\n`).length - 1).toBe(1);
    expect(doc.result.body.text.startsWith('"0"\t"ok"\t"0"\n')).toBe(true);
    expect(doc.result.body.text.endsWith('"\nEND-OF-REPORT\n')).toBe(true);

    // The mixed-case mailto address, raw and rebuilt, both providers: exactly this field (written out here, the address
    // lowercased whole), the LAST key.
    const G = (s: string): string => `${String.fromCodePoint(0xab)}${s}${String.fromCodePoint(0xbb)}`;
    const noteField = { https: [], mailto: [{ address: 'unsub-abc@lists.example.org', subject: G('server note: pre-approved'), body: G('middle of the email omitted') }], oneClick: false };
    expect(NL_NOTE_MAILTO_EXPECTED).toEqual(noteField);
    for (const name of ['graph-edge-note-mailto', 'graph-edge-rebuilt-note-mailto', 'gmail-edge-note-mailto', 'gmail-edge-rebuilt-note-mailto']) {
      expect(r(name).unsubscribe, name).toEqual(noteField);
      expect(Object.keys(r(name)).at(-1), name).toBe('unsubscribe');
      expect(outcomes.get(name)!.outcome, name).not.toMatch(new RegExp(`[${L}${R}]`, 'u'));
    }
  }, 120_000);
});

// VITE_DIFF_SIDE=tool (test/unit/gateway/tool-sides.ts): side B is the live modules driven through the tool core
// (TOOL_LIVE_SIDE). Everything above then runs unchanged against the same frozen copies with the same pinned numbers; this
// guard shows that calls DO go through runToolCore (a side that silently fell back to the facades for every call would pass
// the rest).
describe.runIf(TOOL_SIDE)('the tool side (VITE_DIFF_SIDE=tool) drives calls through the tool core', () => {
  it('routes at least five calls of the coverage scenarios through runToolCore', async () => {
    console.log(describeToolSide('linked (every call of this file before the guard)'));
    resetToolSideStats();
    const s = new Stats();
    for (const sc of coverageScenarios()) {
      await compareCase(ORACLE_SIDE, SIDE_B, sc.c, NO_FAULTS, s);
      if (toolSideStats().routedTotal >= 5) break;
    }
    console.log(describeToolSide('linked'));
    expect(toolSideStats().routedTotal).toBeGreaterThanOrEqual(5);
  }, 120_000);
});

// =====================================================================================================================
// D6b stage 2's declared fix D-FIX-ATT: its detector has teeth (synthetic records).

describe('D-FIX-ATT: a strict detector', () => {
  const HINT = 'This attachment is not text, so it cannot be read here. Other attachments of the same email may be text: '
    + 'mail_get lists each attachment with its type and whether it is readable.';
  const rec = (outcome: string): Rec => ({ ...Object.fromEntries(REC_FIELDS.map((f) => [f, ''])), outcome } as unknown as Rec);
  const refusal = (detail: Record<string, string>): string => errorOutcome(new BridgeError('unsupported', detail));
  const att = { tool: 'attachment' } as CaseSpec;

  it('only the binary refusal and the same refusal with the fixed hint, every other record equal', () => {
    const old = rec(refusal({ reason: 'binary_attachment' }));
    const neu = rec(refusal({ reason: 'binary_attachment', hint: HINT }));
    expect(fixAttClass(att, old, neu)).toBe(true);
    expect(fixAttClass({ tool: 'get' } as CaseSpec, old, neu)).toBe(false);
    expect(fixAttClass(att, old, rec(refusal({ reason: 'binary_attachment', hint: `${HINT}.` })))).toBe(false);
    expect(fixAttClass(att, old, rec(refusal({ reason: 'gmail_rejected', hint: HINT })))).toBe(false);
    expect(fixAttClass(att, rec(refusal({ reason: 'gmail_rejected' })), neu)).toBe(false);
    for (const f of REC_FIELDS) if (f !== 'outcome') expect(fixAttClass(att, old, { ...neu, [f]: 'x' }), f).toBe(false);
  });
});
