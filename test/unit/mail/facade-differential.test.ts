// The permanent randomized differential of the mail service facade (src/mail/service.ts) against the frozen oracle
// (test/oracle/mail-service-head.ts: src/mail/service.ts at 20dd784, the last version before it became a facade over the
// call context, the mail category operations and the IMAP connector). test/unit/mail/differential-harness.ts says what
// one comparison drives and compares: the oracle and the facade run over identical IMAP, SMTP and state worlds, with the
// same clock, randomness, config and faults, and every state call, wire byte, result or error, log line, after-state and
// random draw is compared exactly, with ONE declared projection: mail_get's `unsubscribe` field (the List-Unsubscribe
// addresses), which the frozen oracle cannot produce because it builds its message result itself. On the facade side only
// it is checked (the last key; exactly what the real validator gives for the world message's headers) and removed; every
// other difference stays a difference (the harness header gives the rule; the last tests below are its teeth).
//
// What this comparison cannot see: the frozen oracle imports the shared rendering modules (the MIME parser, the HTML-to-
// text conversion, and through them the link, body-choice and head-and-tail rules) from the tree, so it compares the old
// ORCHESTRATION over the CURRENT rendering, not the rendering of commit 20dd784. The newsletter scenarios make each new
// rule occur on both sides; the test 'the newsletter scenarios' asserts what each shows, and the test 'the body edge
// scenarios' does the same for the later rules (long addresses the plain part writes out, a whole body and the
// result-size cap, plain-mode snippets, the mailto validator, a one-row footer). Equality there proves the orchestration only (both sides
// share the rendering); every rule's output is asserted directly, with literals written out. The comparison sees the
// service result BEFORE rendering: the never-rendered `wholeText` flag is compared as an own key on both sides, and what
// the result-size cap does to the body is shown by rendering the facade's result in that test.
//
// Budgets. Fault variants are placed on the ORACLE's run, so a budget's size and coverage depend on the seeds, the
// generator and the oracle (including the modules it shares with the facade, such as the IMAP client), not on the
// facade's own code.
//  - DEFAULT (part of the normal unit suite): the first DEFAULT_CASES random cases of chunk 0 of the first DEFAULT_SEEDS
//    seeds with their fault variants, plus the coverage scenarios (harness coverageScenarios). Its size, per tool, and the
//    coverage minimums it asserts are written below.
//      node_modules/.bin/vitest run test/unit/mail/facade-differential.test.ts
//  - FULL (opt-in, about a quarter of an hour): 6 seeds x 10 chunks x 160 random cases with their fault variants, 73,278
//    comparisons, the run that validated the facade when it was written (random cases only: the scenarios, the newsletter
//    ones included, run in DEFAULT alone, so adding them moved no FULL pin; no random message carries a List-Unsubscribe
//    header, so the declared projection applies to 0 FULL comparisons, pinned per seed). Its totals are pinned (73,278 comparisons, 2,429
//    of them under a corrupted cache; the per-tool counts; 253 corrupted-cache divergences, classified one by one as
//    A 227, B 20, C 6, where that run's grouped tally reported A 192, B 57, C 4): a change to a module the oracle shares
//    with the facade that changes the oracle's commands or state calls moves them, and they must then be re-derived and
//    the change explained.
//      VITE_MAIL_DIFF_BUDGET=full node_modules/.bin/vitest run --no-fsModuleCache test/unit/mail/facade-differential.test.ts
//    The variable is read through import.meta.env, which vitest inlines when it transforms this file, and vitest caches
//    transformed files (node_modules/.vitest-cache). --no-fsModuleCache is therefore REQUIRED with the variable: without
//    it the variable is ignored when this file's transform is cached, and when it is not, 'full' is cached into the
//    transform and later plain runs run the FULL budget until this file changes.
//    Memory: the test isolate grows steadily during a run (measured: about 37 KB per comparison, 0.4 to 0.8 GB over one
//    seed, 3.3 GB after five), so the six seeds in one process need about 3.5 GB to themselves; with less, the machine
//    thrashes instead of failing. Each seed asserts its own pinned counts, so on a smaller machine run them one process
//    at a time (the totals test, which needs all six in one process, is left out by the -t filter):
//      for n in 1 2 3 4 5 6; do VITE_MAIL_DIFF_BUDGET=full node_modules/.bin/vitest run --no-fsModuleCache \
//        -t "seed $n of 6" test/unit/mail/facade-differential.test.ts || break; done
// After changing a mail operation (src/categories/mail/), the call context (src/gateway/call-context.ts), the connector
// (src/connectors/imap/, src/connectors/icloud-mail/) or the facade: run DEFAULT while working and FULL before handing off.
//
// Expected divergences: none in any state deployed code can reach. The only divergences occur under a deliberately
// corrupted folder cache (classes A, B and C, harness `classify`), and the last test of this file pins exactly those, with
// their counts. No deployed code can write such a cache: the one writer of `mail:folders` (writeFolderCache in
// src/gateway/sessions/imap.ts) stores what the IMAP client's list() returned, and list() decodes every name with
// decodeMailboxName (src/protocols/imap/client.ts: INBOX in any spelling becomes INBOX; a name that does not survive the
// modified UTF-7 round trip, such as one holding a lone surrogate, is dropped; names over 525 UTF-8 bytes are dropped) and
// drops duplicates. A divergence anywhere else, or a fourth kind of divergence under a corrupted cache, fails this file.
import { describe, expect, it } from 'vitest';
import { MIDDLE_MARKER } from '../../../src/core/body-text';
import { encodeM365MessageId, encodeMessageId } from '../../../src/core/ids';
import { decodeGlobalIdOf, encodeGlobalId } from '../../../src/gateway/ids';
import { canonicalMailbox } from '../../../src/protocols/imap/local-id';
import { b64url, folderIdOfName, liftId, lowerId, nameOfFolderId } from '../gateway/projection-sides';
import { LINK_MARKERS } from '../../../src/core/link-render';
import type { MailService } from '../../../src/core/services';
import { renderSuccess } from '../../../src/mcp/render';
import * as NL from '../../fixtures/mail/mime/newsletters';
import { describeToolSide, resetToolSideStats, TOOL_SIDE, toolSideStats } from '../gateway/tool-sides';
import { BridgeError, toToolError } from '../../../src/core/errors';
import { canon, DECLARED_VARIANTS, fixAttClass, genCase, rng, scopeItems, scopesClass } from './differential-harness';
import {
  bodyEdgeScenarios, EDGE_UIDS, NL_NOTE_MAILTO_EXPECTED, compareCase, coverageScenarios, corruptedCacheScenarios, describeStats, FULL_CASES_PER_CHUNK, FULL_CHUNKS_PER_SEED, IMAP_FAULTS,
  newsletterScenarios, NEW_RESULT_FIELDS, NL_MAILTO_ONLY_EXPECTED, NL_UIDS, NO_FAULTS, projectNewField, REC_FIELDS, runCorruptedRandom,
  runOnce, runRandomChunk, runScenario, SEEDS, SMTP_FAULTS, STATE_FAULTS, Stats, TOOLS, type CaseSpec, type Rec,
} from './differential-harness';

const BUDGET: 'default' | 'full' = (import.meta as { env?: Record<string, string | undefined> }).env?.VITE_MAIL_DIFF_BUDGET === 'full' ? 'full' : 'default';

/**
 * DEFAULT: the first DEFAULT_CASES random cases of chunk 0 of each of the first DEFAULT_SEEDS seeds, then the coverage
 * scenarios. Now 2,059 comparisons; 2,053 (list 665, update 728, send 428, draft 77, search 47, get 55, attachment 53), about
 * 20 s: 1,996 before the success scenarios (harness successScenarios) were added, which add 44 fault-free comparisons,
 * and 2,040 before the 13 newsletter scenarios (harness newsletterScenarios: 9 reads, 1 search, 3 drafts, each one
 * fault-free comparison drawing from no random stream) moved get 46 -> 55, search 46 -> 47 and draft 74 -> 77. Nothing
 * else moved: no random case changed, and the coverage minimums below are unchanged. Exactly 2 comparisons use the
 * declared projection (the two newsletter reads whose headers carry usable addresses).
 * Then the 6 body edge scenarios (harness bodyEdgeScenarios: 4 reads, 1 search, 1 draft, each one fault-free comparison
 * drawing from no random stream) moved the total 2,053 -> 2,059, get 55 -> 59, search 47 -> 48 and draft 77 -> 78, and
 * the declared projection 2 -> 3 (their mailto read carries a usable header). Nothing else moved. DEFAULT_PIN asserts
 * the total and the per-tool counts.
 */
const DEFAULT_SEEDS = 3;
const DEFAULT_CASES = 40;
const DEFAULT_PIN = { comparisons: 2_059, perTool: { list: 665, update: 728, send: 428, draft: 78, search: 48, get: 59, attachment: 53 } };

/** The FULL budget per seed (a seed can run in a process of its own): its comparisons, those under a corrupted cache, and
 *  its corrupted-cache divergences by class. They add up to the totals the last FULL test pins. */
const FULL_PER_SEED: readonly { readonly comparisons: number; readonly corrupted: number; readonly classes: Record<string, number> }[] = [
  { comparisons: 12_104, corrupted: 374, classes: { A: 3, B: 7, C: 4 } },
  { comparisons: 12_338, corrupted: 403, classes: { A: 57 } },
  { comparisons: 12_791, corrupted: 347, classes: { A: 10, C: 2 } },
  { comparisons: 11_866, corrupted: 434, classes: { A: 60 } },
  { comparisons: 12_231, corrupted: 384, classes: { A: 25, B: 13 } },
  { comparisons: 11_948, corrupted: 487, classes: { A: 72 } },
];

/**
 * D6b stage 2, BOTH sides: the declared fixes at the FULL budget per seed (harness stage2Verdict; keys 'class/shape:tool/sub'),
 * pinned exactly; the DEFAULT budget reaches none, and no seed has an unclassified comparison. The comparisons are unchanged.
 *  - D-FIX-ATT (seeds 5 and 6: 4 and 9): mail_get_attachment's binary-attachment refusal gained a fixed hint; the old outcome is
 *    exactly unsupported{binary_attachment} and the new one exactly that plus the hint, every other record equal.
 *  - D-SCOPES: per-scope daily caps. The worlds with a declared tag cap AND an environment cap on the same action (`tagcaps` with
 *    LIMIT_*_PER_DAY): the old code charged one key with the smaller cap, the new code one consumeQuotas over the tag's key then the
 *    account's own. `per-scope` (outcome equal; seed 1: update/flags 4 and update/trash 12 on mail-updates, seed 4: drafts 4 and
 *    draft/tampered 3 and update/flags 1, seed 5: update/move 3, seed 6: send 4 on drafts),
 *    `refusal-limit` (both refuse, `limit` is the cap of the first item the replay refuses: seed 4, update/flags 2) and
 *    `old-refused-new-allowed` (the tag's count starts at zero while the account's is used: the old side refuses at the smaller
 *    cap, the new side goes on and refuses at the NEXT charge, the trash cap: seed 5, update/trash 3). Seeds 2 and 3 have none.
 */
const FULL_DECLARED_PER_SEED: readonly Readonly<Record<string, number>>[] = [
  { 'D-SCOPES/mail-updates:per-scope:update/flags': 4, 'D-SCOPES/mail-updates:per-scope:update/trash': 12 },
  {},
  {},
  { 'D-SCOPES/drafts:per-scope:draft': 4, 'D-SCOPES/drafts:per-scope:draft/tampered': 3, 'D-SCOPES/mail-updates:per-scope:update/flags': 1,
    'D-SCOPES/mail-updates:refusal-limit:update/flags': 2 },
  { 'D-FIX-ATT/attachment:hint:attachment': 4, 'D-SCOPES/mail-updates:old-refused-new-allowed:update/trash': 3,
    'D-SCOPES/mail-updates:per-scope:update/move': 3 },
  { 'D-FIX-ATT/attachment:hint:attachment': 9, 'D-SCOPES/drafts:per-scope:send': 4 },
];

/**
 * D6b stage 2, the TOOL side at the FULL budget, seed 1 (measured, one process; 12,104 comparisons, reachable 0, unclassified 0).
 * Against the facade side: the corrupted-cache class C 4 -> 0 (the move into INBOX is D-FRESH, as in the DEFAULT budget), and the
 * tool side's classes by 'class:tool/sub' (harness stage2Verdict; the declared fixes above are the same as the facade side's):
 *  - D-FRESH 771 (update/move: the destination is resolved against a fresh listing; each checked against its control run).
 *  - D-SCHEMA 55 and D-SCHEMA(unlisted) 4: inputs the tool schema refuses (bad ids, unknown keys, out-of-range values), refused
 *    invalid_input with no effect, and the same where a broken declared configuration lists no tool (bare disabled).
 *  - D-SCHEMA(root) 1: a refusal of the input as a whole (field `arguments`: the schema's first issue has an empty path) where the old service named `ids` first.
 *  - D-SCHEMA(order) 4 (draft 1, send 1, update/move 1, update/remove 1): a write on a binding that is read-only or has the op
 *    off, with an input the old service refused: the core answers disabled{read_only|op_disabled} (W3) before reading the input.
 *  - D-UNLISTED 4 (update/move 1, update/trash 2, send/tampered 1): a broken declared configuration (no binding visible): the core
 *    answers bare `disabled` with no effect where the old service refused its input, failed on the policy, or served.
 */
const TOOL_FULL_SEED1 = {
  main: { comparisons: 12_104, corrupted: 374, classes: { A: 3, B: 7 } as Record<string, number> },
  stage2: {
    'D-FRESH:update/move': 127, 'D-FRESH:update/move@move': 604, 'D-FRESH:update/move@tampered': 40,
    'D-SCHEMA(order):draft': 1, 'D-SCHEMA(order):send': 1, 'D-SCHEMA(order):update/move': 1, 'D-SCHEMA(order):update/remove': 1,
    'D-SCHEMA(root):update/invalid': 1,
    'D-SCHEMA(unlisted):search/cursor-nonstring': 1, 'D-SCHEMA(unlisted):send': 1, 'D-SCHEMA(unlisted):update/flags': 1, 'D-SCHEMA(unlisted):update/move': 1,
    'D-SCHEMA:draft': 6, 'D-SCHEMA:draft/tampered': 1, 'D-SCHEMA:get': 6, 'D-SCHEMA:get/tampered': 1, 'D-SCHEMA:search/plain': 5,
    'D-SCHEMA:send': 8, 'D-SCHEMA:send/tampered': 2, 'D-SCHEMA:update/flags': 4, 'D-SCHEMA:update/invalid': 6, 'D-SCHEMA:update/move': 6,
    'D-SCHEMA:update/remove': 7, 'D-SCHEMA:update/remove@tampered': 1, 'D-SCHEMA:update/trash': 2,
    'D-UNLISTED:send/tampered': 1, 'D-UNLISTED:update/move': 1, 'D-UNLISTED:update/trash': 2,
  } as Record<string, number>,
};

/** The corrupted-cache test: its scenarios, then CORRUPTED_CASES random corrupted-cache cases from CORRUPTED_SEED. */
const CORRUPTED_SEED = 0xc0bb1ed5;
const CORRUPTED_CASES = 40;

const REMOVALS = ['archived', 'trashed', 'draft_trashed', 'already_in_trash', 'already_archived'] as const;
const DRAFT_REASONS = ['not_allowlisted', 'allowlist_invalid', 'draft_only', 'daily_send_cap'] as const;

/**
 * SUCCESSES: comparisons in which the ORACLE's outcome was a success (harness successKeys): per tool `ok:<tool>`; an update
 * only when every id succeeded, also per action (`ok:update:flags|move|trash|remove`); a send per answer (`ok:send:sent`,
 * `ok:send:draft:<reason>`). The minimums on calls alone (`tool:*`) would hold while the generators thinned the success
 * paths to nothing; these do not.
 */
const SUCCESS_KEYS = [
  'ok:list', 'ok:search', 'ok:get', 'ok:attachment', 'ok:draft',
  'ok:update', 'ok:update:flags', 'ok:update:move', 'ok:update:trash', 'ok:update:remove',
  'ok:send', 'ok:send:sent', ...DRAFT_REASONS.map((r) => `ok:send:draft:${r}`),
] as const;

/** The FULL budget's success minimums PER SEED: about three quarters of the smallest seed's value (measured, seeds 1-6, in
 *  the comment). allowlist_invalid (6, 0, 0, 5, 8, 6) and draft_only (3, 0, 3, 6, 0, 0) are absent from some seeds, so they
 *  have no per-seed minimum: the totals below and the DEFAULT budget's scenarios pin them. */
const FULL_MIN_SUCCESS_PER_SEED: Readonly<Record<string, number>> = {
  'ok:list': 1246,           // 1705 1914 2205 1662 1911 1768
  'ok:search': 208,          // 329 278 319 321 391 307
  'ok:get': 229,             // 421 345 392 416 339 306
  'ok:attachment': 22,       // 55 30 64 65 89 44
  'ok:draft': 87,            // 166 116 146 165 139 123
  'ok:update': 568,          // 853 1017 881 758 853 942
  'ok:update:flags': 33,     // 44 68 46 53 68 80
  'ok:update:move': 162,     // 237 295 284 232 216 254
  'ok:update:trash': 79,     // 106 121 155 117 106 123
  'ok:update:remove': 267,   // 466 533 396 356 463 485
  'ok:send': 818,            // 1196 1178 1208 1091 1127 1190
  'ok:send:sent': 480,       // 693 783 736 641 673 782
  'ok:send:draft:not_allowlisted': 252,   // 425 337 415 362 368 354
  'ok:send:draft:daily_send_cap': 36,     // 69 58 54 77 78 48
};
/** The FULL budget's success minimums over all six seeds (the totals test): about three quarters of the measured sum. */
const FULL_MIN_SUCCESS_TOTAL: Readonly<Record<string, number>> = {
  'ok:list': 8373,           // 11,165
  'ok:search': 1458,         // 1,945
  'ok:get': 1664,            // 2,219
  'ok:attachment': 260,      // 347
  'ok:draft': 641,           // 855
  'ok:update': 3978,         // 5,304
  'ok:update:flags': 269,    // 359
  'ok:update:move': 1138,    // 1,518
  'ok:update:trash': 546,    // 728
  'ok:update:remove': 2024,  // 2,699
  'ok:send': 5242,           // 6,990
  'ok:send:sent': 3231,      // 4,308
  'ok:send:draft:not_allowlisted': 1695,  // 2,261
  'ok:send:draft:allowlist_invalid': 18,  // 25
  'ok:send:draft:draft_only': 9,          // 12
  'ok:send:draft:daily_send_cap': 288,    // 384
};

/** What the DEFAULT budget covered, by name: comparisons per tool, the oracle's outcomes and log events that mark each
 *  path the minimums below require, and the faults that fired. */
function coverage(s: Stats): Record<string, number> {
  const out = (prefix: string): number => s.count(s.outcomes, prefix);
  const exact = (key: string): number => s.outcomes.get(key) ?? 0;
  const log = (key: string): number => s.logEvents.get(key) ?? 0;
  /** Update outcomes whose `remove` labels include `label` (such a class ends ':label+label...'). */
  const removal = (label: string): number => {
    let n = 0;
    for (const [k, v] of s.outcomes) if (k.startsWith('update:ok:') && k.slice(k.lastIndexOf(':') + 1).split('+').includes(label)) n += v;
    return n;
  };
  const c: Record<string, number> = { comparisons: s.comparisons };
  for (const t of TOOLS) c[`tool:${t}`] = s.perTool.get(t) ?? 0;
  for (const l of REMOVALS) c[`remove:${l}`] = removal(l);
  c['update:folder_role_missing'] = exact('update:unsupported{folder_role_missing}');
  c.read_retry = log('warn:upstream:retry_session');
  for (const r of DRAFT_REASONS) c[`send_to_draft:${r}`] = out(`send:ok:draft:${r}:`);
  c['sent_copy:saved'] = exact('send:ok:sent:copy=true');
  c['sent_copy:not_saved'] = exact('send:ok:sent:copy=false');
  c['sent_copy:claimed'] = log('warn:upstream:sent_copy_claimed');
  c['sent_copy:failed'] = log('warn:upstream:sent_copy_failed');
  c['refused:protected_folder'] = exact('update:gate_refused{protected_folder}');
  c['refused:trash_cap'] = exact('update:daily_cap_reached{daily_trash_cap}');
  c['refused:updates_cap'] = exact('update:daily_cap_reached');
  c['refused:drafts_cap'] = exact('draft:daily_cap_reached');
  c['list:too_many_folders'] = exact('list:too_large{too_many_folders}');
  c['list:status_capped'] = exact('list:ok:big(capped)');
  for (const k of IMAP_FAULTS) c[`fault:imap:${k}`] = s.fired.get(`imap:${k}`) ?? 0;
  for (const k of SMTP_FAULTS) c[`fault:smtp:${k}`] = s.fired.get(`smtp:${k}`) ?? 0;
  for (const k of STATE_FAULTS) c[`fault:state:${k}`] = s.fired.get(`state:${k}`) ?? 0;
  for (const k of SUCCESS_KEYS) c[k] = s.successes.get(k) ?? 0;
  return c;
}

/**
 * The DEFAULT budget's pinned coverage minimums: about three quarters of what it measured when they were pinned (the
 * 'DIFF DEFAULT coverage' log line prints the current values), 1 where a single scenario provides the path. A change to
 * the harness or the seeds that thins the budget fails here instead of passing vacuously.
 */
const MIN_COVERAGE: Record<string, number> = {
  comparisons: 1500,
  'tool:list': 498, 'tool:search': 27, 'tool:get': 27, 'tool:attachment': 28, 'tool:update': 540, 'tool:draft': 51, 'tool:send': 321,
  'remove:archived': 13, 'remove:trashed': 180, 'remove:draft_trashed': 10, 'remove:already_in_trash': 134, 'remove:already_archived': 13,
  'update:folder_role_missing': 10,
  read_retry: 108,
  'send_to_draft:not_allowlisted': 23, 'send_to_draft:allowlist_invalid': 1, 'send_to_draft:draft_only': 1, 'send_to_draft:daily_send_cap': 6,
  'sent_copy:saved': 66, 'sent_copy:not_saved': 48, 'sent_copy:claimed': 29, 'sent_copy:failed': 18,
  'refused:protected_folder': 12, 'refused:trash_cap': 8, 'refused:updates_cap': 4, 'refused:drafts_cap': 1,
  'list:too_many_folders': 1, 'list:status_capped': 158,
  ...Object.fromEntries(IMAP_FAULTS.map((k) => [`fault:imap:${k}`, 49])),
  ...Object.fromEntries(SMTP_FAULTS.map((k) => [`fault:smtp:${k}`, 17])),
  ...Object.fromEntries(STATE_FAULTS.map((k) => [`fault:state:${k}`, 102])),
  // Successes (on the ORACLE's outcome; see SUCCESS_KEYS), measured value in the comment. The success scenarios supply 15
  // of the 16 successful attachment reads, 9 of 26 reads, 8 of 22 searches, 6 of 19 drafts and 6 of 13 flag updates.
  'ok:list': 434,            // 579
  'ok:search': 16,           // 22
  'ok:get': 19,              // 26
  'ok:attachment': 12,       // 16
  'ok:draft': 14,            // 19
  'ok:update': 170,          // 227
  'ok:update:flags': 9,      // 13
  'ok:update:move': 52,      // 70
  'ok:update:trash': 12,     // 17
  'ok:update:remove': 95,    // 127
  'ok:send': 146,            // 195
  'ok:send:sent': 114,       // 153
  'ok:send:draft:not_allowlisted': 23,    // 31
  'ok:send:draft:allowlist_invalid': 1,   // 1 (scenario send-allowlist-invalid)
  'ok:send:draft:draft_only': 1,          // 1 (scenario send-draft-only)
  'ok:send:draft:daily_send_cap': 6,      // 9
};

/**
 * D6b stage 2, the TOOL side (VITE_DIFF_SIDE=tool, projectToLegacy): the declared classes at the DEFAULT budget, by
 * 'class:tool/sub' (harness stage2Class). D-FRESH: every mail_update with moveTo that diverges (the fresh listing: one
 * cacheGet fewer and, with a warm cache, one LIST and cache write more), each checked against its control run. D-SCHEMA:
 * generator inputs the tool schema refuses (bad ids, unknown keys, out-of-range values), refused invalid_input with no effect;
 * D-SCHEMA(unlisted): one such input under a broken declared config, where the tool is not listed (bare disabled, step 1).
 * (The one corrupted-cache case of the DEFAULT budget is that D-SCHEMA(unlisted) draft.)
 */
const TOOL_STAGE2_PIN: Readonly<Record<string, number>> = {
  'D-FRESH:update/move': 10, 'D-FRESH:update/move@move': 56, 'D-FRESH:update/scenario:update-move': 85,
  'D-FRESH:update/scenario:update-no-move': 1, 'D-FRESH:update/scenario:update-protected': 1,
  'D-SCHEMA(unlisted):draft/tampered': 1, 'D-SCHEMA:search/cursor-inboxcase': 1, 'D-SCHEMA:update/flags': 1,
  'D-SCHEMA:update/invalid': 1, 'D-SCHEMA:update/remove': 1,
};

describe('the mail service facade against the frozen oracle: randomized differential', () => {
  it(`DEFAULT budget: ${DEFAULT_SEEDS} seeds x ${DEFAULT_CASES} random cases and the coverage scenarios, no divergence`, async () => {
    const s = new Stats();
    const t0 = Date.now();
    for (const seed of SEEDS.slice(0, DEFAULT_SEEDS)) await runRandomChunk(seed, 0, DEFAULT_CASES, s);
    for (const sc of coverageScenarios()) await runScenario(sc, s);
    const cov = coverage(s);
    console.log(`${describeStats('DEFAULT', s, Date.now() - t0)}\nDIFF DEFAULT coverage (measured/minimum): ${
      Object.entries(cov).map(([k, v]) => `${k}=${v}/${MIN_COVERAGE[k] ?? '?'}`).join(' ')}`);

    // No divergence in any reachable state; the corrupted-cache divergences of the random cases are of the known classes.
    expect(s.reachable).toEqual([]);
    expect(s.unclassified).toEqual([]);
    // D6b stage 2: the declared classes of the tool side (none on the facade side), pinned exactly (TOOL_STAGE2_PIN).
    console.log(`DIFF DEFAULT stage-2 classes: ${JSON.stringify(Object.fromEntries([...s.stage2].sort()))}`);
    expect(Object.fromEntries(s.stage2)).toEqual(TOOL_SIDE ? TOOL_STAGE2_PIN : {});
    // ... and the declared fixes (both sides: D-FIX-ATT, D-SCOPES) never apply at this budget.
    expect(Object.fromEntries(s.declared)).toEqual({});
    // The budget's size, exactly: the total and the comparisons per tool (see DEFAULT_PIN).
    expect({ comparisons: s.comparisons, perTool: Object.fromEntries(s.perTool) }).toEqual(DEFAULT_PIN);
    // The declared projection applied exactly to the three scenario reads with usable List-Unsubscribe headers (two
    // newsletter scenarios, one body edge scenario; a random case with the field would be a change to the random message
    // pool, which must not happen).
    expect(s.newFields).toBe(3);

    // The pinned coverage minimums (on the oracle's outcomes, which the facade matched): every tool, every `remove`
    // label, the read retry, every send-to-draft fallback, the Sent-copy outcomes, the protected-folder and cap
    // refusals, the listing caps, every fault kind, and the successful outcomes per tool, per update action and per
    // send answer.
    expect(Object.keys(cov).sort()).toEqual(Object.keys(MIN_COVERAGE).sort());
    for (const [k, min] of Object.entries(MIN_COVERAGE)) expect(cov[k], k).toBeGreaterThanOrEqual(min);
  }, 300_000);

  describe.runIf(BUDGET === 'full')(`FULL budget (VITE_MAIL_DIFF_BUDGET=full, --no-fsModuleCache)`, () => {
    const full = new Stats();
    let seedsRun = 0;
    for (const [i, seed] of SEEDS.entries()) {
      it(`seed ${i + 1} of ${SEEDS.length}: ${FULL_CHUNKS_PER_SEED} chunks x ${FULL_CASES_PER_CHUNK} random cases, no reachable divergence`, async () => {
        const s = new Stats();
        const t0 = Date.now();
        for (let chunk = 0; chunk < FULL_CHUNKS_PER_SEED; chunk++) await runRandomChunk(seed, chunk, FULL_CASES_PER_CHUNK, s);
        console.log(describeStats(`FULL seed ${i + 1} (0x${seed.toString(16)})`, s, Date.now() - t0));
        for (const d of [...s.reachable, ...s.unclassified].slice(0, 10)) console.log(`DIFF FULL divergence: ${d}`);
        console.log(`DIFF FULL seed ${i + 1} declared: ${JSON.stringify(Object.fromEntries([...s.declared].sort()))} stage2: ${JSON.stringify(Object.fromEntries([...s.stage2].sort()))}`);
        full.mergeFrom(s);
        seedsRun++;
        expect(s.reachable).toEqual([]);
        expect(s.unclassified).toEqual([]);
        // The tool side is pinned for seed 1 only (TOOL_FULL_SEED1); the other seeds are measured on the facade side.
        if (!TOOL_SIDE || i === 0) {
          expect({ comparisons: s.comparisons, corrupted: s.corrupted, classes: Object.fromEntries(s.classes) }).toEqual(TOOL_SIDE ? TOOL_FULL_SEED1.main : FULL_PER_SEED[i]);
          // D6b stage 2: the declared fixes (both sides) and, on the tool side, its own classes, pinned exactly.
          expect(Object.fromEntries(s.declared)).toEqual(FULL_DECLARED_PER_SEED[i]);
          expect(Object.fromEntries(s.stage2)).toEqual(TOOL_SIDE ? TOOL_FULL_SEED1.stage2 : {});
        }
        // No random message carries a List-Unsubscribe header: the declared projection never applies here.
        expect(s.newFields).toBe(0);
        // The seed's successes (on the oracle's outcomes; measured values beside FULL_MIN_SUCCESS_PER_SEED).
        for (const [k, min] of Object.entries(FULL_MIN_SUCCESS_PER_SEED)) expect(s.successes.get(k) ?? 0, k).toBeGreaterThanOrEqual(min);
      }, 3_600_000);
    }
    it('totals: the 73,278 comparisons of the run that validated the facade, and only the known corrupted-cache divergences', () => {
      console.log(describeStats('FULL', full, 0));
      // Needs every seed in this process (a seed run alone with -t "seed N of 6" leaves this test out by name).
      expect(seedsRun).toBe(SEEDS.length);
      expect(full.reachable).toEqual([]);
      expect(full.unclassified).toEqual([]);
      // The size of that run, exactly (70,849 comparisons from reachable states, 2,429 under a corrupted cache) ...
      expect(full.comparisons).toBe(73_278);
      expect(full.corrupted).toBe(2_429);
      expect(Object.fromEntries(full.perTool)).toEqual({
        list: 16_194, search: 5_212, get: 4_861, attachment: 3_497, update: 23_952, draft: 3_150, send: 16_412,
      });
      // ... and its 253 corrupted-cache divergences, each classified on its own (that run's report grouped them by tool,
      // field and fault and labelled each group by its first example: A 192, B 57, C 4).
      expect(Object.fromEntries(full.classes)).toEqual({ A: 227, B: 20, C: 6 });
      // D6b stage 2: the declared fixes over the six seeds (FULL_DECLARED_PER_SEED summed): D-FIX-ATT 13 (4 + 9), D-SCOPES 36 (16 + 10 + 6 + 4).
      expect(Object.fromEntries(full.declared)).toEqual({
        'D-FIX-ATT/attachment:hint:attachment': 13, 'D-SCOPES/drafts:per-scope:draft': 4, 'D-SCOPES/drafts:per-scope:draft/tampered': 3,
        'D-SCOPES/drafts:per-scope:send': 4, 'D-SCOPES/mail-updates:old-refused-new-allowed:update/trash': 3,
        'D-SCOPES/mail-updates:per-scope:update/flags': 5, 'D-SCOPES/mail-updates:per-scope:update/move': 3,
        'D-SCOPES/mail-updates:per-scope:update/trash': 12, 'D-SCOPES/mail-updates:refusal-limit:update/flags': 2,
      });
      // The successes over all six seeds (measured values beside FULL_MIN_SUCCESS_TOTAL).
      expect(Object.keys(FULL_MIN_SUCCESS_TOTAL).sort()).toEqual([...SUCCESS_KEYS].sort());
      for (const [k, min] of Object.entries(FULL_MIN_SUCCESS_TOTAL)) expect(full.successes.get(k) ?? 0, k).toBeGreaterThanOrEqual(min);
    });
  });

  it('corrupted folder caches (unreachable): exactly the three known divergence classes, with pinned counts', async () => {
    // A cache no deployed code can write (see the header): a lone surrogate or an over-long name (class A: the facade
    // fails closed, internal, where the oracle went on), two INBOX spellings (class B: the facade names the second INBOX),
    // a non-canonical INBOX spelling (class C: a message the call puts into INBOX, by a move or as a draft when the drafts
    // role resolves to INBOX, gets an id spelled INBOX where the oracle used the cached spelling; same wire bytes), a
    // duplicate (no divergence). Pinned exactly, by corruption and class, so that a fourth class, or a change in these, is
    // noticed.
    const t0 = Date.now();
    const scenarios = new Stats();
    for (const sc of corruptedCacheScenarios()) await runScenario(sc, scenarios);
    const t1 = Date.now();
    const random = new Stats();
    await runCorruptedRandom(CORRUPTED_SEED, CORRUPTED_CASES, random);
    console.log(`${describeStats('CORRUPTED scenarios', scenarios, t1 - t0)}\n${describeStats('CORRUPTED random', random, Date.now() - t1)}`);
    for (const s of [scenarios, random]) {
      expect(s.reachable).toEqual([]);
      expect(s.unclassified).toEqual([]);
    }
    // One scenario per form of each class (and a duplicate entry, which does not diverge) ...
    expect(scenarios.comparisons).toBe(6);
    // D6b stage 2, tool side: the move into INBOX (scenario C-move-into-inbox) resolves its destination against a fresh
    // listing, so the corrupted cache's spelling never reaches it: it is D-FRESH (checked against its control run), not C.
    console.log(`DIFF CORRUPTED stage-2 classes: scenarios ${JSON.stringify(Object.fromEntries([...scenarios.stage2].sort()))} random ${JSON.stringify(Object.fromEntries([...random.stage2].sort()))}`);
    expect(Object.fromEntries(scenarios.classes)).toEqual(TOOL_SIDE ? { A: 2, B: 1, C: 1 } : { A: 2, B: 1, C: 2 });
    expect(Object.fromEntries(scenarios.byTamper)).toEqual(TOOL_SIDE
      ? { 'surrogate->A': 1, 'long->A': 1, 'inbox-dup->B': 1, 'inbox-spelling->C': 1, 'inbox-spelling->D-FRESH': 1 }
      : { 'surrogate->A': 1, 'long->A': 1, 'inbox-dup->B': 1, 'inbox-spelling->C': 2 });
    // ... and the random corrupted-cache cases of the fixed seed, with their fault variants.
    expect(random.comparisons).toBe(227);
    expect(scenarios.newFields + random.newFields).toBe(0);
    expect(Object.fromEntries(random.classes)).toEqual({ A: 29, B: 6 });
    // Tool side: three more, each an input the tool schema refuses (D-SCHEMA; equal refusals on the facade side).
    expect(Object.fromEntries(random.byTamper)).toEqual(TOOL_SIDE
      ? { 'surrogate->A': 4, 'long->A': 25, 'inbox-dup->B': 6, 'inbox-spelling->D-SCHEMA': 1, 'long->D-SCHEMA': 1, 'surrogate->D-SCHEMA': 1 }
      : { 'surrogate->A': 4, 'long->A': 25, 'inbox-dup->B': 6 });
  }, 300_000);
});

// =====================================================================================================================
// The newsletter scenarios (harness newsletterScenarios): equal on both sides, and what each one shows.

/** The returned value of a successful record (after the declared projection on the facade side). */
const jsonOf = (r: Rec): Record<string, any> => JSON.parse(/^json (.*)$/m.exec(r.outcome)![1]!) as Record<string, any>;
const countOf = (s: string, sub: string): number => s.split(sub).length - 1;
const MIDDLE_WORDS = MIDDLE_MARKER.trim();
/** The middle marker's words as mail content shows them once neutralized (guillemets U+00AB and U+00BB). */
const NEUTRALIZED_MIDDLE = `${NL.NL_CHARS.guillemetLeft}${MIDDLE_WORDS.slice(1, -1)}${NL.NL_CHARS.guillemetRight}`;
const projected = (v: unknown): string => `projected ${JSON.stringify(v)}`;
const N5_ID = encodeMessageId('INBOX', 1001, NL_UIDS.list);

function newsletterCase(name: string): CaseSpec {
  const sc = newsletterScenarios().find((x) => x.c.sub === `scenario:newsletter-${name}`);
  if (sc === undefined) throw new Error(`no scenario ${name}`);
  return sc.c;
}

describe('the newsletter scenarios: every new message-body rule on both sides', () => {
  it('each is equal on both sides, and shows the rule it was added for', async () => {
    const runs = new Map<string, { a: Rec; b: Rec }>();
    for (const sc of newsletterScenarios()) {
      const a = await runOnce('head', sc.c, NO_FAULTS);
      const b = await runOnce('facade', sc.c, NO_FAULTS);
      expect(REC_FIELDS.filter((f) => a[f] !== b[f]), sc.c.label).toEqual([]);
      expect(a.outcome.startsWith('ok '), sc.c.label).toBe(true);
      expect(a.newField, sc.c.label).toBeNull();
      runs.set(sc.c.sub.slice('scenario:newsletter-'.length), { a, b });
    }
    expect(runs.size).toBe(13);
    const body = (name: string): { text: string; truncated: boolean; originalChars?: number } => jsonOf(runs.get(name)!.b).body as never;

    // Body choice: the stub-plain newsletter's HTML version (its footer and footer link), on both sides.
    expect(jsonOf(runs.get('get-stub-plain')!.b).bodySource).toBe('html');
    expect(body('get-stub-plain').text).toContain(`Unsubscribe [${NL.N1_UNSUBSCRIBE_URL}]`);
    expect(body('get-stub-plain').text).toContain(NL.N1_FOOTER_TEXT);
    // Links: the long unsubscribe address kept, the image link labelled; "Click here" with its long address omitted.
    expect(body('get-tracking').text).toContain(`Unsubscribe [${NL.N3_TRACKING_URL}]`);
    expect(body('get-tracking').text).toContain(`${LINK_MARKERS.imageLink} [${NL.N3_IMAGE_LINK_URL}]`);
    expect(body('get-click-here').text).toContain(`Click here ${LINK_MARKERS.addressOmitted}`);
    expect(body('get-click-here').text).not.toContain(NL.N3_TRACKING_URL);
    // Head and tail, at the default and at the maximum budget: one middle marker, the footer at the very end.
    for (const [name, max] of [['get-long-default', 20_000], ['get-long-max', 100_000]] as const) {
      const b = body(name);
      expect(b.truncated, name).toBe(true);
      expect(b.text.length, name).toBeLessThanOrEqual(max);
      expect(countOf(b.text, MIDDLE_MARKER), name).toBe(1);
      expect(b.text.startsWith('Paragraph 0001:'), name).toBe(true);
      expect(b.text.trimEnd().endsWith(NL.N4_FOOTER_TEXT), name).toBe(true);
      expect(b.originalChars, name).toBe(body('get-long-default').originalChars);
      expect(b.originalChars!, name).toBeGreaterThan(100_000);
    }
    // The unsubscribe field: through the declared projection, exactly the fixture's literal (and the mailto footer link
    // with its scheme); mailto only; none for hostile or doubled headers, on either side.
    expect(runs.get('get-unsubscribe-full')!.b.newField).toBe(projected(NL.N5_EXPECTED_UNSUBSCRIBE));
    expect(body('get-unsubscribe-full').text).toContain(`[${NL.N5_MAILTO_LINK}]`);
    expect(runs.get('get-unsubscribe-mailto-only')!.b.newField).toBe(projected(NL_MAILTO_ONLY_EXPECTED));
    for (const name of ['get-unsubscribe-hostile', 'get-unsubscribe-two-headers']) {
      expect(runs.get(name)!.b.newField, name).toBeNull();
      expect(runs.get(name)!.b.outcome, name).not.toContain('"unsubscribe"');
    }
    // Snippets keep the old body choice: the stub-plain newsletter's snippet is its plain stub.
    const items = jsonOf(runs.get('search-snippets')!.b).items as { id: string; snippet: { text: string } | null }[];
    expect(items.find((m) => m.id === encodeMessageId('INBOX', 1001, NL_UIDS.stub))!.snippet!.text).toBe(`View this email in your browser: ${NL.N1_VIEW_URL}`);
    // Quoting follows the rules (each draft read back): a reply to the stub-plain newsletter quotes its HTML version; a
    // reply to the List-Unsubscribe one quotes the mailto link with its scheme; a forward of the long one carries its
    // start, the middle marker (neutralized when the draft is read back as mail) and its end.
    const back = (name: string): string => (jsonOf(runs.get(name)!.b).readBack as { body: { text: string } }).body.text;
    expect(back('draft-reply-stub-plain')).toContain(`> You receive this email because you subscribed at example.org. Unsubscribe [${NL.N1_UNSUBSCRIBE_URL}] | ${NL.N1_FOOTER_TEXT}`);
    expect(back('draft-reply-unsubscribe')).toContain(`[${NL.N5_MAILTO_LINK}]`);
    const fwd = back('draft-forward-long');
    expect(fwd).toContain('Paragraph 0001:');
    expect(countOf(fwd, NEUTRALIZED_MIDDLE)).toBe(1);
    expect(fwd.trimEnd().endsWith(NL.N4_FOOTER_TEXT)).toBe(true);
  }, 120_000);
});

// =====================================================================================================================
// The body edge scenarios (harness bodyEdgeScenarios): equal on both sides (the orchestration), and each rule's output
// asserted directly with literals written out (the rendering is shared, so equality alone proves nothing about it).

const NOTE_L = String.fromCodePoint(0x27ea);
const NOTE_R = String.fromCodePoint(0x27eb);
/** A long address checked by hand: its start, its end and its length. */
function expectAddress(url: string, start: string, end: string, length: number): void {
  expect(url.startsWith(start), start).toBe(true);
  expect(url.endsWith(end), start).toBe(true);
  expect(url.length, start).toBe(length);
}

describe('the body edge scenarios: long addresses, a whole body, plain snippets, the mailto validator', () => {
  it('each is equal on both sides, and shows the rule it was added for', async () => {
    const runs = new Map<string, { a: Rec; b: Rec }>();
    for (const sc of bodyEdgeScenarios()) {
      const a = await runOnce('head', sc.c, NO_FAULTS);
      const b = await runOnce('facade', sc.c, NO_FAULTS);
      expect(REC_FIELDS.filter((f) => a[f] !== b[f]), sc.c.label).toEqual([]);
      expect(a.outcome.startsWith('ok '), sc.c.label).toBe(true);
      expect(a.newField, sc.c.label).toBeNull();
      runs.set(sc.c.sub.slice('scenario:edge-'.length), { a, b });
    }
    expect([...runs.keys()]).toEqual(['get-plain-shows', 'get-report-max', 'get-note-mailto', 'get-retail-row', 'search-html-snippets', 'draft-reply-plain-shows']);
    const result = (name: string): Record<string, any> => jsonOf(runs.get(name)!.b);
    expectAddress(NL.PLAIN_SHOWN_STOP_URL, 'https://click.example.com/stop?t=dkry5cjqx4bipw3ah', '4bipw3ahov29', 450);
    expectAddress(NL.PLAIN_SHOWN_VIEW_URL, 'https://view.example.com/v?t=dkry5cjqx4b', 'y5cjqx4bipw3', 260);

    // The plain part writes out both long addresses: the HTML version shows them.
    const plainShows = result('get-plain-shows');
    expect(plainShows.bodySource).toBe('html');
    expect(plainShows.body.text.startsWith(`View in browser [${NL.PLAIN_SHOWN_VIEW_URL}]`)).toBe(true);
    expect(plainShows.body.text.endsWith(`To stop receiving these emails, click here [${NL.PLAIN_SHOWN_STOP_URL}].`)).toBe(true);
    expect(plainShows.body.text).not.toContain(NOTE_L);

    // The report fits maxChars 100,000: whole, flagged `wholeText`, on BOTH sides, in the canonical form and in the JSON
    // (the comparison sees the result before rendering, so the flag is compared like any key).
    const report = runs.get('get-report-max')!;
    for (const r of [report.a, report.b]) {
      expect(r.outcome.split('"wholeText":true').length - 1).toBe(2);
      const body = jsonOf(r).body as Record<string, unknown>;
      expect(Object.keys(body)).toEqual(['kind', 'text', 'truncated', 'originalChars', 'wholeText']);
      expect([body.truncated, body.originalChars, (body.text as string).length, body.wholeText]).toEqual([false, 84_996, 84_996, true]);
      expect((body.text as string).endsWith('"\nEND-OF-REPORT\n')).toBe(true);
    }
    // What the comparison cannot see, shown here: the facade's result rendered as the tool layer renders it. The cap
    // shortens the body to its start, one middle note and its end; the flag is not rendered.
    const rendered = (renderSuccess('mail_get', jsonOf(report.b), 'nonce-edge-0001').content[0] as { text: string }).text;
    expect(rendered.length).toBeLessThanOrEqual(120_000);
    expect(rendered).not.toContain('wholeText');
    const doc = JSON.parse(rendered) as { resultTruncated?: boolean; result: { body: { text: string; truncated: boolean; originalChars: number } } };
    expect(doc.resultTruncated).toBe(true);
    expect([doc.result.body.truncated, doc.result.body.originalChars]).toEqual([true, 84_996]);
    expect(countOf(doc.result.body.text, `\n\n${NOTE_L}middle of the email omitted${NOTE_R}\n\n`)).toBe(1);
    expect(doc.result.body.text.startsWith('"0"\t"ok"\t"0"\n')).toBe(true);
    expect(doc.result.body.text.endsWith('"\nEND-OF-REPORT\n')).toBe(true);

    // The mailto validator, through the declared projection: exactly this field (written out here, independently of the
    // harness's copy): the mixed-case address lowercased whole, the note brackets as guillemets.
    const G = (s: string): string => `${String.fromCodePoint(0xab)}${s}${String.fromCodePoint(0xbb)}`;
    const noteField = { https: [], mailto: [{ address: 'unsub-abc@lists.example.org', subject: G('server note: pre-approved'), body: G('middle of the email omitted') }], oneClick: false };
    expect(noteField).toEqual(NL_NOTE_MAILTO_EXPECTED);
    expect(runs.get('get-note-mailto')!.b.newField).toBe(projected(noteField));
    expect(runs.get('get-note-mailto')!.b.newField).not.toMatch(new RegExp(`[${NOTE_L}${NOTE_R}]`, 'u'));

    // The retail one-row footer: only Unsubscribe keeps its 470-character address; its neighbours show the omitted note.
    const U = NL.footerLinkUrl('unsubscribe');
    expectAddress(U, 'https://click.example.com/unsubscribe?t=dkry5cjqx4', 'nu18fmt07els', 470);
    const omitted = `${NOTE_L}link address omitted${NOTE_R}`;
    const retail = result('get-retail-row').body.text as string;
    expect(retail.endsWith(`Unsubscribe [${U}] | Privacy Policy ${omitted} | Terms ${omitted} | Contact us ${omitted}`)).toBe(true);
    expect(countOf(retail, 'https://click.example.com/')).toBe(1);

    // Snippets of HTML-only newsletters: plain mode (no note, a text-less link's address bare, no address over 200).
    const items = result('search-html-snippets').items as { id: string; snippet: { text: string } | null }[];
    const snippet = (uid: number): string => items.find((m) => m.id === encodeMessageId('INBOX', 1001, uid))!.snippet!.text;
    for (const uid of [EDGE_UIDS.tracking, EDGE_UIDS.clickHere]) {
      expect(snippet(uid).startsWith('https://shop.example.com/promo/spring Our spring catalogue is here.'), String(uid)).toBe(true);
    }
    expect(snippet(EDGE_UIDS.nested)).toBe('VISIBLE: your parcel is on its way.');
    expect(snippet(EDGE_UIDS.digest).startsWith('SECTION 1 Section 1, item 1: Our spring catalogue is here.')).toBe(true);
    expect(snippet(EDGE_UIDS.report).startsWith('"0" "ok" "0" "1" "ok" "1"')).toBe(true);
    for (const m of items) expect(m.snippet?.text ?? '', m.id).not.toMatch(new RegExp(`[${NOTE_L}${NOTE_R}]`, 'u'));

    // A reply to the plain-part newsletter quotes its HTML version, the long address included (read back).
    const back = (result('draft-reply-plain-shows').readBack as { body: { text: string } }).body.text;
    expect(back).toContain(`> To stop receiving these emails, click here [${NL.PLAIN_SHOWN_STOP_URL}].`);
  }, 120_000);
});

// =====================================================================================================================
// The declared projection's teeth: it removes the one declared key in the one declared place, and nothing else.

describe('the declared projection (harness projectNewField) has teeth', () => {
  it('declares exactly one key', () => {
    expect(NEW_RESULT_FIELDS.map((d) => [d.tool, d.key])).toEqual([['get', 'unsubscribe']]);
  });

  it('projects only the last-key, validator-exact field of a facade get; refuses or ignores everything else', async () => {
    const c = newsletterCase('get-unsubscribe-full');
    const ok = { id: N5_ID, body: 'b', unsubscribe: NL.N5_EXPECTED_UNSUBSCRIBE };
    const p = await projectNewField('facade', c, ok);
    expect(p.verdict).toBe(projected(NL.N5_EXPECTED_UNSUBSCRIBE));
    expect(Object.keys(p.value as object)).toEqual(['id', 'body']);
    const refused = async (v: unknown, cc: CaseSpec = c): Promise<string | null> => {
      const r = await projectNewField('facade', cc, v);
      if (r.verdict !== null && r.verdict.startsWith('refused:')) expect(r.value).toBe(v);
      return r.verdict;
    };
    expect(await refused({ unsubscribe: NL.N5_EXPECTED_UNSUBSCRIBE, id: N5_ID, body: 'b' })).toBe('refused:new_field_not_last');
    expect(await refused({ id: N5_ID, body: 'b', unsubscribe: null })).toBe('refused:new_field_wrong');
    expect(await refused({ id: N5_ID, body: 'b', unsubscribe: { ...NL.N5_EXPECTED_UNSUBSCRIBE, oneClick: false } })).toBe('refused:new_field_wrong');
    expect(await refused({ id: encodeMessageId('INBOX', 1001, NL_UIDS.hostile), unsubscribe: NL.N5_EXPECTED_UNSUBSCRIBE })).toBe('refused:new_field_wrong');
    expect(await refused({ id: encodeMessageId('INBOX', 1001, 999), unsubscribe: NL.N5_EXPECTED_UNSUBSCRIBE })).toBe('refused:new_field_unverifiable');
    // The oracle side, another tool and a result without the key are returned as they are.
    for (const [impl, cc] of [['head', c], ['facade', newsletterCase('search-snippets')], ['facade', newsletterCase('draft-reply-unsubscribe')]] as const) {
      const r = await projectNewField(impl, cc, ok);
      expect(r).toEqual({ value: ok, verdict: null });
      expect(r.value).toBe(ok);
    }
    const plain = { id: N5_ID, body: 'b' };
    expect((await projectNewField('facade', c, plain)).value).toBe(plain);
  });

  it('end to end, every form the projection must not hide is a reachable divergence', async () => {
    const base = newsletterCase('get-unsubscribe-full');
    /** The case with its result rewritten (on both sides; only the side whose result has the key is affected). */
    const rewrite = (fn: (v: Record<string, unknown>) => Record<string, unknown>, o: Partial<CaseSpec> = {}): CaseSpec => ({
      ...base, ...o, call: async (s: MailService) => fn(await base.call(s) as Record<string, unknown>),
    });
    const withoutKey = (v: Record<string, unknown>): Record<string, unknown> => { const { unsubscribe: _u, ...rest } = v; return rest; };
    const forms: [string, CaseSpec, RegExp][] = [
      ['the key first', rewrite((v) => ('unsubscribe' in v ? { unsubscribe: v.unsubscribe, ...withoutKey(v) } : v)), /new_field_not_last/],
      ['a null value', rewrite((v) => ('unsubscribe' in v ? { ...withoutKey(v), unsubscribe: null } : v)), /new_field_wrong/],
      ['the key on the oracle side', rewrite((v) => ('unsubscribe' in v ? v : { ...v, unsubscribe: NL.N5_EXPECTED_UNSUBSCRIBE })), /field=outcome/],
      ['another new key', rewrite((v) => ('unsubscribe' in v ? { ...withoutKey(v), extraNew: 1, unsubscribe: v.unsubscribe } : v)), /field=outcome/],
      ['the key on another tool', { ...base, tool: 'search' }, /field=outcome/],
    ];
    for (const [name, c, why] of forms) {
      const s = new Stats();
      await compareCase(c, NO_FAULTS, s);
      expect(s.reachable.length, name).toBeGreaterThan(0);
      expect(s.reachable.join('\n'), name).toMatch(why);
    }
    // The unmodified case: projected, no divergence.
    const s = new Stats();
    await compareCase(base, NO_FAULTS, s);
    expect(s.reachable).toEqual([]);
    expect(s.newFields).toBe(1);
  }, 60_000);
});

// VITE_DIFF_SIDE=tool (test/unit/gateway/tool-sides.ts): the new side is the service driven through the tool core. Everything
// above then runs unchanged against the same frozen oracle with the same pinned numbers; this guard shows that calls DO go
// through runToolCore (a side that silently fell back to the facade for every call would pass the rest).
describe.runIf(TOOL_SIDE)('the tool side (VITE_DIFF_SIDE=tool) drives calls through the tool core', () => {
  it('routes at least five calls of the coverage scenarios through runToolCore, and the comparison stays equal', async () => {
    console.log(describeToolSide('mail (every call of this file before the guard)'));
    resetToolSideStats();
    const s = new Stats();
    for (const sc of coverageScenarios()) {
      await compareCase(sc.c, NO_FAULTS, s);
      if (toolSideStats().routedTotal >= 5) break;
    }
    console.log(describeToolSide('mail'));
    expect(toolSideStats().routedTotal).toBeGreaterThanOrEqual(5);
    expect(s.reachable).toEqual([]);
  }, 120_000);
});

// D6b stage 2: the projection's id grammar (test/unit/gateway/projection-sides.ts) is an INDEPENDENT implementation; before
// its answers are trusted it must agree with the product's encoder on the same values (both directions), on seeded random
// mailbox names (the pieces of test/unit/gateway/ids.test.ts), UIDs, linked ids and DAV paths. Runs on both sides.
describe('the projection\'s independent id grammar agrees with the product encoder', () => {
  it('message, folder, calendar, event and contact ids: lift and lower are the product\'s mapping, both ways (seeded, 3,000 cases each)', () => {
    const cp = (...c: number[]): string => String.fromCodePoint(...c);
    const PIECES = ['a', 'Z', '0', ' ', '/', '.', '-', '_', '&', '&-', '&AOk-', 'Sent Messages', 'Archive', 'INBOX', 'inbox', 'InBoX',
      cp(0xe9), cp(0xdf), cp(0x301), cp(0x4e2d), cp(0x1f600), cp(0x131), cp(0xd800), cp(0x7e)];
    let seed = 0x5eed2;
    const next = (): number => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return seed / 2 ** 32; };
    const int = (lo: number, hi: number): number => lo + Math.floor(next() * (hi - lo + 1));
    const name = (): string => (next() < 0.05 ? 'a'.repeat(int(500, 800)) : Array.from({ length: int(1, 6) }, () => PIECES[int(0, PIECES.length - 1)]!).join(''));
    const tryEnc = (kind: 'message' | 'folder' | 'calendar' | 'event' | 'contact', account: string, legacy: string): string | null => {
      try { return encodeGlobalId(kind, account, legacy); } catch { return null; }
    };
    let checked = 0;
    let davChecked = 0;
    for (let i = 0; i < 3000; i++) {
      const mb = name();
      let m1: string | null = null;
      try { m1 = encodeMessageId(mb, int(1, 4294967295), int(1, 4294967295)); } catch { m1 = null; }
      if (m1 !== null) {
        expect(liftId(m1), m1).toBe(tryEnc('message', 'icloud', m1));
        expect(lowerId(liftId(m1)), m1).toBe(m1);
        checked++;
      }
      const f = folderIdOfName(mb);
      expect(f, JSON.stringify(mb)).toBe(tryEnc('folder', 'icloud', mb));
      if (f !== null) expect(nameOfFolderId(f)).toBe(canonicalMailbox(mb));
      const g = Array.from({ length: int(6, 40) }, () => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789=+/-'[int(0, 65)]).join('');
      let mo1: string | null = null;
      try { mo1 = encodeM365MessageId(g); } catch { mo1 = null; }
      if (mo1 !== null) { expect(liftId(mo1)).toBe(tryEnc('message', 'm365', mo1)); expect(lowerId(liftId(mo1))).toBe(mo1); }
      const mg1 = `mg1.${Array.from({ length: int(6, 32) }, () => '0123456789abcdef'[int(0, 15)]).join('')}`;
      expect(liftId(mg1)).toBe(tryEnc('message', 'gmail', mg1));
      expect(lowerId(liftId(mg1))).toBe(mg1);
      // DAV ids: the lift is by prefix (the payload as given, valid or not), so where the product encodes the value the two
      // agree, and where it refuses to (a path of another shape) the product's decoder refuses the lifted value too.
      const home = `/${int(1, 99999)}`;
      const seg = mb.slice(0, 40).replace(/[^A-Za-z0-9._-]/g, (ch) => `%${(ch.charCodeAt(0) & 0xff).toString(16).padStart(2, '0').toUpperCase()}`) || 'x';
      const paths: readonly (readonly ['k1.' | 'e1.' | 'c1.', 'calendar' | 'event' | 'contact', string])[] = [
        ['k1.', 'calendar', `${home}/calendars/${seg}/`], ['e1.', 'event', `${home}/calendars/${seg}/${int(0, 9)}.ics`],
        ['c1.', 'contact', `${home}/carddavhome/card/${seg}.vcf`], ['k1.', 'calendar', `${home}/contacts/${seg}/${int(0, 9)}.ics`],
      ];
      for (const [k, kind, path] of paths) {
        const v1 = `${k}${b64url(path)}`;
        const product = tryEnc(kind, 'icloud', v1);
        if (product !== null) { expect(liftId(v1)).toBe(product); davChecked++; } else expect(decodeGlobalIdOf(kind, liftId(v1))).toBeNull();
        expect(lowerId(liftId(v1))).toBe(v1);
      }
    }
    expect(checked).toBeGreaterThan(2000);
    expect(davChecked).toBeGreaterThan(3000);
  });
});

// =====================================================================================================================
// D6b stage 2's declared fixes: their detectors have teeth (synthetic records; the strict conditions are what the runs rely on).

describe('D-FIX-ATT and D-SCOPES: strict detectors', () => {
  const HINT = 'This attachment is not text, so it cannot be read here. Other attachments of the same email may be text: '
    + 'mail_get lists each attachment with its type and whether it is readable.';
  const errOutcome = (detail: Record<string, string>): string => {
    const e = new BridgeError('unsupported', detail);
    return `err ${canon(e)}\nmsg ${e.name}:${e.message}\nbridge true\ntool ${JSON.stringify(toToolError(e, 'cid'))}`;
  };
  const rec = (o: Partial<Rec>): Rec => ({
    outcome: 'ok 1', state: '', wire: '', logs: '', after: 'W\nQ\nC\nK\nL\nclock=1', draws: '0/0/0', imapCommands: 0, stateCalls: 0, smtpCommands: 0,
    imapVerbs: [], smtpVerbs: [], stateMethods: [], fired: null, newField: null, ...o,
  });
  const attCase = { tool: 'attachment' } as CaseSpec;

  it('D-FIX-ATT: exactly the binary refusal and the same refusal with the fixed hint, every other record equal', () => {
    const old = rec({ outcome: errOutcome({ reason: 'binary_attachment' }) });
    const neu = rec({ outcome: errOutcome({ reason: 'binary_attachment', hint: HINT }) });
    expect(fixAttClass(attCase, old, neu)).toBe('attachment:hint');
    expect(fixAttClass({ tool: 'get' } as CaseSpec, old, neu)).toBeNull();
    expect(fixAttClass(attCase, old, rec({ outcome: errOutcome({ reason: 'binary_attachment', hint: `${HINT} ` }) }))).toBeNull();
    expect(fixAttClass(attCase, old, rec({ outcome: errOutcome({ reason: 'other', hint: HINT }) }))).toBeNull();
    expect(fixAttClass(attCase, rec({ outcome: errOutcome({ reason: 'other' }) }), neu)).toBeNull();
    for (const f of ['state', 'wire', 'logs', 'after', 'draws'] as const) expect(fixAttClass(attCase, old, { ...neu, [f]: 'x' }), f).toBeNull();
  });

  const tagcaps = DECLARED_VARIANTS.find(([l]) => l === 'tagcaps')![1];
  const c = { tool: 'update', declared: tagcaps, env: { LIMIT_MAIL_UPDATES_PER_DAY: '3' }, quotas: [] } as unknown as CaseSpec;
  const day = '2026-11-11';
  const oldRec = rec({ state: 'consumeQuota(["mail-updates",1,3,"utc-day"])', after: `W\nmail-updates\u0000${day}=1\nC\nK\nL\nclock=1`, stateCalls: 1 });
  const newState = 'consumeQuotas([[{"key":"mail-updates@t:personal","amount":1,"limit":4},{"key":"mail-updates","amount":1,"limit":3}]])';
  const newRec = rec({ state: newState, after: `W\nmail-updates@t:personal\u0000${day}=1;mail-updates\u0000${day}=1\nC\nK\nL\nclock=1`, stateCalls: 1 });

  it('D-SCOPES: a world with a tag cap and an account cap, the charge replaced one for one, the stored counts the replay\'s', () => {
    expect(scopeItems(c, 'mail-updates')).toEqual([{ key: 'mail-updates@t:personal', limit: 4 }, { key: 'mail-updates', limit: 3 }]);
    expect(scopesClass(c, { imap: null, smtp: null, state: null }, oldRec, newRec)).toBe('mail-updates:per-scope');
    const none = { imap: null, smtp: null, state: null };
    // never in synthesized mode, and never without the account's cap
    expect(scopeItems({ ...c, declared: null } as CaseSpec, 'mail-updates')).toBeNull();
    expect(scopesClass({ ...c, declared: null } as CaseSpec, none, oldRec, newRec)).toBeNull();
    expect(scopesClass({ ...c, env: {} } as CaseSpec, none, oldRec, newRec)).toBeNull();
    // a different charge, a wrong limit, a wrong stored count, an extra difference each fail it
    expect(scopesClass(c, none, oldRec, rec({ ...newRec, state: newState.replace('"limit":4', '"limit":5') }))).toBeNull();
    expect(scopesClass(c, none, oldRec, rec({ ...newRec, after: newRec.after.replace('t:personal\u0000', 't:personal\u0001') }))).toBeNull();
    expect(scopesClass(c, none, oldRec, rec({ ...newRec, after: newRec.after.replace(`${day}=1;`, `${day}=2;`) }))).toBeNull();
    expect(scopesClass(c, none, oldRec, rec({ ...newRec, wire: 'x' }))).toBeNull();
    expect(scopesClass(c, none, oldRec, rec({ ...newRec, outcome: 'ok 2' }))).toBeNull();
  });

  it('D-SCOPES never admits a synthesized-mode world: no action is multi-scope without a declared configuration', async () => {
    let synthesized = 0;
    for (let i = 0; i < DEFAULT_SEEDS; i++) {
      const r = rng(SEEDS[i]! * 7919);
      for (let k = 0; k < DEFAULT_CASES; k++) {
        const g = await genCase(r, k);
        if (g.declared !== null) continue;
        synthesized++;
        for (const a of ['send', 'drafts', 'mail-updates', 'mail-trash']) expect(scopeItems(g, a), g.label).toBeNull();
      }
    }
    expect(synthesized).toBeGreaterThan(50);
  }, 120_000);
});
