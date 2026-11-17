// The randomized comparison of the live contacts facade (src/contacts/service.ts, the new side) with the frozen old service
// (test/oracle/contacts-service-head.ts at 60195b3, with its CardDAV module, card index, DAV client and discovery frozen
// beside it), through test/unit/contacts/differential-harness.ts, whose header says what one comparison records, how the
// judge and the independent detector read the old side, and the declared classes. Every recorded field is compared
// exactly; anything not admitted into a declared class is unclassified and fails.
//
// Budgets (sizes depend on the seeds and the generator only, so they are pinned literally and re-derived by 'the budgets'
// sizes'):
//  - DEFAULT (part of the normal unit suite): the first 300 random cases of each of the first 3 seeds with their fault
//    variants (1,441 comparisons), then the coverage scenarios and the realistic matrix (781): 2,222, about 45 s.
//      node_modules/.bin/vitest run --maxWorkers=1 test/unit/contacts/facade-differential.test.ts
//  - FULL (opt-in): 4 seeds x 10 chunks x 600 random cases with their variants (40,092 comparisons; measured 322 s for
//    all four processes on the 4 GB build machine), ONE SEED PER PROCESS:
//      for n in 1 2 3 4; do VITE_CON_DIFF_FULL=1 node_modules/.bin/vitest run --maxWorkers=1 --no-fsModuleCache \
//        -t "seed $n of 4" test/unit/contacts/facade-differential.test.ts || break; done
//    The variable is inlined by vitest through import.meta.env (only VITE_ names), so --no-fsModuleCache is REQUIRED with
//    it (a cached transform would ignore it, or keep the FULL budget for later plain runs).
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { describeToolSide, resetToolSideStats, TOOL_SIDE, toolSideStats } from '../gateway/tool-sides';
import {
  type Adapter, type CaseSpec, classify, compareCase, CORE_FORMS, coverageScenarios, DECLARED_CLASSES, DECLARED_SHAPES, type DeclaredId,
  DEFAULT_CASES_PER_SEED, describeStats, detectInspectorRule, errorOutcome, EXPECTED_ERRORS, EXPECTED_OUTCOMES, expectedOutcome, FULL_CASES_PER_CHUNK,
  FULL_CHUNKS_PER_SEED, genBook, genCase, NO_FAULTS, plannedSize, realClassifier, realisticCell, realisticFormScenarios, REALISTIC_FORMS, REALISTIC_OPS, rng,
  runDefaultSeed, runRandomChunk, runScenario, type Scenario, scopeItems, scopesClass, SEEDS, Stats, vcard,
} from './differential-harness';
import { vcardContactInspector } from '../../../src/categories/contacts/inspect';
import { VCardDoc } from '../../../src/protocols/vcard/vcard';
import { applyFields, validateFields } from '../../../src/protocols/vcard/vcard-map';

const ENV = (import.meta as { env?: Record<string, string | undefined> }).env ?? {};
const FULL = ENV.VITE_CON_DIFF_FULL === '1';
const DEFAULT_SEEDS = 3;

const SHAPE_KEYS: readonly string[] = (Object.keys(DECLARED_SHAPES) as DeclaredId[]).flatMap((id) => DECLARED_SHAPES[id].map((x) => `${id}/${x}`));
const shapeCounts = (s: Stats): Record<string, number> => Object.fromEntries(SHAPE_KEYS.map((k) => [k, s.declaredShapes.get(k) ?? 0]).filter(([, v]) => v !== 0));

/** DEFAULT pins (literal; re-derived from the generator by 'the budgets' sizes'). D6b: scenarios 781 -> 789 (+8: the etag
 *  bound's edges, 256, 257, 512 and 513 characters, for an update and a delete). */
const DEFAULT_PIN = { random: 1_441, scenarios: 789, comparisons: 2_230 };
/**
 * Every non-zero declared shape of the DEFAULT budget (every other shape of DECLARED_SHAPES is pinned at zero, among them
 * every D-CON-INSPECTED and D-CON-C1ETAG shape). D6b, measured by revert-and-count (header of the harness):
 *  - D-FIX-HOME: the 9 of D-CON-REFUSED-1 (search 8, create 1); with the fix's hunk reverted they are exactly those 9 again.
 *  - D-FIX-QUOTA: 864 (update 458, delete 406). With the fix's hunks reverted: 0, and nothing unclassified; with them, every
 *    comparison that moved went here and each is an update or a delete: D-CON-REDIRECT card-put 13 and card-delete 9,
 *    D-CON-NOETAG 5 + 7, D-CON-REFUSED-2 dot-item 1 and D-CON-REFUSED-3 dot-item 2 and R4a 2, D-SCOPES 3 (deletes in the
 *    tagcaps world), and the rest equal before.
 *  - D-ETAG512: the edge scenarios at 257 and 512 (the random generator draws no etag over 256 for contacts).
 *  - D-SCOPES: random #237 of seed 1 (a create in the tagcaps world: both refuse, `limit` 2 for the account's own cap where
 *    the old side named the collapsed minimum 1). With D-FIX-QUOTA reverted also its 3 deletes (per-scope).
 */
const DEFAULT_DECLARED: Readonly<Record<string, number>> = {
  'D-FIX-HOME/contacts_search:cached-home-rediscovered': 8, 'D-FIX-HOME/contacts_upsert:cached-home-rediscovered': 1,
  'D-FIX-QUOTA/contacts_upsert:update:quota-after-compare': 458, 'D-FIX-QUOTA/contacts_delete:quota-after-compare': 406,
  'D-ETAG512/contacts_upsert:etag_widened': 2, 'D-ETAG512/contacts_delete:etag_widened': 2,
  'D-SCOPES/contact-writes:refusal-limit': 1,
  'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:none': 3, 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:breaker-open': 1,
  'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:breaker-check-failed': 1, 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:breaker-reset-deferred': 1,
  'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:deadline-passed': 1, 'D-CON-REFUSED-2/card-get:path_encoded_control:encoded-control:none': 1,
  'D-CON-REFUSED-2/card-get:path_percent_invalid:R2a:none': 1, 'D-CON-REFUSED-2/card-get:path_percent_invalid:R2b:none': 1,
  'D-CON-REFUSED-2/card-get:path_percent_invalid:R2c:none': 1, 'D-CON-REFUSED-2/card-get:path_double_encoding:R4a:none': 1,
  'D-CON-REFUSED-2/card-get:path_double_encoding:R4b:none': 1, 'D-CON-REFUSED-2/card-get:path_double_encoding:R4c:none': 1,
  'D-CON-REFUSED-2/card-get:path_double_encoding:R4d:none': 1,
  'D-CON-REFUSED-3/card-get:path_unmatched:dot-item:none': 2, 'D-CON-REFUSED-3/card-get:path_encoded_control:encoded-control:none': 1,
  'D-CON-REFUSED-3/card-get:path_percent_invalid:R2a:none': 1, 'D-CON-REFUSED-3/card-get:path_percent_invalid:R2b:none': 1,
  'D-CON-REFUSED-3/card-get:path_percent_invalid:R2c:none': 1, 'D-CON-REFUSED-3/card-get:path_double_encoding:R4a:none': 1,
  'D-CON-REFUSED-3/card-get:path_double_encoding:R4b:none': 1, 'D-CON-REFUSED-3/card-get:path_double_encoding:R4c:none': 1,
  'D-CON-REFUSED-3/card-get:path_double_encoding:R4d:none': 1,
  'D-CON-REDIRECT/card-create:redirect_refused': 8,
  'D-CON-CEILING/multiget:requests_capped': 1,
};
/**
 * D6b stage 2, the TOOL side (VITE_DIFF_SIDE=tool; none of this applies to the facade side). The harness's toolStage2Class
 * classes are tried before D-FIX-QUOTA's catch-all, so the 23 updates the tool's schema or id decoding refuses before any
 * effect (which the facade side, taking the same input, counted under D-FIX-QUOTA) are theirs: D-FIX-QUOTA update 458 -> 435.
 * TOOL_STAGE2_PIN, by `class:op`, every one recognised from the input or the world: D-SCHEMA (an input the tool's schema
 * refuses that the services took, or refused by the field's root), D-SCHEMA(id) (a malformed id refused before the old
 * service's discovery), D-UNLISTED (a broken declared config: no binding, no tool listed, bare disabled).
 */
const TOOL_DECLARED: Readonly<Record<string, number>> = { ...DEFAULT_DECLARED, 'D-FIX-QUOTA/contacts_upsert:update:quota-after-compare': 435 };
const TOOL_STAGE2_PIN: Readonly<Record<string, number>> = {
  'D-SCHEMA:contacts_upsert:create': 5, 'D-SCHEMA:contacts_upsert:update': 23, 'D-SCHEMA(id):contacts_get': 4,
  'D-UNLISTED:contacts_delete': 8, 'D-UNLISTED:contacts_get': 8, 'D-UNLISTED:contacts_search': 4, 'D-UNLISTED:contacts_upsert:create': 4,
  'D-UNLISTED:contacts_upsert:update': 5,
};
/** card-put bodies of the old side read by the real inspector (every one approved) and the independent detector. */
const DEFAULT_INSPECTED = 270;
/** FULL pins per seed: comparisons (40,092 in all; measured 322 s for the four processes), the non-zero declared shapes
 *  (random cases only: no REFUSED shape, which only the scenarios' names reach), and the card-put bodies inspected. */
const FULL_PER_SEED: readonly number[] = [9_999, 10_060, 9_939, 10_094];
/**
 * The non-zero declared shapes of one FULL seed (random cases only). D6b stage 2 moved them (the comparisons per seed are
 * unchanged), measured one seed per process and each a declared fix: D-CON-REDIRECT card-put (7-10 per seed) and card-delete (6-9)
 * and D-CON-NOETAG (upsert 28-40, delete 39-50) moved to D-FIX-QUOTA (every update and delete that differs is now the quota
 * fix's: with its hunks reverted they are the old classes again, none unclassified), which also takes the updates and deletes
 * that were equal before: update 1,609 / 1,698 / 1,579 / 1,672 and delete 1,810 / 1,959 / 1,870 / 1,871; D-CON-REDIRECT
 * card-create stays (6, 8, 2, 2); D-SCOPES (the world with a tag cap and an account cap on `contact-writes`) is new: seed 1
 * old-refused-new-allowed 3, per-scope 2, refusal-limit 1; seed 3 old-refused-new-allowed 5, per-scope 8; seed 4 per-scope 1.
 */
const fullShapes = (create: number, update: number, delete_: number, scopes: Readonly<Record<string, number>> = {}): Record<string, number> => Object.fromEntries(
  Object.entries({
    'D-CON-REDIRECT/card-create:redirect_refused': create, 'D-FIX-QUOTA/contacts_upsert:update:quota-after-compare': update,
    'D-FIX-QUOTA/contacts_delete:quota-after-compare': delete_,
    ...Object.fromEntries(Object.entries(scopes).map(([k, v]) => [`D-SCOPES/contact-writes:${k}`, v])),
  }).filter(([, v]) => v !== 0));
const FULL_DECLARED_PER_SEED: readonly Record<string, number>[] = [
  fullShapes(6, 1_609, 1_810, { 'old-refused-new-allowed': 3, 'per-scope': 2, 'refusal-limit': 1 }), fullShapes(8, 1_698, 1_959),
  fullShapes(2, 1_579, 1_870, { 'old-refused-new-allowed': 5, 'per-scope': 8 }), fullShapes(2, 1_672, 1_871, { 'per-scope': 1 })];
const FULL_INSPECTED_PER_SEED: readonly number[] = [604, 674, 597, 583];
/**
 * D6b stage 2, the TOOL side at the FULL budget, seed 1 (measured, one process; 9,999 comparisons, unclassified 0): the tool
 * classes are tried before D-FIX-QUOTA's catch-all, so the updates the tool layer refuses before any effect leave it
 * (D-FIX-QUOTA update 1,609 -> 1,448 = the 161 D-SCHEMA updates; delete unchanged); the tool classes by `class:op`, 473 comparisons.
 */
const FULL_TOOL_SEED1: Readonly<Record<string, number>> = {
  'D-SCHEMA(order):contacts_upsert:create': 1, 'D-SCHEMA:contacts_upsert:create': 73, 'D-SCHEMA:contacts_upsert:update': 161,
  'D-UNLISTED:contacts_delete': 57, 'D-UNLISTED:contacts_get': 36, 'D-UNLISTED:contacts_search': 75, 'D-UNLISTED:contacts_upsert:create': 32,
  'D-UNLISTED:contacts_upsert:update': 38,
};

/** Scenarios that must be EQUAL (and whether the old side succeeds), and the declared shape each declared scenario takes. */
const EQUAL_CONTROLS: readonly (readonly [string, boolean])[] = [
  ['search-cache-valid', true], ['search-odd-listing', true], ['search-oversized-batch', true], ['get-foreign', true], ['create-new', true],
  ['refused3-search', true], ['guard-search', true], ['percent-search', true],
  // D6b: an etag over both bounds (513 characters): both sides refuse it.
  ['etag-len-513-update', false], ['etag-len-513-delete', false],
];
/** D6b D-FIX-QUOTA: the update and delete controls that were EQUAL before (the quota is charged after the tag comparison
 *  on the new side), each with whether the old side succeeds (unchanged). */
const QUOTA_CONTROLS: readonly (readonly [string, boolean])[] = [
  ['update-foreign-add-email', true], ['update-foreign-remove-email', false], ['update-c1-etag', true], ['update-latin1-etag', false], ['delete-own', true],
  ['etag-len-256-update', false], ['etag-len-256-delete', false],
];
const DECLARED_SCENARIOS: readonly (readonly [string, string])[] = [
  // D6b D-FIX-HOME: the cached home of another shape is dropped and discovered once (was D-CON-REFUSED-1 in each sub-shape).
  ['refused1-search', 'D-FIX-HOME/contacts_search:cached-home-rediscovered'],
  ['refused1-breaker-open', 'D-FIX-HOME/contacts_search:cached-home-rediscovered'],
  ['refused1-breaker-older-credential', 'D-FIX-HOME/contacts_search:cached-home-rediscovered'],
  ['refused1-deadline-passed', 'D-FIX-HOME/contacts_search:cached-home-rediscovered'],
  ['refused2-get-dot', 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:none'],
  ['refused2-breaker-open', 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:breaker-open'],
  ['refused2-deadline-passed', 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:deadline-passed'],
  ['refused3-get-dot', 'D-CON-REFUSED-3/card-get:path_unmatched:dot-item:none'],
  // D6b D-FIX-QUOTA: an update and a delete (were D-CON-NOETAG; with the fix's hunks reverted they are D-CON-NOETAG again).
  ['update-noetag', 'D-FIX-QUOTA/contacts_upsert:update:quota-after-compare'], ['delete-noetag', 'D-FIX-QUOTA/contacts_delete:quota-after-compare'],
  ['ceiling-first-sync', 'D-CON-CEILING/multiget:requests_capped'],
  // D6b D-ETAG512: an etag of 257 or 512 characters.
  ['etag-len-257-update', 'D-ETAG512/contacts_upsert:etag_widened'], ['etag-len-257-delete', 'D-ETAG512/contacts_delete:etag_widened'],
  ['etag-len-512-update', 'D-ETAG512/contacts_upsert:etag_widened'], ['etag-len-512-delete', 'D-ETAG512/contacts_delete:etag_widened'],
];
const QUOTA_SHAPE = (n: string): string => `D-FIX-QUOTA/${n.includes('delete') ? 'contacts_delete' : 'contacts_upsert:update'}:quota-after-compare`;
function scenarioProblems(s: Stats): string[] {
  const out: string[] = [];
  const v = (n: string): { verdict: string; oldOk: boolean } | undefined => s.scenarioVerdicts.get(n);
  for (const [n, ok] of EQUAL_CONTROLS) {
    const x = v(n);
    if (x === undefined || x.verdict !== 'equal' || x.oldOk !== ok) out.push(`${n}: ${x === undefined ? 'missing' : `${x.verdict}, old ${x.oldOk ? 'ok' : 'error'}`}`);
  }
  for (const [n, ok] of QUOTA_CONTROLS) {
    const x = v(n);
    if (x === undefined || x.verdict !== QUOTA_SHAPE(n) || x.oldOk !== ok) out.push(`${n}: ${x === undefined ? 'missing' : `${x.verdict}, old ${x.oldOk ? 'ok' : 'error'}`}`);
  }
  for (const [n, shape] of DECLARED_SCENARIOS) if (v(n)?.verdict !== shape) out.push(`${n}: ${v(n)?.verdict ?? 'missing'} (expected ${shape})`);
  return out;
}
/** Every realistic cell equal, and the core forms successful on the old side. D6b D-FIX-QUOTA: the update and delete cells
 *  are that class's (and nothing else). */
export function realisticProblems(s: Stats): string[] {
  const out: string[] = [];
  for (const [form] of REALISTIC_FORMS) {
    for (const op of REALISTIC_OPS) {
      const x = s.scenarioVerdicts.get(realisticCell(op, form));
      const want = op === 'contacts_upsert:update' || op === 'contacts_delete' ? QUOTA_SHAPE(op) : 'equal';
      if (x === undefined || x.verdict !== want) out.push(`${realisticCell(op, form)}: ${x?.verdict ?? 'missing'}`);
      else if (CORE_FORMS.includes(form) && !x.oldOk) out.push(`${realisticCell(op, form)}: old side failed ${x.oldError ?? ''}`);
    }
  }
  return out;
}
const failures = (s: Stats): string[] => [...s.unclassified, ...s.inspectorUnexplained, ...s.detectorUnrefused, ...s.judgeContradictions,
  ...s.inspectorRefusals.map((x) => `inspector refused an old-path body: ${x}`)];

describe('the contacts service against the frozen old service: randomized comparison', () => {
  it(`DEFAULT budget: ${DEFAULT_SEEDS} seeds x ${DEFAULT_CASES_PER_SEED} random cases, the coverage scenarios and the realistic matrix`, async () => {
    const started = Date.now();
    const random = new Stats();
    for (let i = 0; i < DEFAULT_SEEDS; i++) await runDefaultSeed(SEEDS[i]!, random);
    const scen = new Stats();
    for (const s of [...await coverageScenarios(), ...realisticFormScenarios()]) await runScenario(s, scen);
    const all = new Stats();
    all.mergeFrom(random);
    all.mergeFrom(scen);
    console.log(describeStats('DEFAULT', all, Date.now() - started));
    console.log(`CONDIFF DEFAULT random=${random.comparisons} scenarios=${scen.comparisons} inspected=${all.inspected} shapes=${JSON.stringify(shapeCounts(all))}`);
    expect(failures(all).slice(0, 25)).toEqual([]);
    expect(scenarioProblems(scen)).toEqual([]);
    expect(realisticProblems(scen)).toEqual([]);
    expect({ random: random.comparisons, scenarios: scen.comparisons, comparisons: all.comparisons }).toEqual(DEFAULT_PIN);
    expect(shapeCounts(all)).toEqual(TOOL_SIDE ? TOOL_DECLARED : DEFAULT_DECLARED);
    // D6b stage 2: the tool layer's own classes (none on the facade side), pinned exactly.
    console.log(`CONDIFF DEFAULT tool classes: ${JSON.stringify(Object.fromEntries([...all.toolClasses].sort()))}`);
    expect(Object.fromEntries(all.toolClasses)).toEqual(TOOL_SIDE ? TOOL_STAGE2_PIN : {});
    expect(all.inspected).toBe(DEFAULT_INSPECTED);
    expect(all.maxInFlight).toBe(2);
  }, 3_600_000);

  it("the budgets' sizes come from the generator alone, and equal the pins", async () => {
    let random = 0;
    for (let i = 0; i < DEFAULT_SEEDS; i++) {
      const chunks = Math.ceil(DEFAULT_CASES_PER_SEED / FULL_CASES_PER_CHUNK);
      random += (await plannedSize(SEEDS[i]!, chunks, DEFAULT_CASES_PER_SEED - (chunks - 1) * FULL_CASES_PER_CHUNK)).comparisons;
    }
    expect(random).toBe(DEFAULT_PIN.random);
    const full: number[] = [];
    for (const seed of SEEDS) full.push((await plannedSize(seed, FULL_CHUNKS_PER_SEED, FULL_CASES_PER_CHUNK)).comparisons);
    expect(full).toEqual(FULL_PER_SEED);
  }, 600_000);

  it('the expected errors are literals, equal to what the recorder writes for each freshly built error', () => {
    for (const [code, reason] of EXPECTED_ERRORS) {
      expect(errorOutcome(new BridgeError(code as never, reason === null ? {} : { reason }))).toBe(expectedOutcome(code, reason));
    }
    expect(Object.keys(EXPECTED_OUTCOMES)).toHaveLength(EXPECTED_ERRORS.length);
    expect(DECLARED_CLASSES.map((c) => c.id)).toEqual(Object.keys(DECLARED_SHAPES));
  });

  if (FULL) {
    SEEDS.forEach((seed, i) => {
      it(`seed ${i + 1} of ${SEEDS.length}: ${FULL_CHUNKS_PER_SEED} chunks x ${FULL_CASES_PER_CHUNK} random cases, no unclassified difference`, async () => {
        const started = Date.now();
        const s = new Stats();
        for (let chunk = 0; chunk < FULL_CHUNKS_PER_SEED; chunk++) await runRandomChunk(seed, chunk, FULL_CASES_PER_CHUNK, s);
        console.log(describeStats(`FULL seed ${i + 1}`, s, Date.now() - started));
        console.log(`CONDIFF FULL seed ${i + 1} shapes=${JSON.stringify(shapeCounts(s))} inspected=${s.inspected}`);
        expect(failures(s).slice(0, 25)).toEqual([]);
        expect(s.comparisons).toBe(FULL_PER_SEED[i]);
        console.log(`CONDIFF FULL seed ${i + 1} tool classes=${JSON.stringify(Object.fromEntries([...s.toolClasses].sort()))}`);
        if (!TOOL_SIDE) expect(shapeCounts(s)).toEqual(FULL_DECLARED_PER_SEED[i]);
        // Tool side (VITE_DIFF_SIDE=tool): seed 1 only is pinned, apart (the other seeds assert zero unclassified above).
        else if (i === 0) {
          expect(shapeCounts(s)).toEqual({ ...FULL_DECLARED_PER_SEED[0]!, 'D-FIX-QUOTA/contacts_upsert:update:quota-after-compare': 1_448 });
          expect(Object.fromEntries(s.toolClasses)).toEqual(FULL_TOOL_SEED1);
        }
        expect(s.inspected).toBe(FULL_INSPECTED_PER_SEED[i]);
      }, 7_200_000);
    });
  }
});

// =====================================================================================================================
// Old-path update bodies through the inspector, and the detector against the inspector

const NOW = Date.UTC(2026, 10, 16, 9, 30, 0);
describe('the vcard-contact inspector on every update body the old code writes over the generator\'s books', () => {
  it('approves every one, and the independent detector agrees on each (2,000 bodies over random books and field edits)', () => {
    const r = rng(0xb0d1e5);
    let n = 0;
    const problems: string[] = [];
    while (n < 2_000) {
      const book = genBook(r, 12);
      book.cards.forEach((c, i) => {
        const m = book.metas[i]!;
        if (m.group || n >= 2_000) return;
        const fieldsList: unknown[] = [
          { emails: [...m.emails.map((value) => ({ value, label: null })), { value: 'z@example.org', label: r.pick(['work', null, 'Gym']) }] },
          { note: 'n', birthday: '--02-29', title: 'T' }, { nickname: 'Nick', middle: 'Q', department: 'D' },
          { phones: [...m.phones.map((value) => ({ value, label: null })), { value: '+1 555 0177', label: 'mobile' }] },
          ...(m.marked ? [{ emails: null, phones: null, urls: null, addresses: null, fullName: 'Renamed' }] : []),
        ];
        for (const fields of fieldsList) {
          const doc = VCardDoc.parse(c.vcf);
          try {
            applyFields(doc, validateFields(fields), NOW);
          } catch {
            continue;   // the old code refused it: nothing was written
          }
          const body = doc.toString();
          n++;
          const enc = new TextEncoder();
          const v = vcardContactInspector.check({ route: 'card-put', method: 'PUT', path: '/123/carddavhome/card/x.vcf', query: {}, body: enc.encode(body) },
            { outbound: null, self: new Set(), snapshot: vcardContactInspector.parse!(enc.encode(c.vcf)), resolved: new Set(), composed: new Set() });
          const d = detectInspectorRule(body, c.vcf);
          if (!v.ok || d !== null) problems.push(`${c.name} ${JSON.stringify(fields)}: inspector ${JSON.stringify(v)}, detector ${d}`);
        }
      });
    }
    expect(problems.slice(0, 10)).toEqual([]);
  });

  it('the detector agrees with the inspector on hostile bodies, rule by rule', () => {
    const snap = vcard('FN:A', 'EMAIL:a@example.com', 'TEL:123', 'UID:U1');
    const own = vcard('FN:A', 'EMAIL:a@example.com', 'X-ICLOUD-MCP-BRIDGE:1', 'UID:U1');
    const cases: [string, string, string | null][] = [
      [snap, snap, null], [snap, 'garbage', 'unparseable'], [snap, snap.replace('VERSION:3.0', 'VERSION:4.0'), 'unparseable'],
      [snap, snap.replace('UID:U1', 'X-PYRAMID-CREATED:1\r\nUID:U1'), 'forbidden_field'], [own, own.replace('X-ICLOUD-MCP-BRIDGE:1\r\n', ''), 'forbidden_field'],
      [snap, snap.replace('EMAIL:a@example.com\r\n', ''), 'body_mismatch'], [snap, snap.replace('UID:U1', 'UID:U2'), 'body_mismatch'],
      [own, own.replace('EMAIL:a@example.com\r\n', ''), null], [snap, snap.replace('FN:A', 'FN:B'), null],
      [snap, snap.replace('TEL:123', 'TEL:1\r\n 23'), null], [snap, snap.replace('UID:U1', 'item1.X-PYRAMID-CREATED:1\r\nUID:U1'), 'forbidden_field'],
    ];
    const enc = new TextEncoder();
    for (const [s, b, want] of cases) {
      const v = vcardContactInspector.check({ route: 'card-put', method: 'PUT', path: '/1/carddavhome/card/x.vcf', query: {}, body: enc.encode(b) },
        { outbound: null, self: new Set(), snapshot: vcardContactInspector.parse!(enc.encode(s)), resolved: new Set(), composed: new Set() });
      expect(v.ok ? null : v.reason).toBe(want);
      expect(detectInspectorRule(b, s)).toBe(want);
    }
  });
});

// =====================================================================================================================
// Teeth: a deliberately faulty new side, a broken classifier, a detector rule switched off

/** A new side that refuses one realistic cell's read (the teeth of the realistic matrix). */
const refuseOneRead = (): Adapter => ({
  name: 'refuse-read',
  service: (svc) => ({ ...svc, get: async () => { throw new BridgeError('internal', { reason: 'route_refused' }); } }),
});
async function verdictOf(s: Scenario, o: Parameters<typeof compareCase>[3] = {}): Promise<{ verdict: string; stats: Stats }> {
  const stats = new Stats();
  const { verdict } = await compareCase(s.c, NO_FAULTS, stats, o);
  return { verdict: verdict.kind === 'declared' ? `${verdict.id}/${verdict.shape}` : verdict.kind, stats };
}
const byName = async (n: string): Promise<Scenario> => {
  const all = [...await coverageScenarios(), ...realisticFormScenarios()];
  const s = all.find((x) => x.c.sub === `scenario:${n}`);
  if (s === undefined) throw new Error(`no scenario ${n}`);
  return s;
};

describe('the comparison has teeth', () => {
  it('a new side that logs one extra line is unclassified, named by the field that differs', async () => {
    const s = await byName('get-foreign');
    const extra: Adapter = { name: 'extra-line', parts: (p) => ({ deps: p.deps, sctx: p.sctx }), service: (svc, p) => ({
      ...svc, get: async (id) => { p.deps.log.warn('upstream', { cid: p.sctx.correlationId, reason: 'extra' }); return svc.get(id); } }) };
    const { verdict, stats } = await verdictOf(s, { adapter: extra });
    expect(verdict).toBe('unclassified');
    expect(stats.unclassified[0]).toContain('differs in logs');
  });

  it('a classifier that accepts any refusal lets through what the real one reports', async () => {
    const s = await byName('get-foreign');
    const lying: Adapter = refuseOneRead();
    const { verdict } = await verdictOf(s, { adapter: lying });
    expect(verdict).toBe('unclassified');
    const accepting = await verdictOf(s, { adapter: lying, classifier: (_c: CaseSpec, old, neu) => (neu.outcome.includes('route_refused')
      ? { kind: 'declared', id: 'D-CON-REFUSED-2', shape: 'any' } : classify(old, neu)) });
    expect(accepting.verdict).toBe('D-CON-REFUSED-2/any');
  });

  it('a detector rule switched off (or a detector that disagrees) is a judge finding on a real update, by name', async () => {
    const off = (b: string, snap: string | null): string | null => (detectInspectorRule(b, snap) === 'body_mismatch' ? null : detectInspectorRule(b, snap));
    const body = vcard('FN:A', 'UID:U1');
    expect(off(body, vcard('FN:A', 'EMAIL:a@example.com', 'UID:U1'))).toBeNull();
    expect(detectInspectorRule(body, vcard('FN:A', 'EMAIL:a@example.com', 'UID:U1'))).toBe('body_mismatch');
    const { stats } = await verdictOf(await byName('update-foreign-add-email'), { detector: () => 'body_mismatch' });
    expect(stats.detectorUnrefused).toHaveLength(1);
    expect(stats.detectorUnrefused[0]).toContain('scenario update-foreign-add-email');
  });

  it('each declared class needs its own evidence from the inputs: without it the same difference is unclassified or another class', async () => {
    // D6b D-FIX-HOME: refused1-search is that class now (was D-CON-REFUSED-1); without its evidence from the world (the cached
    // home, or the world's cache of another shape) the same difference is unclassified.
    const r1 = await byName('refused1-search');
    expect((await verdictOf(r1)).verdict).toBe('D-FIX-HOME/contacts_search:cached-home-rediscovered');
    const noCache = await verdictOf(r1, { classifier: (c, old, neu, ctl, ev) => realClassifier(c, { ...old, origin: { ...old.origin, cachedBookUrl: null } }, neu, ctl, ev) });
    expect(noCache.verdict).toBe('unclassified');
    const noShape = await verdictOf(r1, { classifier: (c, old, neu, ctl, ev) => realClassifier({ ...c, state: { ...c.state, cache: 'valid' } }, old, neu, ctl, ev) });
    expect(noShape.verdict).toBe('unclassified');
    const r3 = await byName('refused3-get-dot');
    const unlisted = await verdictOf(r3, { classifier: (_c, old, neu) => classify({ ...old, origin: { ...old.origin, listed: [] } }, neu) });
    expect(unlisted.verdict).toBe('D-CON-REFUSED-2/card-get:path_unmatched:dot-item:none');
    const ne = await byName('update-noetag');
    const withTag = await verdictOf(ne, { classifier: (_c, old, neu) => classify({ ...old,
      requests: old.requests.map((q) => (q.method === 'GET' && q.answer !== null ? { ...q, answer: { ...q.answer, etag: '"e2"' } } : q)) }, neu) });
    expect(withTag.verdict).toBe('unclassified');
  });

  it('D-SCOPES never admits a synthesized-mode world, and needs its configuration', async () => {
    // Every DEFAULT random case: in synthesized mode (no declared configuration) no action is multi-scope.
    let synthesized = 0;
    let multi: { c: CaseSpec } | null = null;
    for (let i = 0; i < DEFAULT_SEEDS; i++) {
      const r = rng(SEEDS[i]! * 7919);
      for (let k = 0; k < DEFAULT_CASES_PER_SEED; k++) {
        const c = await genCase(r, k);
        for (const a of ['contact-writes', 'deletes']) {
          if (c.declared === null) { synthesized++; expect(scopeItems(c, a), c.label).toBeNull(); }
          else if (multi === null && c.tool === 'contacts_upsert' && a === 'contact-writes' && scopeItems(c, a) !== null) multi = { c };
        }
      }
    }
    expect(synthesized).toBeGreaterThan(1_000);
    expect(multi).not.toBeNull();
    // The same comparison with its configuration taken away (synthesized mode): never D-SCOPES.
    const { old, neu } = await compareCase(multi!.c, NO_FAULTS, new Stats());
    expect(scopesClass({ ...multi!.c, declared: null }, old, neu)).toBeNull();
  }, 600_000);

  it('teeth of the realistic matrix: a new side that refuses one cell\'s read fails the matrix assertion naming that cell', async () => {
    const stats = new Stats();
    const [form] = REALISTIC_FORMS[0]!;
    const mine = REALISTIC_OPS.map((op) => `scenario:${realisticCell(op, form)}`);
    for (const s of realisticFormScenarios().filter((x) => mine.includes(x.c.sub))) {
      await runScenario(s, stats, s.c.sub === `scenario:${realisticCell('contacts_get', form)}` ? { adapter: refuseOneRead() } : {});
    }
    expect(realisticProblems(stats).filter((p) => p.includes(`-${form}:`))).toEqual([`${realisticCell('contacts_get', form)}: unclassified`]);
  });
});

// VITE_DIFF_SIDE=tool (test/unit/gateway/tool-sides.ts): the new side is the service driven through the tool core. Everything
// above then runs unchanged against the same frozen old service with the same pinned numbers; this guard shows that calls DO
// go through runToolCore (a side that silently fell back to the facade for every call would pass the rest).
describe.runIf(TOOL_SIDE)('the tool side (VITE_DIFF_SIDE=tool) drives calls through the tool core', () => {
  it('routes at least five calls of the coverage scenarios through runToolCore', async () => {
    console.log(describeToolSide('contacts (every call of this file before the guard)'));
    resetToolSideStats();
    const s = new Stats();
    for (const sc of await coverageScenarios()) {
      await compareCase(sc.c, NO_FAULTS, s);
      if (toolSideStats().routedTotal >= 5) break;
    }
    console.log(describeToolSide('contacts'));
    expect(toolSideStats().routedTotal).toBeGreaterThanOrEqual(5);
  }, 120_000);
});
