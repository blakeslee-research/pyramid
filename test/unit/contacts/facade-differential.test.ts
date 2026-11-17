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
import {
  type Adapter, type CaseSpec, classify, compareCase, CORE_FORMS, coverageScenarios, DECLARED_CLASSES, DECLARED_SHAPES, type DeclaredId,
  DEFAULT_CASES_PER_SEED, describeStats, detectInspectorRule, errorOutcome, EXPECTED_ERRORS, EXPECTED_OUTCOMES, expectedOutcome, FULL_CASES_PER_CHUNK,
  FULL_CHUNKS_PER_SEED, genBook, NO_FAULTS, plannedSize, realisticCell, realisticFormScenarios, REALISTIC_FORMS, REALISTIC_OPS, rng, runDefaultSeed,
  runRandomChunk, runScenario, type Scenario, SEEDS, Stats, vcard,
} from './differential-harness';
import { vcardContactInspector } from '../../../src/categories/contacts/inspect';
import { VCardDoc } from '../../../src/protocols/vcard/vcard';
import { applyFields, validateFields } from '../../../src/protocols/vcard/vcard-map';

const ENV = (import.meta as { env?: Record<string, string | undefined> }).env ?? {};
const FULL = ENV.VITE_CON_DIFF_FULL === '1';
const DEFAULT_SEEDS = 3;

const SHAPE_KEYS: readonly string[] = (Object.keys(DECLARED_SHAPES) as DeclaredId[]).flatMap((id) => DECLARED_SHAPES[id].map((x) => `${id}/${x}`));
const shapeCounts = (s: Stats): Record<string, number> => Object.fromEntries(SHAPE_KEYS.map((k) => [k, s.declaredShapes.get(k) ?? 0]).filter(([, v]) => v !== 0));

/** DEFAULT pins (literal; re-derived from the generator by 'the budgets' sizes'). */
const DEFAULT_PIN = { random: 1_441, scenarios: 781, comparisons: 2_222 };
/** Every non-zero declared shape of the DEFAULT budget (every other shape of DECLARED_SHAPES is pinned at zero, among them
 *  every D-CON-INSPECTED and D-CON-C1ETAG shape). */
const DEFAULT_DECLARED: Readonly<Record<string, number>> = {
  'D-CON-REFUSED-1/book-list:path_unmatched:other-home:none': 4, 'D-CON-REFUSED-1/book-list:path_unmatched:other-home:breaker-open': 1,
  'D-CON-REFUSED-1/book-list:path_unmatched:other-home:breaker-check-failed': 2, 'D-CON-REFUSED-1/book-list:path_unmatched:other-home:breaker-reset-deferred': 1,
  'D-CON-REFUSED-1/book-list:path_unmatched:other-home:deadline-passed': 1,
  'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:none': 4, 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:breaker-open': 1,
  'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:breaker-check-failed': 1, 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:breaker-reset-deferred': 1,
  'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:deadline-passed': 1, 'D-CON-REFUSED-2/card-get:path_encoded_control:encoded-control:none': 1,
  'D-CON-REFUSED-2/card-get:path_percent_invalid:R2a:none': 1, 'D-CON-REFUSED-2/card-get:path_percent_invalid:R2b:none': 1,
  'D-CON-REFUSED-2/card-get:path_percent_invalid:R2c:none': 1, 'D-CON-REFUSED-2/card-get:path_double_encoding:R4a:none': 1,
  'D-CON-REFUSED-2/card-get:path_double_encoding:R4b:none': 1, 'D-CON-REFUSED-2/card-get:path_double_encoding:R4c:none': 1,
  'D-CON-REFUSED-2/card-get:path_double_encoding:R4d:none': 1,
  'D-CON-REFUSED-3/card-get:path_unmatched:dot-item:none': 4, 'D-CON-REFUSED-3/card-get:path_encoded_control:encoded-control:none': 1,
  'D-CON-REFUSED-3/card-get:path_percent_invalid:R2a:none': 1, 'D-CON-REFUSED-3/card-get:path_percent_invalid:R2b:none': 1,
  'D-CON-REFUSED-3/card-get:path_percent_invalid:R2c:none': 1, 'D-CON-REFUSED-3/card-get:path_double_encoding:R4a:none': 3,
  'D-CON-REFUSED-3/card-get:path_double_encoding:R4b:none': 1, 'D-CON-REFUSED-3/card-get:path_double_encoding:R4c:none': 1,
  'D-CON-REFUSED-3/card-get:path_double_encoding:R4d:none': 1,
  'D-CON-REDIRECT/card-create:redirect_refused': 8, 'D-CON-REDIRECT/card-put:redirect_refused': 13, 'D-CON-REDIRECT/card-delete:redirect_refused': 9,
  'D-CON-NOETAG/contacts_upsert:etag_missing': 5, 'D-CON-NOETAG/contacts_delete:etag_missing': 7,
  'D-CON-CEILING/multiget:requests_capped': 1,
};
/** card-put bodies of the old side read by the real inspector (every one approved) and the independent detector. */
const DEFAULT_INSPECTED = 270;
/** FULL pins per seed: comparisons (40,092 in all; measured 322 s for the four processes), the non-zero declared shapes
 *  (random cases only: no REFUSED shape, which only the scenarios' names reach), and the card-put bodies inspected. */
const FULL_PER_SEED: readonly number[] = [9_999, 10_060, 9_939, 10_094];
const fullShapes = (create: number, put: number, del: number, upsert: number, delete_: number): Record<string, number> => ({
  'D-CON-REDIRECT/card-create:redirect_refused': create, 'D-CON-REDIRECT/card-put:redirect_refused': put, 'D-CON-REDIRECT/card-delete:redirect_refused': del,
  'D-CON-NOETAG/contacts_upsert:etag_missing': upsert, 'D-CON-NOETAG/contacts_delete:etag_missing': delete_,
});
const FULL_DECLARED_PER_SEED: readonly Record<string, number>[] = [fullShapes(6, 10, 8, 28, 39), fullShapes(8, 10, 9, 40, 43), fullShapes(2, 7, 9, 35, 50),
  fullShapes(2, 7, 6, 35, 47)];
const FULL_INSPECTED_PER_SEED: readonly number[] = [604, 674, 597, 583];

/** Scenarios that must be EQUAL (and whether the old side succeeds), and the declared shape each declared scenario takes. */
const EQUAL_CONTROLS: readonly (readonly [string, boolean])[] = [
  ['search-cache-valid', true], ['search-odd-listing', true], ['search-oversized-batch', true], ['get-foreign', true], ['create-new', true],
  ['update-foreign-add-email', true], ['update-foreign-remove-email', false], ['update-c1-etag', true], ['update-latin1-etag', false], ['delete-own', true],
  ['refused3-search', true], ['guard-search', true], ['percent-search', true],
];
const DECLARED_SCENARIOS: readonly (readonly [string, string])[] = [
  ['refused1-search', 'D-CON-REFUSED-1/book-list:path_unmatched:other-home:none'],
  ['refused1-breaker-open', 'D-CON-REFUSED-1/book-list:path_unmatched:other-home:breaker-open'],
  ['refused1-breaker-older-credential', 'D-CON-REFUSED-1/book-list:path_unmatched:other-home:breaker-reset-deferred'],
  ['refused1-deadline-passed', 'D-CON-REFUSED-1/book-list:path_unmatched:other-home:deadline-passed'],
  ['refused2-get-dot', 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:none'],
  ['refused2-breaker-open', 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:breaker-open'],
  ['refused2-deadline-passed', 'D-CON-REFUSED-2/card-get:path_unmatched:dot-item:deadline-passed'],
  ['refused3-get-dot', 'D-CON-REFUSED-3/card-get:path_unmatched:dot-item:none'],
  ['update-noetag', 'D-CON-NOETAG/contacts_upsert:etag_missing'], ['delete-noetag', 'D-CON-NOETAG/contacts_delete:etag_missing'],
  ['ceiling-first-sync', 'D-CON-CEILING/multiget:requests_capped'],
];
function scenarioProblems(s: Stats): string[] {
  const out: string[] = [];
  const v = (n: string): { verdict: string; oldOk: boolean } | undefined => s.scenarioVerdicts.get(n);
  for (const [n, ok] of EQUAL_CONTROLS) {
    const x = v(n);
    if (x === undefined || x.verdict !== 'equal' || x.oldOk !== ok) out.push(`${n}: ${x === undefined ? 'missing' : `${x.verdict}, old ${x.oldOk ? 'ok' : 'error'}`}`);
  }
  for (const [n, shape] of DECLARED_SCENARIOS) if (v(n)?.verdict !== shape) out.push(`${n}: ${v(n)?.verdict ?? 'missing'} (expected ${shape})`);
  return out;
}
/** Every realistic cell equal, and the core forms successful on the old side. */
export function realisticProblems(s: Stats): string[] {
  const out: string[] = [];
  for (const [form] of REALISTIC_FORMS) {
    for (const op of REALISTIC_OPS) {
      const x = s.scenarioVerdicts.get(realisticCell(op, form));
      if (x === undefined || x.verdict !== 'equal') out.push(`${realisticCell(op, form)}: ${x?.verdict ?? 'missing'}`);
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
    expect(shapeCounts(all)).toEqual(DEFAULT_DECLARED);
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
        expect(shapeCounts(s)).toEqual(FULL_DECLARED_PER_SEED[i]);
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
    const r1 = await byName('refused1-search');
    expect((await verdictOf(r1)).verdict).toBe('D-CON-REFUSED-1/book-list:path_unmatched:other-home:none');
    const noCache = await verdictOf(r1, { classifier: (_c, old, neu) => classify({ ...old, origin: { ...old.origin, cachedBookUrl: null } }, neu) });
    expect(noCache.verdict).toBe('unclassified');
    const r3 = await byName('refused3-get-dot');
    const unlisted = await verdictOf(r3, { classifier: (_c, old, neu) => classify({ ...old, origin: { ...old.origin, listed: [] } }, neu) });
    expect(unlisted.verdict).toBe('D-CON-REFUSED-2/card-get:path_unmatched:dot-item:none');
    const ne = await byName('update-noetag');
    const withTag = await verdictOf(ne, { classifier: (_c, old, neu) => classify({ ...old,
      requests: old.requests.map((q) => (q.method === 'GET' && q.answer !== null ? { ...q, answer: { ...q.answer, etag: '"e2"' } } : q)) }, neu) });
    expect(withTag.verdict).toBe('unclassified');
  });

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
