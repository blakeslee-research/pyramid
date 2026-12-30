// SEC-76 / SEC-86 (GATEWAY-P4c plan §5(d), §5(e) step 7, §7 W4): the inspector framework of src/gateway/inspect.ts.
// The registry (malformed specs and duplicates refused at build; the production registry holds exactly ics-participants
// since D4c-calendar, empty before), running one inspector (fail closed on an unknown id, a missing gate decision, an
// oversize body, a throwing inspector, a malformed or asynchronous verdict, and a slow inspector; verdicts mapped to the
// closed C§10 refusals), what the
// inspector is shown (frozen, private copies), the forced-query values and the D4c-0 call state. Test inspectors are
// injected through the framework's own seam (createInspectorRegistry); the last block proves through the REAL handles
// and the REAL CalDAV declaration that the declared ics-participants inspector refuses a request with no recorded gate
// decision, and that the same request passes once a test inspector of that id is injected.
import { afterAll, describe, expect, it } from 'vitest';
import type { InspectedRequest, InspectionContext, InspectorSpec, OutboundDecision } from '../../../src/gateway/contract';
import { BridgeError } from '../../../src/core/errors';
import { realmIntact } from '../../../src/core/intrinsics';
import {
  type CheckedForInspection, createInspectorRegistry, forcedValuesFor, INSPECT_RULES, INSPECTOR_BUDGET_MS, INSPECTORS, type InspectionInputs,
  MAX_INSPECTED_BODY, MAX_INSPECTORS, NO_CALL_STATE, runInspector,
} from '../../../src/gateway/inspect';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { harness, rejection } from './canary-connector';

const REQ: CheckedForInspection = {
  route: 'event-create', method: 'PUT', pathname: '/1/calendars/home/a.ics', query: { x: ['1'] }, body: new TextEncoder().encode('BEGIN:VCALENDAR'),
};
const INPUTS: InspectionInputs = { outbound: null, self: [' Owner@Example.com '], snapshot: null, resolved: ['r1'], composed: ['c1'] };
const clock = (): (() => number) => { let t = 0; return () => t; };
const spec = (check: InspectorSpec['check'], o: Partial<InspectorSpec> = {}): InspectorSpec => ({ id: 'test-inspector', format: 'ics', needsOutbound: false, check, ...o });
const run = (s: InspectorSpec, req = REQ, inputs = INPUTS, now = clock()) => runInspector(createInspectorRegistry([s]), s.id, req, inputs, now);
const outcome = (o: ReturnType<typeof runInspector>) => (o.ok ? 'ok' : { code: o.error.code, reason: o.error.detail.reason, rule: o.rule });

describe('the registry', () => {
  it('the production registry holds exactly ics-participants (D4c-calendar), vcard-contact (D4c-contacts) and the six REST mail write inspectors (S2)', () => {
    expect(INSPECTORS.ids).toEqual([
      'ics-participants', 'vcard-contact', 'graph-flags-patch', 'graph-move', 'graph-draft-mime', 'gmail-modify', 'gmail-draft-create', 'gmail-empty-body',
    ]);
    expect(Object.isFrozen(INSPECTORS)).toBe(true);
  });

  it.each([
    ['a bad id', [spec(() => ({ ok: true }), { id: 'Bad Id' })]],
    ['a duplicate id', [spec(() => ({ ok: true })), spec(() => ({ ok: true }))]],
    ['an unknown format', [spec(() => ({ ok: true }), { format: 'xml' as 'ics' })]],
    ['needsOutbound not boolean', [spec(() => ({ ok: true }), { needsOutbound: 1 as unknown as boolean })]],
    ['check not a function', [{ id: 'x-y', format: 'ics', needsOutbound: false, check: 'yes' } as unknown as InspectorSpec]],
    ['parse not a function', [spec(() => ({ ok: true }), { parse: 1 as unknown as InspectorSpec['parse'] })]],
    ['not an array', 'nope' as unknown as InspectorSpec[]],
    ['too many', Array.from({ length: MAX_INSPECTORS + 1 }, (_, i) => spec(() => ({ ok: true }), { id: `i-${i}` }))],
  ] as [string, InspectorSpec[]][])('refuses %s at build', (_name, specs) => {
    expect(() => createInspectorRegistry(specs)).toThrow(BridgeError);
  });

  it('captures check once: changing the spec object afterwards changes nothing', () => {
    const s = { ...spec(() => ({ ok: true })) } as { -readonly [K in keyof InspectorSpec]: InspectorSpec[K] };
    const reg = createInspectorRegistry([s]);
    s.check = () => ({ ok: false, reason: 'forbidden_field' });
    expect(runInspector(reg, 'test-inspector', REQ, INPUTS, clock()).ok).toBe(true);
  });
});

describe('fail closed', () => {
  it('an unknown inspector id → internal{inspector_refused}', () => {
    expect(outcome(runInspector(INSPECTORS, 'json-body', REQ, INPUTS, clock()))).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'inspector_unknown' });   // D4c-contacts: vcard-contact is registered now; any other name stays unknown
    expect(outcome(runInspector(createInspectorRegistry([spec(() => ({ ok: true }))]), 'other-one', REQ, INPUTS, clock()))).toMatchObject({ rule: 'inspector_unknown' });
    expect(outcome(runInspector({ ids: ['test-inspector'] }, 'test-inspector', REQ, INPUTS, clock()))).toMatchObject({ rule: 'inspector_unknown' });   // a forged registry
  });

  it('needsOutbound without a recorded decision → internal{gate_missing}, and the inspector is not even called', () => {
    let called = false;
    const s = spec(() => { called = true; return { ok: true }; }, { needsOutbound: true });
    expect(outcome(run(s))).toEqual({ code: 'internal', reason: 'gate_missing', rule: 'inspector_gate_missing' });
    expect(called).toBe(false);
    expect(run(s, REQ, { ...INPUTS, outbound: { kind: 'email', recipients: [] } }).ok).toBe(true);
  });

  it('a body over the bound is refused unread', () => {
    let called = false;
    const s = spec(() => { called = true; return { ok: true }; });
    expect(outcome(run(s, { ...REQ, body: new Uint8Array(MAX_INSPECTED_BODY + 1) }))).toMatchObject({ reason: 'inspector_refused', rule: 'inspector_body_too_large' });
    expect(called).toBe(false);
  });

  it('a throwing inspector is refused', () => {
    expect(outcome(run(spec(() => { throw new Error('boom'); })))).toMatchObject({ reason: 'inspector_refused', rule: 'inspector_threw' });
  });

  it.each([
    ['undefined', undefined], ['null', null], ['true', true], ['{ok:"yes"}', { ok: 'yes' }], ['{ok:true,extra}', { ok: true, reason: 'x' }],
    ['{ok:false} without a reason', { ok: false }], ['an unknown reason', { ok: false, reason: 'nope' }], ['a Promise', Promise.resolve({ ok: true })],
    ['an array', [{ ok: true }]], ['{ok:1}', { ok: 1 }],
  ])('a malformed verdict (%s) is refused', (_n, v) => {
    expect(outcome(run(spec(() => v as never)))).toMatchObject({ code: 'internal', reason: 'inspector_refused', rule: 'inspector_verdict' });
  });

  it(`an inspector that runs past ${INSPECTOR_BUDGET_MS} ms is refused, even when it approves`, () => {
    let t = 0;
    const now = (): number => t;
    expect(outcome(run(spec(() => { t += INSPECTOR_BUDGET_MS + 1; return { ok: true }; }), REQ, INPUTS, now))).toMatchObject({ rule: 'inspector_slow' });
    t = 0;
    expect(run(spec(() => { t += INSPECTOR_BUDGET_MS; return { ok: true }; }), REQ, INPUTS, now).ok).toBe(true);
    const broken = (): number => NaN;
    expect(outcome(run(spec(() => ({ ok: true })), REQ, INPUTS, broken))).toMatchObject({ rule: 'inspector_slow' });
  });
});

describe('verdicts map to the closed refusals', () => {
  it('participant_mismatch → gate_refused{participant_mismatch}; every other refusal → internal{inspector_refused}', () => {
    expect(outcome(run(spec(() => ({ ok: false, reason: 'participant_mismatch' }))))).toEqual({ code: 'gate_refused', reason: 'participant_mismatch', rule: 'participant_mismatch' });
    for (const reason of ['forbidden_field', 'forbidden_destination', 'body_mismatch', 'unparseable'] as const) {
      expect(outcome(run(spec(() => ({ ok: false, reason }))))).toEqual({ code: 'internal', reason: 'inspector_refused', rule: reason });
    }
    expect(run(spec(() => ({ ok: true }))).ok).toBe(true);
  });

  it('the rules list is closed and contains every rule produced', () => {
    expect(new Set(INSPECT_RULES).size).toBe(INSPECT_RULES.length);
  });
});

describe('what the inspector is shown', () => {
  it('a frozen request with private copies; normalized self; fresh sets each run', () => {
    let seenReq: InspectedRequest | null = null;
    let seenCx: InspectionContext | null = null;
    const s = spec((req, cx) => {
      seenReq = req;
      seenCx = cx;
      req.body!.fill(0);
      (cx.resolved as Set<string>).add('injected');
      return { ok: true };
    });
    const reg = createInspectorRegistry([s]);
    runInspector(reg, s.id, REQ, INPUTS, clock());
    expect(new TextDecoder().decode(REQ.body!)).toBe('BEGIN:VCALENDAR');   // the caller's bytes are untouched
    expect(Object.isFrozen(seenReq)).toBe(true);
    expect(Object.isFrozen(seenReq!.query)).toBe(true);
    expect(Object.isFrozen(seenReq!.query.x)).toBe(true);
    expect(seenReq!.path).toBe('/1/calendars/home/a.ics');
    expect([...seenCx!.self]).toEqual(['owner@example.com']);
    expect([...seenCx!.composed]).toEqual(['c1']);
    runInspector(reg, s.id, REQ, INPUTS, clock());
    expect([...seenCx!.resolved]).toEqual(['r1', 'injected']);   // the earlier run's set …
    let second: InspectionContext | null = null;
    runInspector(createInspectorRegistry([spec((_r, cx) => { second = cx; return { ok: true }; })]), 'test-inspector', REQ, INPUTS, clock());
    expect([...second!.resolved]).toEqual(['r1']);                 // … never reaches a later run
  });
});

describe('S2: the composed-draft and thread-reference members of the inspection context', () => {
  const DRAFT = new TextEncoder().encode('Subject: hi\r\n\r\nbody\r\n');
  const capture = (inputs: InspectionInputs): InspectionContext => {
    let seen: InspectionContext | null = null;
    runInspector(createInspectorRegistry([spec((_r, cx) => { seen = cx; return { ok: true }; })]), 'test-inspector', REQ, inputs, clock());
    return seen!;
  };

  it('runInspector always supplies both, frozen; without drafts or threads in the inputs both answer false', () => {
    const cx = capture(INPUTS);
    expect(typeof cx.composedDraft).toBe('function');
    expect(typeof cx.threadRefOk).toBe('function');
    expect(Object.isFrozen(cx.composedDraft)).toBe(true);
    expect(cx.composedDraft!(DRAFT)).toBe(false);
    expect(cx.threadRefOk!('18c2f0a1b2c3d4e5')).toBe(false);
  });

  it('composedDraft is byte equality with a draft of the call: a copy of the same bytes matches, one byte off or longer does not', () => {
    const cx = capture({ ...INPUTS, composedDrafts: [DRAFT] });
    expect(cx.composedDraft!(new Uint8Array(DRAFT))).toBe(true);
    const off = new Uint8Array(DRAFT);
    off[0] = off[0]! ^ 1;
    expect(cx.composedDraft!(off)).toBe(false);
    expect(cx.composedDraft!(new Uint8Array([...DRAFT, 0x0a]))).toBe(false);
    expect(cx.composedDraft!(DRAFT.subarray(1))).toBe(false);
    for (const v of [null, 'Subject: hi', [...DRAFT], new Uint16Array(4), DRAFT.buffer]) expect(cx.composedDraft!(v as never)).toBe(false);
  });

  it('the drafts are private copies: changing the caller\'s array or bytes after the run starts changes nothing', () => {
    const mine = new Uint8Array(DRAFT);
    const list = [mine];
    const cx = capture({ ...INPUTS, composedDrafts: list });
    mine[0] = 0;
    list.push(new Uint8Array([1, 2, 3]));
    expect(cx.composedDraft!(DRAFT)).toBe(true);
    expect(cx.composedDraft!(new Uint8Array([1, 2, 3]))).toBe(false);
  });

  it('threadRefOk answers exactly the recorded references, compared as strings', () => {
    const cx = capture({ ...INPUTS, threadRefs: ['18c2f0a1b2c3d4e5'] });
    expect(cx.threadRefOk!('18c2f0a1b2c3d4e5')).toBe(true);
    for (const v of ['18C2F0A1B2C3D4E5', '18c2f0a1b2c3d4e', ' 18c2f0a1b2c3d4e5', 1, null]) expect(cx.threadRefOk!(v as never)).toBe(false);
  });

  it('NO_CALL_STATE supplies neither member (so a draft route is refused by its inspector)', () => {
    expect('composedDrafts' in NO_CALL_STATE).toBe(false);
    expect('threadRefs' in NO_CALL_STATE).toBe(false);
  });
});

describe('the D4c-0 call state and forced values', () => {
  it('NO_CALL_STATE: no decision, no snapshot, nothing resolved or composed; frozen', () => {
    expect([NO_CALL_STATE.outbound(), NO_CALL_STATE.snapshot(), NO_CALL_STATE.resolved(), NO_CALL_STATE.composed()]).toEqual([null, null, [], []]);
    expect(Object.isFrozen(NO_CALL_STATE)).toBe(true);
  });

  it.each([
    [null, {}],
    [{ kind: 'email', recipients: ['a@example.com'] }, {}],
    [{ kind: 'attendee', mode: 'write', allowed: [], notify: true }, { 'calendar.sendUpdates': 'all' }],
    [{ kind: 'attendee', mode: 'write', allowed: [], notify: false }, { 'calendar.sendUpdates': 'none' }],
    [{ kind: 'attendee', mode: 'respond', allowed: [], notify: true }, { 'calendar.sendUpdates': 'none' }],
  ] as [OutboundDecision | null, object][])('forcedValuesFor(%j) = %j', (o, expected) => {
    expect(forcedValuesFor(o)).toEqual(expected);
  });
});

describe('through the real handles and the real CalDAV declaration', () => {
  it('event-create declares ics-participants, registered since D4c-calendar: without a recorded decision the real inspector refuses (gate_missing), nothing sent', async () => {
    const t = harness({ decl: CONNECTOR_DECLS['icloud-calendar'], imap: null });
    const e = await rejection(t.h.http({
      route: 'event-create', method: 'PUT', host: 'p42-caldav.icloud.com', path: '/123/calendars/home/NEW.ics',
      headers: { 'content-type': 'text/calendar; charset=utf-8', 'if-none-match': '*' }, body: 'BEGIN:VCALENDAR',
    }));
    expect({ code: e.code, reason: e.detail.reason }).toEqual({ code: 'internal', reason: 'gate_missing' });
    expect(t.egress.calls).toBe(0);
    expect(t.lines.map((l) => JSON.parse(l))).toEqual([{ level: 'warn', event: 'upstream', cid: 'cid-canary-0001', route: 'event-create', code: 'gate_missing', reason: 'inspector_gate_missing' }]);
  });

  it('the same request passes once a test inspector of that id is injected through the seam', async () => {
    const reg = createInspectorRegistry([{ id: 'ics-participants', format: 'ics', needsOutbound: false, check: () => ({ ok: true }) }]);
    const t = harness({ decl: CONNECTOR_DECLS['icloud-calendar'], imap: null, inspectors: reg });
    await t.h.http({
      route: 'event-create', method: 'PUT', host: 'p42-caldav.icloud.com', path: '/123/calendars/home/NEW.ics',
      headers: { 'content-type': 'text/calendar; charset=utf-8', 'if-none-match': '*' }, body: 'BEGIN:VCALENDAR',
    });
    expect(t.egress.calls).toBe(1);
  });
});

// =====================================================================================================================
// D4c-0 review (B-F2): the inspector's body is its own copy of the checker's copy, examined without running any code of
// the object it is handed.
describe('the inspector body (B-F2)', () => {
  it('a genuine body is copied for the inspector: its own buffer, exactly the view\'s window, and nothing it does reaches the original', () => {
    const backing = new TextEncoder().encode('xxBEGIN:VCALENDARyy');
    const body = new Uint8Array(backing.buffer, 2, 15);
    let seen: Uint8Array | null = null;
    const s = spec((r) => { seen = r.body; r.body!.fill(0x5a); return { ok: true }; });
    expect(run(s, { ...REQ, body }).ok).toBe(true);
    expect(seen).not.toBe(body);
    expect(seen!.buffer).not.toBe(backing.buffer);
    expect(seen!.byteLength).toBe(15);
    expect(new TextDecoder().decode(backing)).toBe('xxBEGIN:VCALENDARyy');
  });

  it('a body that is not a genuine Uint8Array is refused before the inspector runs, without running any of its code', () => {
    let ran = 0;
    let called = false;
    class Sub extends Uint8Array {
      override get byteLength(): number { ran++; return 1; }
      override slice(): Uint8Array<ArrayBuffer> { ran++; return new TextEncoder().encode('benign') as Uint8Array<ArrayBuffer>; }
    }
    const s = spec(() => { called = true; return { ok: true }; });
    for (const body of [new Sub(4), new Proxy(new Uint8Array(4), { get: () => { ran++; return 1; } }), Object.setPrototypeOf(new Uint16Array(2), Uint8Array.prototype)]) {
      expect(outcome(run(s, { ...REQ, body: body as Uint8Array }))).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'inspector_body_malformed' });
    }
    const detached = new Uint8Array(4);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    expect(outcome(run(s, { ...REQ, body: detached }))).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'inspector_body_malformed' });
    expect(ran).toBe(0);
    expect(called).toBe(false);
    expect(INSPECT_RULES).toContain('inspector_body_malformed');
  });

  it('the size bound reads the internal length, not an own or inherited byteLength', () => {
    let called = false;
    const big = new Uint8Array(MAX_INSPECTED_BODY + 1);
    Object.defineProperty(big, 'byteLength', { value: 1 });
    expect(outcome(run(spec(() => { called = true; return { ok: true }; }), { ...REQ, body: big }))).toMatchObject({ rule: 'inspector_body_too_large' });
    expect(called).toBe(false);
  });
});

// =====================================================================================================================
// D4c-mail-1 (plan §2.9 item 3): the framework decides with the CAPTURED built-ins. Each case replaces a live built-in a
// connector could reach, runs the framework inside the swap window, restores it in a `finally`, and checks the outcome.
describe('D4c-mail-1: the framework\'s decisions use the captured built-ins', () => {
  afterAll(() => expect(realmIntact()).toEqual({ intact: true }));

  function swapped<T, H extends object>(holder: H, key: keyof H, replacement: unknown, body: () => T): T {
    const original = holder[key];
    (holder as Record<PropertyKey, unknown>)[key as PropertyKey] = replacement;
    try {
      return body();
    } finally {
      (holder as Record<PropertyKey, unknown>)[key as PropertyKey] = original;
    }
  }

  it('with Object.keys lying, a verdict with an extra key is still refused (inspector_verdict)', () => {
    const realKeys = Object.keys;
    const lying = (o: object): string[] => realKeys(o).filter((k) => k !== 'extra');
    const o = swapped(Object, 'keys', lying, () => run(spec(() => ({ ok: true, extra: 1 }) as never)));
    expect(outcome(o)).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'inspector_verdict' });
  });

  it('a verdict whose `ok` is a getter is refused, unrun (only own data properties count)', () => {
    let runs = 0;
    const v = Object.defineProperty({}, 'ok', { get: () => { runs++; return true; }, enumerable: true });
    expect(outcome(run(spec(() => v as never)))).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'inspector_verdict' });
    expect(runs).toBe(0);
  });

  it('with Set.prototype.has answering true, an unknown refusal reason is still not a contract verdict', () => {
    const o = swapped(Set.prototype, 'has', () => true, () => run(spec(() => ({ ok: false, reason: 'made_up' }) as never)));
    expect(outcome(o)).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'inspector_verdict' });
  });

  it('with WeakMap.prototype.get answering an approving inspector, an unregistered registry still finds nothing', () => {
    const forged = new Map([['test-inspector', { id: 'test-inspector', format: 'ics', needsOutbound: false, check: () => ({ ok: true }) }]]);
    const fake = Object.freeze({ ids: Object.freeze(['test-inspector']) });
    const o = swapped(WeakMap.prototype, 'get', () => forged, () => runInspector(fake, 'test-inspector', REQ, INPUTS, clock()));
    expect(outcome(o)).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'inspector_unknown' });
  });

  it('with Map.prototype.get answering another spec, a registry still runs only its own inspector', () => {
    const reg = createInspectorRegistry([spec(() => ({ ok: false, reason: 'forbidden_field' }))]);
    const approving = { id: 'test-inspector', format: 'ics', needsOutbound: false, check: () => ({ ok: true }) };
    const o = swapped(Map.prototype, 'get', () => approving, () => runInspector(reg, 'test-inspector', REQ, INPUTS, clock()));
    expect(outcome(o)).toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'forbidden_field' });
  });

  it('with Array.isArray answering false and RegExp.prototype.exec matching anything, a malformed registry is still refused', () => {
    expect(() => swapped(Array, 'isArray', () => false, () => createInspectorRegistry([]))).not.toThrow();
    const realIsArray = Array.isArray;
    expect(() => swapped(Array, 'isArray', () => true, () => createInspectorRegistry('nope' as never))).toThrow(BridgeError);
    expect(realIsArray('nope')).toBe(false);
    expect(() => swapped(RegExp.prototype, 'exec', () => [''], () => createInspectorRegistry([spec(() => ({ ok: true }), { id: 'Bad Id' })]))).toThrow(BridgeError);
    expect(() => swapped(Set.prototype, 'has', () => true, () => createInspectorRegistry([spec(() => ({ ok: true }), { format: 'xml' as 'ics' })]))).toThrow(BridgeError);
  });

  it('with Object.freeze replaced by the identity, what the inspector is shown is still frozen', () => {
    let shown: { req: InspectedRequest; cx: InspectionContext } | null = null;
    swapped(Object, 'freeze', <T>(x: T): T => x, () => run(spec((req, cx) => { shown = { req, cx }; return { ok: true }; })));
    const s = shown! as { req: InspectedRequest; cx: InspectionContext };
    expect(Object.isFrozen(s.req) && Object.isFrozen(s.req.query) && Object.isFrozen(s.req.query.x) && Object.isFrozen(s.cx)).toBe(true);
  });
});
