// The `ics-participants` inspector (src/categories/calendar/inspect.ts; GATEWAY-CONTRACTS C§23.6; SEC-86).
//
// What is proven here:
//  1. SEC-86's listed cases at the inspector (the co-invitee response passes; a response that alters another attendee's
//     status is refused; a lying body is refused), and the framework's mapping of the refusal (src/gateway/inspect.ts).
//  2. Every write body of the recorded scenarios (test/fixtures/equivalence/d3-golden.json) is rebuilt with the real
//     builders and edit functions, proven byte-identical to the recording by its length and sha-256, and passes with the
//     decision the old code would record for it.
//  3. A seeded corpus of server events (owner as organizer, owner as invitee, many attendees, delegated attendees, group
//     addresses, statuses in odd forms, folded lines, overrides) edited by the real src/protocols/ical functions with the
//     real gate (create, update in each scope, delete of one occurrence, respond to a series and to one instance): every
//     body the old code would have written passes.
//  4. Hostile bodies and smuggling attempts: each is refused with its closed reason, or handled as documented.
//  5. Respond mode: co-invitee status changes, removed and added attendees, the owner's own status, overrides.
//  6. Parse output, totality, determinism, and that nothing touches the iCalendar library's time-zone service.
//  7. Hidden line breaks: text after one passes unless it is a hidden BEGIN (whatever follows it) or a participant line
//     that carries an address (every break character, every field, both directions of both tests, the alarm a hidden
//     BEGIN could keep open, and what a hidden END can and cannot move, shown with a reader that splits at the breaks);
//     in the plain and in the fold reading (a reader that splits at hidden breaks and then unfolds joins pieces: the
//     three reviewed reproductions through the real builders, telephone and SIP addresses, seams, whole fold runs and
//     real folds, and the harmless folds that pass).
//  8. Deep nesting: depth costs memory, not call stack (5,000 and 100,000 nested components).
//  9. Linear work, pinned by two deterministic counters (the inspector's work meter and the calls of the captured
//     built-ins), never a clock: twice the input costs less than 2.2 times the work (the fold reading's densest shapes
//     included, at a bound of 10 steps per byte). The parameter cap: a line over it is never shown to the iCalendar
//     library (its calls counted), and the cap counts parameters exactly as the library does (compared on the shapes
//     that defeat simpler counts, and on random lines).
// 10. Every refusal that is stricter than the old code, each with its closed reason, beside the old check passing it.
// 11. An extended corpus through the real builders and edit functions: hidden breaks in typed and in server text,
//     nesting, a participant repeated with two statuses; every refusal in it is one of the declared hidden lines.
// Special characters are built from code points (no raw control or invisible character in this file).
import ICAL from 'ical.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { icsParticipantsInspector as S } from '../../../../src/categories/calendar/inspect';
import { normalizeAddress } from '../../../../src/core/address';
import { sha256Hex } from '../../../../src/core/crypto';
import { BridgeError } from '../../../../src/core/errors';
import { policyOfConfig, type GateView } from '../../../../src/core/gate';
import type { InspectedRequest, InspectionContext, Json, OutboundDecision } from '../../../../src/gateway/contract';
import { createInspectorRegistry, runInspector } from '../../../../src/gateway/inspect';
import { assertParticipants, buildNewEvent, editEvent, type BuildContext, type CreateFields, type EditOutcome, type EditRequest } from '../../../../src/protocols/ical/ical-map';
import { parseIcs, withZones } from '../../../../src/protocols/ical/recurrence';
import { testConfig } from '../../../fakes/test-deps';
import { APPLE_INVITATION, BERLIN_VTIMEZONE, PLAIN, PLAIN_WITH_EMAIL_ALARM, WEEKLY_DST } from '../../../fixtures/ical/events';

/** Calls of the captured built-ins (src/core/intrinsics.ts) since the counter was last reset: the second work counter of
 *  section 9. Every function the module exports is replaced by a pass-through that counts the call (same arguments, same
 *  result, same exception), so nothing else in this file behaves differently. */
const BUILTIN_CALLS = vi.hoisted(() => ({ n: 0 }));
vi.mock('../../../../src/core/intrinsics', async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>();
  const counted: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(real)) {
    counted[name] = typeof value !== 'function' ? value : (...args: unknown[]): unknown => {
      BUILTIN_CALLS.n++;
      return (value as (...a: unknown[]) => unknown)(...args);
    };
  }
  return counted;
});

// ---------------------------------------------------------------------------------------------------------------------
// Characters and builders

const ch = (n: number): string => String.fromCharCode(n);
const CR = ch(13);
const LF = ch(10);
const CRLF = CR + LF;
const TAB = ch(9);
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

const cal = (...lines: string[]): string => ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//test//EN', ...lines, 'END:VCALENDAR'].join(CRLF) + CRLF;
const vevent = (...lines: string[]): string[] => [
  'BEGIN:VEVENT', 'UID:T-1', 'DTSTAMP:20261101T080000Z', 'DTSTART:20261120T100000Z', 'DTEND:20261120T110000Z', ...lines, 'END:VEVENT',
];
/** RFC 5545 folding at 75 characters with CRLF and a space (or a tab). */
function fold(line: string, ws = ' '): string {
  if (line.length <= 75) return line;
  const parts = [line.slice(0, 75)];
  for (let i = 75; i < line.length; i += 74) parts.push(ws + line.slice(i, i + 74));
  return parts.join(CRLF);
}

const CFG = testConfig();
const SELF = [...CFG.selfAddresses];
const FRIEND = 'friend@example.org';
const NOW = Date.UTC(2026, 10, 11, 12, 0, 0);
const REQ_PATH = '/123/calendars/home/T-1.ics';

const decision = (mode: 'write' | 'respond', allowed: readonly string[], notify = true): OutboundDecision => ({ kind: 'attendee', mode, allowed: [...allowed], notify });
function cxOf(outbound: OutboundDecision | null, snapshot: Json | null = null): InspectionContext {
  return { outbound, self: new Set(SELF), snapshot, resolved: new Set(), composed: new Set() };
}
const writeCx = (allowed: readonly string[]): InspectionContext => cxOf(decision('write', allowed));
const respondCx = (snapshotText: string, allowed: readonly string[] = []): InspectionContext =>
  cxOf(decision('respond', allowed, true), S.parse!(enc(snapshotText)));
function reqOf(body: string | Uint8Array | null, route = 'event-put'): InspectedRequest {
  return { route, method: 'PUT', path: REQ_PATH, query: {}, body: typeof body === 'string' ? enc(body) : body };
}
const check = (body: string | Uint8Array | null, cx: InspectionContext): unknown => S.check(reqOf(body), cx);
const OK = { ok: true };
const NO = (reason: string): unknown => ({ ok: false, reason });

/** The old service's edit: parse, then editEvent inside the time-zone wrapper (calendar-service-head.ts runEdit). */
function runEdit(original: string, req: EditRequest, ctx: BuildContext): EditOutcome {
  const root = parseIcs(original);
  const y = new Date(ctx.nowMs).getUTCFullYear();
  return withZones(root, { fromYear: y - 1, toYear: y + 2 }, () => editEvent(root, req, ctx));
}
const configCtx = (): BuildContext => ({ cfg: CFG, nowMs: NOW, gate: { policy: policyOfConfig(CFG), selfAddresses: CFG.selfAddresses } });
/**
 * The build context that produces the invitation responses below. Today's editEvent applies gate rule 3 (every existing
 * participant allowlisted) BEFORE rule 4 even for a response (src/protocols/ical/ical-map.ts editEvent), so the old code
 * refuses to answer an invitation that has a co-invitee outside the allowlist. To obtain the bytes it writes for such an
 * event, the co-invitees are allowlisted HERE; the inspector never sees an allowlist in respond mode (it compares with the
 * snapshot), so to it they are co-invitees nobody allowlisted.
 */
const inviteCtx = (): BuildContext => ({ cfg: CFG, nowMs: NOW, gate: {
  policy: { draftOnly: false, allowlist: { set: new Set(['owner@icloud.com', FRIEND, 'co@evil.example', 'co2@other.example', 'a@x.example']), invalid: false } },
  selfAddresses: CFG.selfAddresses,
} });
/** The decision the category records for a write (C§23.4): allowed = the exact set assertParticipants was given. */
const decisionFor = (mode: 'write' | 'respond', expected: ReadonlySet<string>): OutboundDecision => decision(mode, [...expected]);

afterEach(() => { vi.restoreAllMocks(); });

// =====================================================================================================================
// 1. SEC-86's cases

/** An invitation to the owner from an allowlisted organizer, with a co-invitee who is NOT allowlisted, recurring, with an
 *  override in which the co-invitee declined. */
const INVITE = cal(
  ...vevent(
    'RRULE:FREQ=WEEKLY;COUNT=8',
    'ORGANIZER;CN=Friend:mailto:friend@example.org',
    'ATTENDEE;CN=Friend;PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:friend@example.org',
    'ATTENDEE;CN=Owner;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@me.com',
    'ATTENDEE;CN="Co, Invitee";PARTSTAT=ACCEPTED:mailto:co@evil.example',
    'ATTENDEE;PARTSTAT=TENTATIVE:mailto:co2@other.example',
  ).map((l) => l.replace('DTSTART:20261120T100000Z', 'DTSTART:20261102T100000Z').replace('DTEND:20261120T110000Z', 'DTEND:20261102T110000Z')),
  ...vevent(
    'RECURRENCE-ID:20261109T100000Z',
    'ORGANIZER;CN=Friend:mailto:friend@example.org',
    'ATTENDEE;CN=Friend;PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:friend@example.org',
    'ATTENDEE;CN=Owner;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@me.com',
    'ATTENDEE;CN="Co, Invitee";PARTSTAT=DECLINED:mailto:co@evil.example',
    'ATTENDEE;PARTSTAT=TENTATIVE:mailto:co2@other.example',
  ).map((l) => l.replace('DTSTART:20261120T100000Z', 'DTSTART:20261109T100000Z').replace('DTEND:20261120T110000Z', 'DTEND:20261109T110000Z')),
);

/** Replaces `from` by `to` in `s`, failing if nothing changed (so a mutation can never silently test the original). */
function swap(s: string, from: string | RegExp, to: string): string {
  const out = s.replace(from, to);
  expect(out, `mutation ${String(from)} did not apply`).not.toBe(s);
  return out;
}
/** Applies `f` to the text after the last BEGIN:VEVENT only (the newest override, which ical.js appends last). */
function inLastVevent(s: string, f: (tail: string) => string): string {
  const i = s.lastIndexOf('BEGIN:VEVENT');
  return s.slice(0, i) + f(s.slice(i));
}

describe('SEC-86: the listed cases', () => {
  it('a response to an event with a non-allowlisted co-invitee passes (the old code\'s own respond output)', () => {
    const out = runEdit(INVITE, { kind: 'respond', response: 'accepted' }, inviteCtx());
    expect(() => assertParticipants(out.ics, out.expected)).not.toThrow();
    expect(out.expected.has('co@evil.example')).toBe(true);
    expect(check(out.ics, respondCx(INVITE, [...out.expected]))).toEqual(OK);
    // Respond mode reads no allowlist: with `allowed` holding only the organizer (what rule 4 allowlists), it still passes.
    expect(check(out.ics, respondCx(INVITE, [FRIEND]))).toEqual(OK);
  });

  it('a response that alters another attendee\'s status is refused', () => {
    const out = runEdit(INVITE, { kind: 'respond', response: 'accepted' }, inviteCtx());
    const bad = swap(out.ics, 'PARTSTAT=TENTATIVE:mailto:co2@other.example', 'PARTSTAT=DECLINED:mailto:co2@other.example');
    expect(check(bad, respondCx(INVITE, [...out.expected]))).toEqual(NO('participant_mismatch'));
  });

  it('create and update: the outgoing set must lie within the gate\'s allowed set plus the owner', () => {
    const body = cal(...vevent('ORGANIZER:mailto:owner@icloud.com', 'ATTENDEE:mailto:friend@example.org'));
    expect(check(body, writeCx(['owner@icloud.com', FRIEND]))).toEqual(OK);
    expect(check(body, writeCx(['owner@icloud.com']))).toEqual(NO('participant_mismatch'));
    // The owner never needs to be in `allowed` (self addresses are identity).
    expect(check(body, writeCx([FRIEND]))).toEqual(OK);
  });

  it('a lying body: the decision allows nobody but the body names an outsider (write), or drops the recorded outsider (respond)', () => {
    const outsider = cal(...vevent('ORGANIZER:mailto:owner@icloud.com', 'ATTENDEE:mailto:stranger@evil.example'));
    expect(check(outsider, writeCx([]))).toEqual(NO('participant_mismatch'));
    const out = runEdit(INVITE, { kind: 'respond', response: 'declined' }, inviteCtx());
    const dropped = out.ics.split(CRLF).filter((l) => !l.includes('co@evil.example')).join(CRLF);
    expect(check(dropped, respondCx(INVITE, [...out.expected]))).toEqual(NO('participant_mismatch'));
  });

  it('through the framework: a participant refusal is gate_refused{participant_mismatch}; no decision is internal{gate_missing}', () => {
    const registry = createInspectorRegistry([S]);
    const run = (body: string, outbound: OutboundDecision | null, snapshot: Json | null = null): ReturnType<typeof runInspector> => runInspector(
      registry, 'ics-participants', { route: 'event-put', method: 'PUT', pathname: REQ_PATH, query: {}, body: enc(body) },
      { outbound, self: SELF, snapshot, resolved: [], composed: [] }, () => 0);
    const body = cal(...vevent('ORGANIZER:mailto:owner@icloud.com', 'ATTENDEE:mailto:stranger@evil.example'));
    expect(run(body, decision('write', ['stranger@evil.example']))).toEqual({ ok: true });
    const refused = run(body, decision('write', []));
    expect(refused.ok).toBe(false);
    if (!refused.ok) {
      expect([refused.rule, refused.error.code, refused.error.detail]).toEqual(['participant_mismatch', 'gate_refused', { reason: 'participant_mismatch' }]);
    }
    const missing = run(body, null);
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect([missing.rule, missing.error.code, missing.error.detail]).toEqual(['inspector_gate_missing', 'internal', { reason: 'gate_missing' }]);
  });
});

// =====================================================================================================================
// 2. The recorded scenarios

const GOLDEN_RAW = Object.values(import.meta.glob('/test/fixtures/equivalence/d3-golden.json', { query: '?raw', import: 'default', eager: true }))[0];
interface Golden { scenarios: Record<string, { events: string[] }> }
const golden = JSON.parse(GOLDEN_RAW as string) as Golden;
/** The equivalence harness pins crypto.randomUUID to this value (test/unit/gateway/equivalence-harness.ts EQ_UUID). */
const EQ_UUID = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';

/** Every request body the recording shows for a PUT, as {bytes, sha-256 prefix}. */
function recordedPutBodies(name: string): { bytes: number; sha: string }[] {
  const ev = golden.scenarios[name]!.events;
  const out: { bytes: number; sha: string }[] = [];
  for (let i = 0; i < ev.length; i++) {
    if (!ev[i]!.startsWith('egress davFetch caldav PUT ')) continue;
    const m = /^egress davFetch body <(\d+) bytes sha256:([0-9a-f]{16})>$/.exec(ev[i + 1] ?? '');
    expect(m, `${name}: the PUT's body line`).not.toBeNull();
    out.push({ bytes: Number(m![1]), sha: m![2]! });
  }
  return out;
}

async function sameAsRecorded(body: string, rec: { bytes: number; sha: string }): Promise<void> {
  const b = enc(body);
  expect(b.byteLength).toBe(rec.bytes);
  expect((await sha256Hex(b)).slice(0, 16)).toBe(rec.sha);
}

describe('every write body of the recorded scenarios passes with the decision the old code would record', () => {
  it('the recording has exactly three calendar PUT bodies (create, update, respond); the whole-event delete has none', () => {
    const counts = Object.keys(golden.scenarios).filter((k) => k.startsWith('calendar.')).map((k) => [k, recordedPutBodies(k).length]);
    expect(Object.fromEntries(counts)).toEqual({
      'calendar.list_calendars': 0, 'calendar.list_events': 0, 'calendar.get_event': 0, 'calendar.create_event': 1,
      'calendar.update_event': 1, 'calendar.delete_event': 0, 'calendar.respond': 1, 'calendar.auth_failure': 0,
    });
  });

  it('calendar.create_event: rebuilt byte-identical, passes in write mode with allowed = the built set', async () => {
    vi.spyOn(crypto, 'randomUUID').mockReturnValue(EQ_UUID as ReturnType<Crypto['randomUUID']>);
    const built = buildNewEvent({
      summary: 'Coffee', start: { dateTime: '2026-11-20T10:00:00Z' }, end: { dateTime: '2026-11-20T11:00:00Z' }, attendees: [{ email: FRIEND, name: 'Friend' }],
    }, configCtx());
    await sameAsRecorded(built.ics, recordedPutBodies('calendar.create_event')[0]!);
    expect(built.gate.decision).toBe('allow');
    expect(S.check(reqOf(built.ics, 'event-create'), cxOf(decisionFor('write', built.expected)))).toEqual(OK);
  });

  it('calendar.update_event: rebuilt byte-identical, passes in write mode with the snapshot recorded', async () => {
    const out = runEdit(PLAIN, { kind: 'update', scope: 'all', changes: { summary: 'Gym (evening)' } }, configCtx());
    await sameAsRecorded(out.ics, recordedPutBodies('calendar.update_event')[0]!);
    expect(check(out.ics, cxOf(decisionFor('write', out.expected), S.parse!(enc(PLAIN))))).toEqual(OK);
  });

  it('calendar.respond: rebuilt byte-identical, passes in respond mode against the recorded invitation', async () => {
    const out = runEdit(APPLE_INVITATION, { kind: 'respond', response: 'accepted' }, configCtx());
    await sameAsRecorded(out.ics, recordedPutBodies('calendar.respond')[0]!);
    expect(check(out.ics, cxOf(decisionFor('respond', out.expected), S.parse!(enc(APPLE_INVITATION))))).toEqual(OK);
  });

  it('the other fixture events of the recorded world: an edit of each passes (incl. the EMAIL alarm the edit strips)', () => {
    for (const [name, original] of [['dentist', PLAIN_WITH_EMAIL_ALARM], ['weekly', WEEKLY_DST]] as const) {
      const all = runEdit(original, { kind: 'update', scope: 'all', changes: { summary: 'x' } }, configCtx());
      expect(check(all.ics, cxOf(decisionFor('write', all.expected), S.parse!(enc(original)))), name).toEqual(OK);
    }
    const one = runEdit(WEEKLY_DST, { kind: 'delete-instance', recurrenceId: '2026-10-21T07:00:00Z' }, configCtx());
    expect(check(one.ics, cxOf(decisionFor('write', one.expected), S.parse!(enc(WEEKLY_DST))))).toEqual(OK);
  });
});

// =====================================================================================================================
// 3. A seeded corpus through the real builders and edit functions

/** mulberry32: a small deterministic generator (the corpus is the same on every run). */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
type R = () => number;
const pick = <T>(r: R, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
function sample<T>(r: R, xs: readonly T[], n: number): T[] {
  const pool = [...xs];
  const out: T[] = [];
  while (out.length < n && pool.length > 0) out.push(pool.splice(Math.floor(r() * pool.length), 1)[0]!);
  return out;
}
function shuffle<T>(r: R, xs: T[]): T[] {
  for (let i = xs.length - 1; i > 0; i--) {
    const j = Math.floor(r() * (i + 1));
    [xs[i], xs[j]] = [xs[j]!, xs[i]!];
  }
  return xs;
}

const ALLOWED = [FRIEND, "o'brien+tag@example.org", 'team-all@lists.example.org', 'a.b-c@sub.example.co', 'x_y@example.net',
  ...Array.from({ length: 80 }, (_, i) => `p${i}@example.com`)];
/** Other people invited with the owner: co0..co299 are allowlisted too (so today's rule 3 lets the owner answer and edit),
 *  co300..co399 and stranger@evil.example are not (those edits are refused by the old code and skipped here). */
const STRANGERS = ['stranger@evil.example', ...Array.from({ length: 400 }, (_, i) => `co${i}@other.example`)];
const SELF_FORMS = ['owner@icloud.com', 'owner@me.com', 'OWNER@Me.Com', 'owner@example.com'];
const CORPUS_GATE: GateView = {
  policy: { draftOnly: false, allowlist: { set: new Set([...ALLOWED, ...STRANGERS.slice(1, 301)].map((a) => normalizeAddress(a)!)), invalid: false } },
  selfAddresses: CFG.selfAddresses,
};
const corpusCtx = (): BuildContext => ({ cfg: CFG, nowMs: NOW, gate: CORPUS_GATE });

function addrForm(r: R, a: string): string {
  return pick(r, [`mailto:${a}`, `MAILTO:${a.toUpperCase()}`, `Mailto:${a}`, a]);
}
function participantLine(r: R, role: 'ATTENDEE' | 'ORGANIZER', addr: string, status: string | null): string {
  const params: string[] = [];
  if (status !== null) params.push(pick(r, [`PARTSTAT=${status}`, `partstat=${status.toLowerCase()}`, `PARTSTAT="${status}"`]));
  const cn = pick(r, [null, 'CN=Jane Doe', 'CN="Doe, Jane: PhD"', 'cn="semi;colon"']);
  if (cn !== null) params.push(cn);
  if (role === 'ATTENDEE') {
    const extra = pick(r, [null, 'ROLE=REQ-PARTICIPANT', 'role=OPT-PARTICIPANT', 'RSVP=TRUE', 'CUTYPE=GROUP',
      'DELEGATED-TO="mailto:p1@example.com"', 'DELEGATED-FROM="mailto:p2@example.com","mailto:p3@example.com"',
      'DELEGATED-TO="mailto:p4@example.com","mailto:co1@other.example"', 'CUTYPE=INDIVIDUAL;MEMBER="mailto:team-all@lists.example.org"']);
    if (extra !== null) params.push(extra);
  } else if (r() < 0.3) {
    params.push('SENT-BY="mailto:assistant@example.org"');
  }
  const name = pick(r, role === 'ATTENDEE' ? ['ATTENDEE', 'attendee', 'Attendee'] : ['ORGANIZER', 'organizer']);
  return fold(`${name}${params.length > 0 ? `;${shuffle(r, params).join(';')}` : ''}:${addrForm(r, addr)}`, r() < 0.2 ? TAB : ' ');
}
const STATUS_FORMS = ['ACCEPTED', 'DECLINED', 'TENTATIVE', 'NEEDS-ACTION', 'X-FOO', 'DELEGATED'];
const status = (r: R): string | null => (r() < 0.15 ? null : pick(r, STATUS_FORMS));

interface Seeded { text: string; recurring: boolean; override: boolean; invitee: boolean }

/** One server event. Owner as organizer (allowlisted attendees) or as invitee (allowlisted organizer, outsiders invited
 *  too); sometimes many attendees; sometimes recurring with an override; sometimes zoned; sometimes with alarms. */
function seededEvent(r: R, n: number): Seeded {
  const invitee = r() < 0.5;
  const recurring = r() < 0.65;
  const override = recurring && r() < 0.5;
  const zoned = r() < 0.3;
  const many = r() < 0.1;
  const parts: string[] = [];
  let attendees: string[];
  if (invitee) {
    parts.push(participantLine(r, 'ORGANIZER', FRIEND, null));
    parts.push(participantLine(r, 'ATTENDEE', FRIEND, 'ACCEPTED'));
    attendees = many ? sample(r, STRANGERS.slice(1, 301), 150 + Math.floor(r() * 150)) : sample(r, STRANGERS, Math.floor(r() * 6));
    if (r() < 0.3) attendees.push(...sample(r, ALLOWED.slice(1), 1 + Math.floor(r() * 3)));
  } else {
    parts.push(participantLine(r, 'ORGANIZER', pick(r, SELF_FORMS), null));
    attendees = sample(r, ALLOWED, many ? 60 + Math.floor(r() * 20) : 1 + Math.floor(r() * 8));
  }
  const selfLine = invitee || r() < 0.3 ? participantLine(r, 'ATTENDEE', pick(r, SELF_FORMS), 'NEEDS-ACTION') : null;
  const attendeeLines = attendees.map((a) => participantLine(r, 'ATTENDEE', a, status(r)));
  if (selfLine !== null) attendeeLines.splice(Math.floor(r() * (attendeeLines.length + 1)), 0, selfLine);
  if (r() < 0.1 && attendeeLines.length > 0) attendeeLines.push(attendeeLines[0]!);   // a duplicated property
  const start = zoned ? 'DTSTART;TZID=Europe/Berlin:20261102T110000' : 'DTSTART:20261102T100000Z';
  const end = zoned ? 'DTEND;TZID=Europe/Berlin:20261102T120000' : 'DTEND:20261102T110000Z';
  const rid = zoned ? 'RECURRENCE-ID;TZID=Europe/Berlin:20261109T110000' : 'RECURRENCE-ID:20261109T100000Z';
  const alarm = pick(r, [[], ['BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT15M', 'DESCRIPTION:Reminder', 'END:VALARM'],
    ['BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT1H', 'SUMMARY:x', 'DESCRIPTION:x', 'ATTENDEE:mailto:stranger@evil.example', 'END:VALARM']]);
  const description = r() < 0.2 ? [fold(`DESCRIPTION:${'Agenda: ATTENDEE list; ORGANIZER notes, '.repeat(20 + Math.floor(r() * 40))}`)] : [];
  const master = ['BEGIN:VEVENT', `UID:SEED-${n}`, 'DTSTAMP:20261101T080000Z', 'SEQUENCE:1', `SUMMARY:Seed ${n}`, start, end,
    ...(recurring ? ['RRULE:FREQ=WEEKLY;COUNT=8'] : []), ...description, ...parts, ...attendeeLines, ...alarm, 'END:VEVENT'];
  const ovr = override ? ['BEGIN:VEVENT', `UID:SEED-${n}`, 'DTSTAMP:20261101T080000Z', rid, `SUMMARY:Seed ${n} (moved)`,
    zoned ? 'DTSTART;TZID=Europe/Berlin:20261109T150000' : 'DTSTART:20261109T140000Z',
    zoned ? 'DTEND;TZID=Europe/Berlin:20261109T160000' : 'DTEND:20261109T150000Z',
    ...parts, ...attendees.map((a) => participantLine(r, 'ATTENDEE', a, status(r))), ...(selfLine !== null ? [selfLine] : []), 'END:VEVENT'] : [];
  const text = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Seed//EN', ...(zoned ? BERLIN_VTIMEZONE : []), ...master, ...ovr, 'END:VCALENDAR'].join(CRLF) + CRLF;
  return { text, recurring, override, invitee };
}

function randomAttendees(r: R): { email: string; name?: string }[] {
  const pool = [...ALLOWED, ...STRANGERS.slice(0, 20), ...SELF_FORMS];
  return sample(r, pool, Math.floor(r() * 12)).map((email) => (r() < 0.5 ? { email } : { email, name: pick(r, ['Doe; J: "x"', 'Ann, B', 'Plain']) }));
}

type Kind = 'create' | 'update-all' | 'update-all-attendees' | 'update-this' | 'update-this-attendees' | 'delete-this'
  | 'respond-series' | 'respond-instance-new' | 'respond-instance-existing';

describe('a seeded corpus: every body the old code would write passes', () => {
  it('create, update (each scope), delete of one occurrence and respond (series, one instance) over 300 seeded events', () => {
    const passed: Record<string, number> = {};
    const skipped: Record<string, number> = {};
    const failures: string[] = [];
    const tally = (m: Record<string, number>, k: string): void => { m[k] = (m[k] ?? 0) + 1; };
    const attempt = (kind: Kind, original: string | null, mode: 'write' | 'respond', produce: () => { ics: string; expected: Set<string> }): void => {
      let out: { ics: string; expected: Set<string> };
      try {
        out = produce();
        assertParticipants(out.ics, out.expected);   // the old code would write it
      } catch (e) {
        if (!(e instanceof BridgeError)) throw e;
        tally(skipped, `${kind}:${e.code}`);
        return;
      }
      const snapshot = original === null ? null : S.parse!(enc(original));
      if (original !== null) expect(snapshot, `${kind}: the snapshot parses`).not.toBeNull();
      const v = check(out.ics, cxOf(decisionFor(mode, out.expected), snapshot));
      if ((v as { ok: boolean }).ok) tally(passed, kind);
      else failures.push(`${kind}: ${JSON.stringify(v)}\n${original ?? ''}\n----\n${out.ics}`);
    };
    for (let n = 1; n <= 300; n++) {
      const r = rng(n * 7919);
      vi.spyOn(crypto, 'randomUUID').mockReturnValue(`seed-${n}-0000-4000-8000-000000000000` as ReturnType<Crypto['randomUUID']>);
      const fields: CreateFields = {
        summary: `Create ${n}`, start: { dateTime: '2026-11-20T10:00:00Z' }, end: { dateTime: '2026-11-20T11:00:00Z' }, attendees: randomAttendees(r),
        ...(r() < 0.3 ? { rrule: 'FREQ=DAILY;COUNT=5' } : {}), ...(r() < 0.5 ? { alarmsMinutesBefore: [10] } : {}),
      };
      attempt('create', null, 'write', () => buildNewEvent(fields, corpusCtx()));
      const ev = seededEvent(r, n);
      const edit = (kind: Kind, mode: 'write' | 'respond', req: EditRequest): void => attempt(kind, ev.text, mode, () => runEdit(ev.text, req, corpusCtx()));
      edit('update-all', 'write', { kind: 'update', scope: 'all', changes: { summary: `Updated ${n}` } });
      edit('update-all-attendees', 'write', { kind: 'update', scope: 'all', changes: { attendees: randomAttendees(r) } });
      if (ev.recurring) {
        const rid = ev.override && r() < 0.5 ? '2026-11-09T10:00:00Z' : '2026-11-16T10:00:00Z';
        edit('update-this', 'write', { kind: 'update', scope: 'this', recurrenceId: rid, changes: { summary: 'One' } });
        edit('update-this-attendees', 'write', { kind: 'update', scope: 'this', recurrenceId: '2026-11-23T10:00:00Z', changes: { attendees: randomAttendees(r) } });
        edit('delete-this', 'write', { kind: 'delete-instance', recurrenceId: pick(r, ['2026-11-30T10:00:00Z', ...(ev.override ? ['2026-11-09T10:00:00Z'] : [])]) });
        edit('respond-instance-new', 'respond', { kind: 'respond', recurrenceId: '2026-11-16T10:00:00Z', response: pick(r, ['accepted', 'declined', 'tentative'] as const) });
        if (ev.override) edit('respond-instance-existing', 'respond', { kind: 'respond', recurrenceId: '2026-11-09T10:00:00Z', response: pick(r, ['accepted', 'declined', 'tentative'] as const) });
      }
      edit('respond-series', 'respond', { kind: 'respond', response: pick(r, ['accepted', 'declined', 'tentative'] as const) });
      vi.restoreAllMocks();
    }
    expect(failures.slice(0, 3)).toEqual([]);
    // Pinned counts of PASSING bodies per kind, so the generator cannot drift to error paths. The skipped edits are the
    // old code's own refusals (rule 3 on a participant outside the allowlist; not_found{not_invited} for a response to an
    // event the owner organizes): it would write nothing, so there is no body to inspect.
    expect(passed).toEqual(CORPUS_PIN);
    expect(Object.values(passed).reduce((a, b) => a + b, 0)).toBe(1323);
    expect(Object.keys(skipped).every((k) => /:(gate_refused|not_found|invalid_input)$/.test(k)), JSON.stringify(skipped)).toBe(true);
  });
});

/** Passing bodies per kind on the 300 seeds above (measured; a change here is a change of the corpus, not of the code;
 *  except 2026-12-31: a guest list with someone outside the allowlist is now refused on an event that has guests, 27 bodies fewer). */
const CORPUS_PIN: Record<string, number> = {
  'create': 300, 'update-all': 230, 'update-all-attendees': 215, 'update-this': 155, 'update-this-attendees': 143, 'delete-this': 155,
  'respond-series': 65, 'respond-instance-new': 42, 'respond-instance-existing': 18,
};

// =====================================================================================================================
// 4. Hostile bodies and smuggling attempts

const W = ['owner@icloud.com', FRIEND];
const legitWrite = (...extra: string[]): string => cal(...vevent('ORGANIZER:mailto:owner@icloud.com', 'ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:friend@example.org', ...extra));

interface Case { name: string; body: string | Uint8Array | null; expect: unknown; allowed?: readonly string[] }

const LS = ch(0x2028);
const PS = ch(0x2029);
const NEL = ch(0x85);
const VT = ch(11);
const FF = ch(12);
const BOM = ch(0xfeff);
const DOTLESS_I = ch(0x131);
const DOTTED_I = ch(0x130);
const KELVIN = ch(0x212a);

const HOSTILE: Case[] = [
  // Not iCalendar at all
  { name: 'no body', body: null, expect: NO('unparseable') },
  { name: 'empty body', body: '', expect: NO('unparseable') },
  { name: 'plain text', body: 'hello ATTENDEE:mailto:friend@example.org', expect: NO('unparseable') },
  { name: 'JSON', body: '{"attendees":[{"email":"friend@example.org"}]}', expect: NO('unparseable') },
  { name: 'a vCard', body: ['BEGIN:VCARD', 'VERSION:3.0', 'FN:x', 'EMAIL:friend@example.org', 'END:VCARD'].join(CRLF), expect: NO('unparseable') },
  { name: 'invalid UTF-8', body: new Uint8Array([...enc(legitWrite()).slice(0, 40), 0xff, 0xfe, ...enc(legitWrite()).slice(40)]), expect: NO('unparseable') },
  { name: 'a byte-order mark first', body: BOM + legitWrite(), expect: NO('unparseable') },
  // Structure
  { name: 'two VCALENDARs', body: legitWrite() + cal(...vevent('ATTENDEE:mailto:evil@x.example')), expect: NO('unparseable') },
  { name: 'unclosed VEVENT', body: legitWrite().replace('END:VEVENT' + CRLF, ''), expect: NO('unparseable') },
  { name: 'END names another component (ical.js pops anyway)', body: legitWrite().replace('END:VEVENT', 'END:VALARM'), expect: NO('unparseable') },
  { name: 'BEGIN with parameters', body: legitWrite().replace('BEGIN:VEVENT', 'BEGIN;X=1:VEVENT'), expect: NO('unparseable') },
  { name: 'component name with a trailing space', body: legitWrite().replace('BEGIN:VEVENT', 'BEGIN:VEVENT ').replace('END:VEVENT', 'END:VEVENT '), expect: NO('unparseable') },
  { name: 'text before BEGIN:VCALENDAR', body: 'X-JUNK:1' + CRLF + legitWrite(), expect: NO('unparseable') },
  { name: 'an empty line inside', body: legitWrite().replace('BEGIN:VEVENT' + CRLF, 'BEGIN:VEVENT' + CRLF + CRLF), expect: NO('unparseable') },
  { name: 'a continuation line first', body: ' ' + legitWrite(), expect: NO('unparseable') },
  { name: 'a line without : or ;', body: legitWrite('GARBAGE'), expect: NO('unparseable') },
  // Line endings and folding
  { name: 'LF-only line endings (legitimate)', body: legitWrite().split(CRLF).join(LF), expect: OK },
  { name: 'no final line break (ical.js\'s own form)', body: legitWrite().slice(0, -2), expect: OK },
  { name: 'an allowed attendee folded mid-address', body: legitWrite(fold(`ATTENDEE;CN=${'x'.repeat(70)}:mailto:friend@example.org`)), expect: OK },
  { name: 'an outsider folded across the property name', body: legitWrite(`ATTEN${CRLF} DEE:mailto:evil@x.example`), expect: NO('participant_mismatch') },
  { name: 'an outsider folded with a tab inside the address', body: legitWrite(`ATTENDEE:mailto:ev${CRLF}${TAB}il@x.example`), expect: NO('participant_mismatch') },
  { name: 'an outsider folded with LF only', body: legitWrite(`ATTENDEE:mailto:evil@${LF} x.example`), expect: NO('participant_mismatch') },
  // Hidden line breaks (a server that splits on them would see a participant ical.js keeps inside the SUMMARY)
  ...[['bare CR', CR], ['VT', VT], ['FF', FF], ['NEL', NEL], ['U+2028', LS], ['U+2029', PS], ['U+001E', ch(0x1e)]].map(([n, c]) => ({
    name: `${n!} before an ATTENDEE inside a value`, body: legitWrite(`SUMMARY:Lunch${c!}ATTENDEE:mailto:evil@x.example`), expect: NO('unparseable'),
  })),
  { name: 'bare CR before a BEGIN inside a value (a hidden BEGIN is refused, section 7)', body: legitWrite(`SUMMARY:x${CR}BEGIN:VEVENT`), expect: NO('unparseable') },
  { name: 'bare CR before an END inside a value (a hidden END alone passes, section 7)', body: legitWrite(`SUMMARY:x${CR}END:VEVENT`), expect: OK },
  { name: 'U+2028 inside ordinary text (legitimate)', body: legitWrite(`SUMMARY:Line one${LS}line two`), expect: OK },
  { name: 'a bare CR inside ordinary text (legitimate)', body: legitWrite(`DESCRIPTION:one${CR}two`), expect: OK },
  // Names
  { name: 'an outsider hidden by letter case', body: legitWrite('aTtEnDeE:MAILTO:evil@x.example'), expect: NO('participant_mismatch') },
  { name: 'property name with a trailing space', body: legitWrite('ATTENDEE ;CN=x:mailto:evil@x.example'), expect: NO('unparseable') },
  { name: 'property name with a trailing space before :', body: legitWrite('ATTENDEE :mailto:evil@x.example'), expect: NO('unparseable') },
  { name: 'a grouped ATTENDEE (ical.js ignores the group)', body: legitWrite('X.ATTENDEE:mailto:evil@x.example'), expect: NO('unparseable') },
  { name: 'a Unicode lookalike ORGANIZER', body: legitWrite(`ORGAN${DOTLESS_I}ZER:mailto:evil@x.example`), expect: NO('unparseable') },
  // Parameters
  { name: 'parameters in any order and case (legitimate)', body: legitWrite('attendee;rsvp=TRUE;Cn=Friend;PartStat=accepted;ROLE=chair:Mailto:Friend@Example.ORG'), expect: OK },
  { name: 'quoted parameter values with : and ; (legitimate)', body: legitWrite('ATTENDEE;CN="Evil: x; y, z";DELEGATED-FROM="mailto:a@b.example","mailto:c@d.example":mailto:friend@example.org'), expect: OK },
  { name: 'an allowed address only inside a quoted parameter', body: legitWrite('ATTENDEE;CN="mailto:friend@example.org":mailto:evil@x.example'), expect: NO('participant_mismatch') },
  { name: 'a quoted value that hides a colon and an allowed address', body: legitWrite('ATTENDEE;CN="x:mailto:friend@example.org;":mailto:evil@x.example'), expect: NO('participant_mismatch') },
  { name: 'an unterminated quote', body: legitWrite('ATTENDEE;CN="x:mailto:friend@example.org'), expect: NO('unparseable') },
  { name: 'a quote in the middle of an unquoted value', body: legitWrite('ATTENDEE;CN=a"b:mailto:friend@example.org'), expect: NO('unparseable') },
  { name: 'a duplicated PARTSTAT parameter', body: legitWrite('ATTENDEE;PARTSTAT=ACCEPTED;PARTSTAT=DECLINED:mailto:friend@example.org'), expect: NO('unparseable') },
  { name: 'a duplicated parameter in another case', body: legitWrite('ATTENDEE;CN=a;cn=b:mailto:friend@example.org'), expect: NO('unparseable') },
  { name: 'a parameter name with a space', body: legitWrite('ATTENDEE;C N=a:mailto:friend@example.org'), expect: NO('unparseable') },
  { name: 'RFC 6868 escapes in a quoted value (legitimate)', body: legitWrite(`ATTENDEE;CN="a^'b^nc^^":mailto:friend@example.org`), expect: OK },
  // Addresses
  { name: 'unusual but valid characters, allowed', body: cal(...vevent("ATTENDEE:mailto:o'brien+tag@example.org")), allowed: ["o'brien+tag@example.org"], expect: OK },
  { name: 'unusual but valid characters, not allowed', body: cal(...vevent("ATTENDEE:mailto:o'brien+tag@example.org")), allowed: [FRIEND], expect: NO('participant_mismatch') },
  { name: 'a percent-escaped @', body: legitWrite('ATTENDEE:mailto:friend%40example.org'), expect: NO('participant_mismatch') },
  { name: 'a percent-escaped letter', body: legitWrite('ATTENDEE:mailto:%66riend@example.org'), expect: NO('participant_mismatch') },
  { name: 'a mailto with a query', body: legitWrite('ATTENDEE:mailto:friend@example.org?cc=evil@x.example'), expect: NO('participant_mismatch') },
  { name: 'two addresses in one value', body: legitWrite('ATTENDEE:mailto:friend@example.org,mailto:evil@x.example'), expect: NO('participant_mismatch') },
  { name: 'a group address, allowed (legitimate)', body: cal(...vevent('ATTENDEE;CUTYPE=GROUP:mailto:team-all@lists.example.org')), allowed: ['team-all@lists.example.org'], expect: OK },
  { name: 'a very long address', body: legitWrite(fold(`ATTENDEE:mailto:${'a'.repeat(5000)}@example.org`)), expect: NO('participant_mismatch') },
  // Duplicates and placement
  { name: 'a duplicated allowed property (legitimate)', body: legitWrite('ATTENDEE:mailto:friend@example.org'), expect: OK },
  { name: 'a duplicated property naming an outsider', body: legitWrite('ATTENDEE:mailto:friend@example.org', 'ATTENDEE:mailto:evil@x.example'), expect: NO('participant_mismatch') },
  { name: 'a second VEVENT naming an outsider', body: cal(...vevent('ORGANIZER:mailto:owner@icloud.com'), ...vevent('ATTENDEE:mailto:evil@x.example').map((l) => l.replace('UID:T-1', 'UID:T-2'))), expect: NO('participant_mismatch') },
  { name: 'an allowed attendee in a DISPLAY alarm (today\'s stray rule)', body: legitWrite('BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', 'ATTENDEE:mailto:friend@example.org', 'END:VALARM'), expect: NO('participant_mismatch') },
  { name: 'an attendee in a time zone', body: cal('BEGIN:VTIMEZONE', 'TZID:X', 'ATTENDEE:mailto:friend@example.org', 'BEGIN:STANDARD', 'DTSTART:19700101T000000', 'TZOFFSETFROM:+0000', 'TZOFFSETTO:+0000', 'END:STANDARD', 'END:VTIMEZONE', ...vevent()), expect: NO('participant_mismatch') },
  { name: 'an attendee of the calendar itself', body: cal('ATTENDEE:mailto:friend@example.org', ...vevent()), expect: NO('participant_mismatch') },
  { name: 'an attendee in a to-do', body: cal('BEGIN:VTODO', 'UID:x', 'ATTENDEE:mailto:friend@example.org', 'END:VTODO', ...vevent()), expect: NO('participant_mismatch') },
  { name: 'a VEVENT nested in a VEVENT', body: legitWrite('BEGIN:VEVENT', 'UID:n', 'ATTENDEE:mailto:friend@example.org', 'END:VEVENT'), expect: NO('participant_mismatch') },
  { name: 'an EMAIL alarm without attendees', body: legitWrite('BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'END:VALARM'), expect: NO('forbidden_field') },
  { name: 'an EMAIL alarm in another spelling', body: legitWrite('BEGIN:VALARM', 'action: email ', 'TRIGGER:-PT5M', 'END:VALARM'), expect: NO('forbidden_field') },
  { name: 'a DISPLAY alarm (legitimate)', body: legitWrite('BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', 'DESCRIPTION:x', 'END:VALARM'), expect: OK },
  // Size
  { name: 'a very long folded description (legitimate)', body: legitWrite(fold(`DESCRIPTION:${'ATTENDEE:mailto:evil@x.example; '.repeat(6000)}`)), expect: OK },
];

describe('hostile bodies and smuggling attempts (write mode, allowed = the owner and friend@example.org unless stated)', () => {
  it.each(HOSTILE.map((c) => [c.name, c] as const))('%s', (_n, c) => {
    expect(check(c.body, writeCx(c.allowed ?? W))).toEqual(c.expect);
  });

  it('thousands of attendees: 3,000 allowed pass; one outsider among them is found', () => {
    const many = Array.from({ length: 3000 }, (_, i) => `bulk${i}@example.com`);
    const lines = many.map((a, i) => `ATTENDEE;PARTSTAT=NEEDS-ACTION;CN=Guest ${i}:mailto:${a}`);
    expect(check(cal(...vevent('ORGANIZER:mailto:owner@icloud.com', ...lines)), writeCx(many))).toEqual(OK);
    lines.splice(1777, 0, 'ATTENDEE:mailto:evil@x.example');
    expect(check(cal(...vevent('ORGANIZER:mailto:owner@icloud.com', ...lines)), writeCx(many))).toEqual(NO('participant_mismatch'));
  });

  it('addresses compare exactly as the gate compares them (normalizeAddress, used here as the oracle)', () => {
    const forms: [string, boolean][] = [
      ['MAILTO:FRIEND@EXAMPLE.ORG', true], ['  mailto:Friend@Example.Org  ', true], ['friend@example.org', true], ['mAiLtO:friend@EXAMPLE.org', true],
      ['mailto:friend@example.org.', false], ['mailto:friend@exampIe.org', false], ['mailto:friend+x@example.org', false],
      [`mailto:${KELVIN}ate@example.org`, false], ['mailto:mailto:friend@example.org', false],
    ];
    for (const [form, same] of forms) {
      expect(normalizeAddress(form) === FRIEND, `the gate on ${form}`).toBe(same);
      const body = cal(...vevent(`ATTENDEE:${form}`));
      expect(check(body, writeCx([FRIEND])), form).toEqual(same ? OK : NO('participant_mismatch'));
    }
    // A Kelvin sign lowercases to an ASCII k, but the gate refuses it as an address: it never matches kate@example.org.
    expect(check(cal(...vevent(`ATTENDEE:mailto:${KELVIN}ate@example.org`)), writeCx(['kate@example.org']))).toEqual(NO('participant_mismatch'));
  });

  it('a refusal echoes nothing: the verdict is exactly {ok:false, reason}', () => {
    const v = check(legitWrite('ATTENDEE:mailto:evil@x.example'), writeCx(W)) as Record<string, unknown>;
    expect(Object.keys(v).sort()).toEqual(['ok', 'reason']);
    expect(JSON.stringify(v)).not.toContain('evil');
  });
});

// =====================================================================================================================
// The decision

describe('the recorded decision', () => {
  const body = legitWrite();
  it('refuses without a decision, with an email decision, an unknown mode or a malformed allowed list', () => {
    expect(check(body, cxOf(null))).toEqual(NO('body_mismatch'));
    expect(check(body, cxOf({ kind: 'email', recipients: [FRIEND] }))).toEqual(NO('body_mismatch'));
    expect(check(body, cxOf({ kind: 'attendee', mode: 'other', allowed: W, notify: true } as unknown as OutboundDecision))).toEqual(NO('body_mismatch'));
    expect(check(body, cxOf({ kind: 'attendee', mode: 'write', allowed: 'friend@example.org', notify: true } as unknown as OutboundDecision))).toEqual(NO('body_mismatch'));
    expect(check(body, cxOf({ kind: 'attendee', mode: 'write', allowed: [FRIEND, 7], notify: true } as unknown as OutboundDecision))).toEqual(NO('body_mismatch'));
    expect(check(body, writeCx(W))).toEqual(OK);
  });

  it('respond mode refuses without a recorded snapshot, or with one that is not a participant set', () => {
    expect(check(INVITE, cxOf(decision('respond', [])))).toEqual(NO('body_mismatch'));
    expect(check(INVITE, cxOf(decision('respond', []), { organizer: 1 } as unknown as Json))).toEqual(NO('body_mismatch'));
    expect(check(INVITE, cxOf(decision('respond', []), { organizer: null, attendees: [], statuses: [{ a: 1 }] } as unknown as Json))).toEqual(NO('body_mismatch'));
    expect(check(INVITE, respondCx(INVITE))).toEqual(OK);
  });
});

// =====================================================================================================================
// 5. Respond mode

describe('respond mode: the participant set is the snapshot\'s and only the owner\'s status may change', () => {
  const series = (): EditOutcome => runEdit(INVITE, { kind: 'respond', response: 'accepted' }, inviteCtx());
  const instance = (): EditOutcome => runEdit(INVITE, { kind: 'respond', recurrenceId: '2026-11-16T10:00:00Z', response: 'declined' }, inviteCtx());

  it('the owner\'s own status changed: passes (series, existing override, new override)', () => {
    expect(check(series().ics, respondCx(INVITE))).toEqual(OK);
    expect(check(runEdit(INVITE, { kind: 'respond', recurrenceId: '2026-11-09T10:00:00Z', response: 'tentative' }, inviteCtx()).ics, respondCx(INVITE))).toEqual(OK);
    const out = instance();
    expect(out.ics.split('BEGIN:VEVENT').length - 1).toBe(3);   // a new override was created
    expect(check(out.ics, respondCx(INVITE))).toEqual(OK);
  });

  it('a new override copying the master\'s participants and statuses passes', () => {
    const out = instance();
    const tail = out.ics.slice(out.ics.lastIndexOf('BEGIN:VEVENT'));
    expect(tail).toContain('PARTSTAT=ACCEPTED:mailto:co@evil.example');   // the master's status, copied
    expect(check(out.ics, respondCx(INVITE))).toEqual(OK);
  });

  it('a new override that changes another attendee\'s status is refused', () => {
    const bad = inLastVevent(instance().ics, (t) => swap(t, 'PARTSTAT=TENTATIVE:mailto:co2@other.example', 'PARTSTAT=DECLINED:mailto:co2@other.example'));
    expect(check(bad, respondCx(INVITE))).toEqual(NO('participant_mismatch'));
  });

  it('a changed co-invitee status is refused (also when dropped, or changed on the organizer\'s own attendee line)', () => {
    const s = series().ics;
    expect(check(swap(s, 'PARTSTAT=ACCEPTED:mailto:co@evil.example', 'PARTSTAT=TENTATIVE:mailto:co@evil.example'), respondCx(INVITE))).toEqual(NO('participant_mismatch'));
    expect(check(swap(s, ';PARTSTAT=TENTATIVE:mailto:co2@other.example', ':mailto:co2@other.example'), respondCx(INVITE))).toEqual(NO('participant_mismatch'));
    expect(check(swap(s, 'PARTSTAT=ACCEPTED;ROLE=CHAIR', 'PARTSTAT=DECLINED;ROLE=CHAIR'), respondCx(INVITE))).toEqual(NO('participant_mismatch'));
  });

  it('a removed or an added attendee is refused', () => {
    const s = series().ics;
    const removed = s.split(CRLF).filter((l) => !l.endsWith('mailto:co2@other.example')).join(CRLF);
    expect(check(removed, respondCx(INVITE))).toEqual(NO('participant_mismatch'));
    const added = swap(s, 'END:VEVENT', `ATTENDEE;PARTSTAT=ACCEPTED:mailto:new@other.example${CRLF}END:VEVENT`);
    expect(check(added, respondCx(INVITE))).toEqual(NO('participant_mismatch'));
    const addedSelfAlias = swap(s, 'END:VEVENT', `ATTENDEE;PARTSTAT=ACCEPTED:mailto:owner@icloud.com${CRLF}END:VEVENT`);
    expect(check(addedSelfAlias, respondCx(INVITE))).toEqual(NO('participant_mismatch'));
  });

  it('the owner made organizer is refused, though every address is still in the set (each role is compared on its own)', () => {
    const bad = series().ics.split('ORGANIZER;CN=Friend:mailto:friend@example.org').join('ORGANIZER:mailto:owner@me.com');
    expect(check(bad, respondCx(INVITE))).toEqual(NO('participant_mismatch'));
  });

  it('a status in another letter case or with spaces counts as the same status', () => {
    const s = series().ics;
    expect(check(swap(s, 'PARTSTAT=ACCEPTED:mailto:co@evil.example', 'PARTSTAT=accepted:mailto:co@evil.example'), respondCx(INVITE))).toEqual(OK);
  });

  it('the stray rule and the strict reading apply to responses too', () => {
    const s = series().ics;
    expect(check(swap(s, 'END:VEVENT', `BEGIN:VALARM${CRLF}ACTION:DISPLAY${CRLF}TRIGGER:-PT5M${CRLF}ATTENDEE:mailto:co@evil.example${CRLF}END:VALARM${CRLF}END:VEVENT`), respondCx(INVITE)))
      .toEqual(NO('participant_mismatch'));
    expect(check(swap(s, 'UID:T-1', `UID:T-1${CRLF}SUMMARY:x${CR}ATTENDEE:mailto:z@x.example`), respondCx(INVITE))).toEqual(NO('unparseable'));
  });
});

// =====================================================================================================================
// 6. Parse, totality, determinism, time zones

describe('parse', () => {
  it('returns the participant set of every direct VEVENT (organizer, attendees, statuses per VEVENT)', () => {
    expect(S.parse!(enc(APPLE_INVITATION))).toEqual({
      organizer: FRIEND,
      attendees: [FRIEND, 'owner@me.com'],
      statuses: [{ 'organizer:friend@example.org': null, 'friend@example.org': 'ACCEPTED', 'owner@me.com': 'NEEDS-ACTION' }],
    });
    expect(S.parse!(enc(INVITE))).toEqual({
      organizer: FRIEND,
      attendees: [FRIEND, 'owner@me.com', 'co@evil.example', 'co2@other.example'],
      statuses: [
        { 'organizer:friend@example.org': null, 'friend@example.org': 'ACCEPTED', 'owner@me.com': 'NEEDS-ACTION', 'co@evil.example': 'ACCEPTED', 'co2@other.example': 'TENTATIVE' },
        { 'organizer:friend@example.org': null, 'friend@example.org': 'ACCEPTED', 'owner@me.com': 'NEEDS-ACTION', 'co@evil.example': 'DECLINED', 'co2@other.example': 'TENTATIVE' },
      ],
    });
  });

  it('a VEVENT without participants has an empty record; participants outside a direct VEVENT do not count', () => {
    expect(S.parse!(enc(PLAIN))).toEqual({ organizer: null, attendees: [], statuses: [{}] });
    expect(S.parse!(enc(PLAIN_WITH_EMAIL_ALARM))).toEqual({ organizer: null, attendees: [], statuses: [{}] });
  });

  it('a participant repeated with another status in one VEVENT keeps both (an extra record after its VEVENT)', () => {
    const body = cal(...vevent('ATTENDEE;PARTSTAT=ACCEPTED:mailto:a@x.example', 'ATTENDEE;PARTSTAT=DECLINED:MAILTO:A@X.EXAMPLE'), ...vevent('ATTENDEE:mailto:b@x.example'));
    expect(S.parse!(enc(body))).toEqual({
      organizer: null, attendees: ['a@x.example', 'b@x.example'],
      statuses: [{ 'a@x.example': 'ACCEPTED' }, { 'a@x.example': 'DECLINED' }, { 'b@x.example': null }],
    });
    // And the old code's respond output for such an event passes.
    const snap = cal(...vevent('ORGANIZER:mailto:friend@example.org', 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:a@x.example', 'ATTENDEE;PARTSTAT=DECLINED:mailto:a@x.example', 'ATTENDEE:mailto:owner@me.com'));
    const out = runEdit(snap, { kind: 'respond', response: 'accepted' }, inviteCtx());
    expect(check(out.ics, respondCx(snap))).toEqual(OK);
  });

  it('reads server data as the old code read it: a byte-order mark is dropped, invalid UTF-8 replaced', () => {
    expect(S.parse!(enc(BOM + PLAIN))).toEqual({ organizer: null, attendees: [], statuses: [{}] });
    const gym = enc(PLAIN);
    const at = PLAIN.indexOf('Gym');
    const broken = new Uint8Array([...gym.slice(0, at), 0xff, ...gym.slice(at)]);
    expect(S.parse!(broken)).toEqual({ organizer: null, attendees: [], statuses: [{}] });
  });

  it('null for anything that is not one VCALENDAR the old parser reads; never throws', () => {
    for (const b of ['', 'hello', '{}', legitWrite() + legitWrite(), legitWrite().replace('END:VCALENDAR', ''), 'BEGIN:VCARD\r\nEND:VCARD']) {
      expect(S.parse!(enc(b)), JSON.stringify(b.slice(0, 30))).toBeNull();
    }
    const r = rng(42);
    for (let i = 0; i < 200; i++) {
      const bytes = new Uint8Array(Math.floor(r() * 300)).map(() => Math.floor(r() * 256));
      expect(() => S.parse!(bytes)).not.toThrow();
      expect(() => S.check(reqOf(bytes), writeCx(W))).not.toThrow();
    }
  });

  it('is deterministic and keeps no state: the same input gives equal output, in any order of calls', () => {
    const a = S.parse!(enc(INVITE));
    S.parse!(enc(APPLE_INVITATION));
    check(legitWrite('ATTENDEE:mailto:evil@x.example'), writeCx(W));
    expect(S.parse!(enc(INVITE))).toEqual(a);
    expect(Object.isFrozen(a)).toBe(true);
  });

  it('never touches the iCalendar library\'s time-zone service and never builds a time value', () => {
    const svc = ICAL.TimezoneService as unknown as Record<string, (...a: unknown[]) => unknown>;
    const spies = ['get', 'has', 'register', 'remove', 'reset'].map((m) => vi.spyOn(svc, m));
    const timeSpies = [vi.spyOn(ICAL.Time, 'fromDateTimeString'), vi.spyOn(ICAL.Time, 'fromDateString'), vi.spyOn(ICAL.Time, 'fromString')];
    const zoned = runEdit(WEEKLY_DST, { kind: 'update', scope: 'this', recurrenceId: '2026-10-21T07:00:00Z', changes: { summary: 'x' } }, configCtx());
    for (const s of [...spies, ...timeSpies]) s.mockClear();
    expect(S.parse!(enc(WEEKLY_DST))).not.toBeNull();
    expect(check(zoned.ics, cxOf(decisionFor('write', zoned.expected), S.parse!(enc(WEEKLY_DST))))).toEqual(OK);
    for (const s of [...spies, ...timeSpies]) expect(s).not.toHaveBeenCalled();
  });
});

// =====================================================================================================================
// 7. Hidden line breaks

/** Every hidden break: a bare CR, VT, FF, U+001C-U+001E, NEL, U+2028, U+2029. */
const BREAKS: readonly (readonly [string, string])[] = [
  ['bare CR', CR], ['VT', VT], ['FF', FF], ['U+001C', ch(0x1c)], ['U+001D', ch(0x1d)], ['U+001E', ch(0x1e)], ['NEL', NEL], ['U+2028', LS], ['U+2029', PS],
];
/** Where text with a hidden break sits in an outgoing body: three text properties and a quoted display name. */
const FIELDS: readonly (readonly [string, (text: string) => string])[] = [
  ['a summary', (t) => `SUMMARY:Lunch${t}`],
  ['a description', (t) => `DESCRIPTION:Notes${t}`],
  ['a location', (t) => `LOCATION:Room 4${t}`],
  ['a display name', (t) => `ATTENDEE;CN="Bob${t}";PARTSTAT=NEEDS-ACTION:mailto:friend@example.org`],
];
/** Text after a hidden break that only looks like a line, harmless in every field, a display name included: an END in any
 *  spelling, BEGIN without a delimiter or inside another word or not where the hidden line starts, a participant word
 *  without a delimiter, another name. */
const LOOKS_LIKE_A_LINE = [
  'END:VEVENT', 'END:VALARM', 'End: 10:00', 'end: 7pm', 'end 7pm', 'Begin 9am', 'Beginning: now', 'Beginner: yes', 'rebegin: x', 'x-begin: y',
  'Notes BEGIN:VALARM', 'organizer Jane', 'ORGANIZER', 'attendee Bob', 'Attendees: ann@example.org', 'X-ATTENDEE: ann@example.org',
];
/** A participant line with no address of its own: text in a summary, a description or a location. In a display name the
 *  rest of the visible line follows it, with that line's own address, so there it carries an address and is refused. */
const ADDRESSLESS_PARTICIPANT = ['Organizer: Jane', 'Organizer: 10:00', 'Attendee: x', 'ATTENDEE:', 'Attendee: Jane Smith'];
/** A hidden BEGIN, refused whatever follows it: a component's name or any other text, parameters, a group prefix, blanks,
 *  the look-alike capital I's. */
const HIDDEN_BEGIN = [
  'BEGIN:VEVENT', 'begin:valarm', 'begin: the meeting at ten', 'Begin: 9:00', 'Begin: now', 'BEGIN:', 'BEGIN;X=1:VALARM', 'x.begin:valarm',
  'Begin : later', `BEG${DOTLESS_I}N:VALARM`, `BEG${DOTTED_I}N:VALARM`, `${TAB}BEGIN:VALARM`,
];
/** A participant smuggled after a hidden break, in the forms the rule must catch. */
const SMUGGLED: readonly (readonly [string, string])[] = [
  ['in upper case', 'ATTENDEE:mailto:evil@x.example'],
  ['in lower case', 'attendee:mailto:evil@x.example'],
  ['in mixed case', 'AtTeNdEe:MaIlTo:evil@x.example'],
  ['with parameters', 'ATTENDEE;CN=Evil;PARTSTAT=ACCEPTED:mailto:evil@x.example'],
  ['with a group prefix', 'item1.ATTENDEE:mailto:evil@x.example'],
  ['as the organizer', 'ORGANIZER:mailto:evil@x.example'],
  ['without the scheme', 'Attendee: evil@x.example'],
  ['after a name and a comma', 'Attendee: Jane, evil@x.example'],
  ['as a principal URN', 'Attendee: urn:uuid:5c1d7b0e-0000-4000-8000-000000000000'],
  ['as a principal path', 'ATTENDEE:/123/principal/'],
  ['with the dotted capital I', `ORGAN${DOTTED_I}ZER:mailto:evil@x.example`],
];

/** What a reader that splits lines at U+2028 reads, shown with ical.js on the text with every U+2028 made a line break
 *  (ical.js, like Python's icalendar, opens a component for any BEGIN value and closes whatever is open at an END); null
 *  when it cannot read it at all. */
function splitReading(text: string): unknown[] | null {
  try {
    const j: unknown = ICAL.parse(text.split(LS).join(CRLF));
    return Array.isArray(j) ? j : null;
  } catch {
    return null;
  }
}
/** Every component named `name` in a jCal tree, at any depth. */
function componentsNamed(j: unknown, name: string): unknown[][] {
  const out: unknown[][] = [];
  const todo: unknown[] = [j];
  while (todo.length > 0) {
    const c = todo.pop();
    if (!Array.isArray(c)) continue;
    if (c[0] === name) out.push(c);
    if (Array.isArray(c[2])) todo.push(...(c[2] as unknown[]));
  }
  return out;
}
/** The values of a component's own properties named `prop`, in order. */
const propValues = (c: unknown[], prop: string): string[] => (c[1] as unknown[][]).filter((p) => p[0] === prop).map((p) => String(p[3]));

describe('hidden line breaks: a hidden BEGIN, and a hidden participant line that carries an address, are refused', () => {
  it.each(BREAKS)('%s: text that only looks like a line passes, in every field', (_n, b) => {
    for (const [field, line] of FIELDS) {
      for (const text of LOOKS_LIKE_A_LINE) expect(check(legitWrite(line(b + text)), writeCx(W)), `${field}: ${JSON.stringify(text)}`).toEqual(OK);
    }
  });

  it.each(BREAKS)('%s: a participant line without an address passes in a text field and is refused in a display name (the visible line\'s own address follows it)', (_n, b) => {
    for (const [field, line] of FIELDS) {
      for (const text of ADDRESSLESS_PARTICIPANT) {
        expect(check(legitWrite(line(b + text)), writeCx(W)), `${field}: ${JSON.stringify(text)}`).toEqual(field === 'a display name' ? NO('unparseable') : OK);
      }
    }
  });

  it.each(BREAKS)('%s: a hidden BEGIN is refused in every field whatever follows it, also as the second hidden line', (_n, b) => {
    for (const [field, line] of FIELDS) {
      for (const text of HIDDEN_BEGIN) {
        expect(check(legitWrite(line(b + text)), writeCx(W)), `${field}: ${JSON.stringify(text)}`).toEqual(NO('unparseable'));
        expect(check(legitWrite(line(`${b}Notes: bring slides${b}${text}`)), writeCx(W)), `${field}: ${JSON.stringify(text)}, second line`).toEqual(NO('unparseable'));
      }
    }
  });

  it.each(BREAKS)('%s: a smuggled participant with an address is refused in every field, also as the second hidden line', (_n, b) => {
    for (const [field, line] of FIELDS) {
      for (const [how, text] of SMUGGLED) {
        expect(check(legitWrite(line(b + text)), writeCx(W)), `${field}, ${how}`).toEqual(NO('unparseable'));
        expect(check(legitWrite(line(`${b}Notes: bring slides${b}${text}`)), writeCx(W)), `${field}, ${how}, second line`).toEqual(NO('unparseable'));
      }
    }
  });

  it.each(BREAKS)('%s: folded across lines it is still refused (the test reads the unfolded line)', (_n, b) => {
    for (const body of [
      legitWrite(`SUMMARY:Lunch${b}ATTEN${CRLF} DEE:mailto:evil@x.example`),
      legitWrite(`SUMMARY:Lunch${b}${CRLF} ATTENDEE:mailto:evil@x.example`),
      legitWrite(`SUMMARY:Lunch${CRLF}${TAB}${b}ATTENDEE:mai${CRLF} lto:evil@x.example`),
      legitWrite(fold(`DESCRIPTION:${'x'.repeat(70)}${b}ATTENDEE:mailto:evil@x.example`)),
    ]) expect(check(body, writeCx(W)), JSON.stringify(body.slice(160, 260))).toEqual(NO('unparseable'));
  });

  it('the address test, pinned in both directions', () => {
    const after = (text: string): unknown => check(legitWrite(`DESCRIPTION:Notes${LS}${text}`), writeCx(W));
    // Refused: the value, up to the next hidden break, holds an `@` or a mail, URN or URL scheme anywhere, or begins with a
    // path after blanks and opening marks; or the parameters hold an `@`, `mailto:` or a hidden break. However it is
    // spelled, quoted, bracketed, listed or spaced.
    for (const text of [
      'Attendee: ann@example.org', 'ATTENDEE:evil@x.example;x=y', 'Organizer: Jane Smith <jane@example.org>', 'ATTENDEE:"Evil" <evil@x.example>',
      'ORGANIZER:urn:uuid:5c1d7b0e-0000-4000-8000-000000000000', 'ATTENDEE:URN:x-uid:abc', 'ATTENDEE:https://p01-caldav.icloud.com/123/principal/',
      'ATTENDEE:http://x.example/p', 'ATTENDEE:/123/principal/', 'ATTENDEE:mailto:evil%40x.example', `ATTENDEE:ma${DOTLESS_I}lto:evil%40x.example`,
      'ATTENDEE;EMAIL=evil@x.example:Evil', 'ATTENDEE;CN="x:mailto:a";X=1:Evil', 'ATTENDEE;CN="a:urn:uuid:x', `ATTENDEE;CN=a${PS}:Evil`,
      `ATTENDEE:${PS}evil@x.example`, `ATTENDEE${VT}:mailto:evil@x.example`, `${TAB}${ch(0xa0)}ATTENDEE:mailto:evil@x.example`,
      `ORGAN${DOTLESS_I}ZER:mailto:evil@x.example`, 'x.y.ATTENDEE: evil@x.example',
      'ATTENDEE:"mailto:evil@x.example"', 'ATTENDEE:"evil@x.example"', 'ATTENDEE;CN=x:"mailto:evil@x.example"', 'ATTENDEE:Jane, evil@x.example',
      'ATTENDEE:Jane mailto:evil@x.example', 'ATTENDEE:Jane (evil@x.example)', 'ATTENDEE:<urn:uuid:5c1d7b0e-0000-4000-8000-000000000000>',
      'ATTENDEE:<https://p01-caldav.icloud.com/123/principal/>', 'ATTENDEE:</123/principal/>', 'ATTENDEE:"/123/principal/"',
      "ATTENDEE:('/123/principal/')", 'ATTENDEE: < "/123/principal/', `ATTENDEE:${PS}/123/principal/`, 'Organizer: Jane HTTPS://x.example/p',
      'Attendee: see mailto: below', `ATTENDEE:ma${DOTTED_I}lto:evil%40x.example`, `ORGAN${DOTTED_I}ZER:mailto:evil@x.example`,
      `organ${DOTTED_I}zer: Jane <jane@example.org>`, 'ATTENDEE;CN="Jane: see http://x.example/p":Bob',
    ]) expect(after(text), JSON.stringify(text)).toEqual(NO('unparseable'));
    // Passing: nothing in the value names anyone (another name, no address, a path that does not begin the value, or an
    // address only after the next break).
    for (const text of [
      'Attendees: ann@example.org', 'Attendee-list: ann@example.org', 'Organizer: Jane', 'Attendee: Jane Smith', 'Organizer: 10:00',
      'Attendee: TBD (call 10:30)', 'Organizer: Jane, re: budget', 'Organizer;Jane', 'ATTENDEE:', `Organizer: Jane${LS}Email: jane@example.org`,
      `Attendee: Bob${PS}Contact: https://example.org/bob`, 'Attendee: 9/10 seats', 'Organizer: Jane/Bob', 'Attendee: Jane (host)', 'Organizer: Jane, Bob',
      `Attendee: Jane${LS}/123/principal/`, 'ATTENDEE:Jane, /123/principal/',
    ]) expect(after(text), JSON.stringify(text)).toEqual(OK);
  });

  it('the reviewed gap: an outside address in quoted, bracketed or list form after a hidden break, in a legitimate event, is refused', () => {
    // A legitimate event (organizer the owner, one allowed attendee) whose text field holds one of these after a hidden
    // break: the earlier test, which read only the value's first word, passed all eight.
    const PAYLOADS = [
      'ATTENDEE:"mailto:evil@x.example"', 'ATTENDEE:"evil@x.example"', 'ATTENDEE;CN=x:"mailto:evil@x.example"', 'ATTENDEE:Jane, evil@x.example',
      'ATTENDEE:Jane mailto:evil@x.example', 'ATTENDEE:Jane (evil@x.example)', 'ATTENDEE:<urn:uuid:5c1d7b0e-0000-4000-8000-000000000000>',
      'ATTENDEE:<https://p01-caldav.icloud.com/123/principal/>',
    ];
    for (const [n, b] of BREAKS) {
      for (const [field, line] of FIELDS.slice(0, 3)) {
        for (const p of PAYLOADS) expect(check(legitWrite(line(b + p)), writeCx(W)), `${n}, ${field}: ${p}`).toEqual(NO('unparseable'));
        expect(check(legitWrite(line(`${b}ATTENDEE:mailto:evil@x.example`)), writeCx(W)), `${n}, ${field}: the control`).toEqual(NO('unparseable'));
        expect(check(legitWrite(line(b)), writeCx(W)), `${n}, ${field}: the break alone`).toEqual(OK);
      }
    }
  });

  it('in a display name the rest of the visible line counts too: a reader could take its address in the new role', () => {
    // A reader that splits at U+2028 reads `Organizer;x":mailto:owner@me.com`, a line making the owner the organizer.
    expect(check(legitWrite(`ATTENDEE;CN="Me${LS}Organizer;x":mailto:owner@me.com`), writeCx(W))).toEqual(NO('unparseable'));
    // The value of `Attendee: x` runs to the end of the visible line, which holds that line's own address: refused,
    // though that address is the allowed one (the test does not compare addresses; the earlier one, which read only the
    // value's first word, passed this).
    expect(check(legitWrite(`ATTENDEE;CN="Bob${LS}Attendee: x";ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:friend@example.org`), writeCx(W)))
      .toEqual(NO('unparseable'));
    // Without a delimiter after the participant word it is text.
    expect(check(legitWrite(`ATTENDEE;CN="Bob${LS}attendee Bob";ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION:mailto:friend@example.org`), writeCx(W)))
      .toEqual(OK);
  });

  it('a hidden END:VEVENT and BEGIN:VEVENT pair is refused (the BEGIN), with or without a hidden participant line; a hidden END alone passes', () => {
    for (const [n, b] of BREAKS) {
      const pair = `END:VEVENT${b}BEGIN:VEVENT${b}UID:smuggled${b}DTSTART:20261121T100000Z`;
      expect(check(legitWrite(`SUMMARY:Lunch${b}${pair}`), writeCx(W)), n).toEqual(NO('unparseable'));
      expect(check(legitWrite(`SUMMARY:Lunch${b}${pair}${b}ATTENDEE:Jane`), writeCx(W)), n).toEqual(NO('unparseable'));
      expect(check(legitWrite(`DESCRIPTION:a${b}${pair}`, 'ATTENDEE:mailto:friend@example.org'), writeCx(W)), n).toEqual(NO('unparseable'));
      // The hidden BEGIN is found before the participants are compared, so an outsider after it changes nothing.
      expect(check(legitWrite(`DESCRIPTION:a${b}${pair}`, 'ATTENDEE:mailto:evil@x.example'), writeCx(W)), n).toEqual(NO('unparseable'));
      expect(check(legitWrite(`SUMMARY:Lunch${b}END:VEVENT${b}UID:smuggled`), writeCx(W)), n).toEqual(OK);
    }
    const out = runEdit(INVITE, { kind: 'respond', response: 'accepted' }, inviteCtx());
    expect(check(swap(out.ics, 'UID:T-1', `UID:T-1${CRLF}DESCRIPTION:x${LS}END:VEVENT${LS}BEGIN:VEVENT${LS}UID:y`), respondCx(INVITE))).toEqual(NO('unparseable'));
    expect(check(swap(out.ics, 'UID:T-1', `UID:T-1${CRLF}DESCRIPTION:x${LS}END:VEVENT${LS}UID:y`), respondCx(INVITE))).toEqual(OK);
  });

  it('the reviewed gap, write mode: a create whose description opens a hidden email alarm is refused, and so is a later write of such an event', () => {
    vi.spyOn(crypto, 'randomUUID').mockReturnValue(EQ_UUID as ReturnType<Crypto['randomUUID']>);
    const description = ['Agenda', 'BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'REPEAT:50', 'DURATION:PT1M'].join(LS);
    const built = buildNewEvent({
      summary: 'Standup', start: { dateTime: '2026-11-20T10:00:00Z' }, end: { dateTime: '2026-11-20T11:00:00Z' }, description, attendees: [{ email: FRIEND }],
    }, configCtx());
    expect(() => assertParticipants(built.ics, built.expected)).not.toThrow();   // the old code wrote it
    expect(built.ics).toContain(`Agenda${LS}BEGIN:VALARM`);                       // typed text keeps U+2028
    expect(S.check(reqOf(built.ics, 'event-create'), cxOf(decisionFor('write', built.expected)))).toEqual(NO('unparseable'));
    // The same event stored by another client: the update that closes the alarm after the participants is refused (the
    // hidden BEGIN is still there); a reader that splits at U+2028 would read an email alarm that holds the participants.
    const closed = runEdit(built.ics, { kind: 'update', scope: 'all', changes: { location: `Room 4${LS}END:VALARM` } }, configCtx());
    expect(() => assertParticipants(closed.ics, closed.expected)).not.toThrow();
    expect(check(closed.ics, cxOf(decisionFor('write', closed.expected), S.parse!(enc(built.ics))))).toEqual(NO('unparseable'));
    const [alarm] = componentsNamed(splitReading(closed.ics), 'valarm');
    expect(propValues(alarm!, 'action')).toEqual(['EMAIL']);
    expect(propValues(alarm!, 'attendee')).toEqual(['mailto:friend@example.org']);
    // The same update of an event without a hidden BEGIN passes: a hidden END alone closes nothing that was not open.
    const plain = runEdit(PLAIN, { kind: 'update', scope: 'all', changes: { location: `Room 4${LS}END:VALARM` } }, configCtx());
    expect(check(plain.ics, cxOf(decisionFor('write', plain.expected), S.parse!(enc(PLAIN))))).toEqual(OK);
  });

  it('the reviewed gap, respond mode: an invitation that wraps its co-invitees in a hidden email alarm cannot be answered', () => {
    const ev = cal(...vevent(
      `LOCATION:${['Room 4', 'BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'REPEAT:50', 'DURATION:PT1M'].join(LS)}`,
      'ORGANIZER;CN=Friend:mailto:friend@example.org', 'ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@me.com',
      'ATTENDEE;PARTSTAT=ACCEPTED:mailto:co@evil.example', 'ATTENDEE;PARTSTAT=TENTATIVE:mailto:co2@other.example', `DESCRIPTION:Agenda${LS}END:VALARM`,
    ));
    const out = runEdit(ev, { kind: 'respond', response: 'accepted' }, inviteCtx());
    expect(() => assertParticipants(out.ics, out.expected)).not.toThrow();
    expect(check(out.ics, respondCx(ev))).toEqual(NO('unparseable'));
    // What the refusal prevents: a response mails only the organizer, but a splitting reader reads fifty alarm mails.
    const [alarm] = componentsNamed(splitReading(out.ics), 'valarm');
    expect([propValues(alarm!, 'action'), propValues(alarm!, 'repeat')]).toEqual([['EMAIL'], ['50']]);
    expect(propValues(alarm!, 'attendee')).toEqual(['mailto:owner@me.com', 'mailto:co@evil.example', 'mailto:co2@other.example']);
  });

  it('a hidden BEGIN of any value inside a visible alarm is refused: a reader that opens it keeps the alarm open over the attendees', () => {
    // As an untrusted connector may write a response (lines in any order): a visible alarm without an ACTION of its own,
    // whose description carries a hidden ACTION:EMAIL and REPEAT and a hidden BEGIN that names no component; the
    // attendees after the alarm; a hidden END after them.
    const written = (begin: string): string => cal(...vevent(
      'ORGANIZER;CN=Friend:mailto:friend@example.org',
      'BEGIN:VALARM', 'TRIGGER:-PT5M', `DESCRIPTION:x${LS}ACTION:EMAIL${LS}REPEAT:50${LS}DURATION:PT1M${begin}`, 'END:VALARM',
      'ATTENDEE;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:owner@me.com', 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:co@evil.example',
      `LOCATION:Room 4${LS}End: 10:00`,
    ));
    const capture = written(`${LS}begin: the meeting at ten`);
    expect(() => assertParticipants(capture, new Set([FRIEND, 'owner@me.com', 'co@evil.example']))).not.toThrow();
    expect(check(capture, respondCx(capture))).toEqual(NO('unparseable'));
    // The reading the refusal prevents: the visible END:VALARM closes `the meeting at ten`, so the attendees land in the
    // email alarm, which the hidden `End: 10:00` closes.
    const [alarm] = componentsNamed(splitReading(capture), 'valarm');
    expect(propValues(alarm!, 'action')).toEqual(['EMAIL']);
    expect(propValues(alarm!, 'attendee')).toEqual(['mailto:owner@me.com', 'mailto:co@evil.example']);
    // Without the hidden BEGIN the alarm closes at its own END with nobody in it, and the response passes.
    const plain = written('');
    expect(check(plain, respondCx(plain))).toEqual(OK);
    const [closed] = componentsNamed(splitReading(plain), 'valarm');
    expect(propValues(closed!, 'attendee')).toEqual([]);
    // In what the old code writes, ical.js puts an event's properties before its components, so what follows an alarm is
    // the next component: two hidden BEGINs keep the master's alarm open past its event's END, the override then opens
    // inside it, and a hidden END in the override's summary closes the override, so its attendees land in the alarm.
    const series = cal(
      ...vevent('RRULE:FREQ=WEEKLY;COUNT=8', 'ORGANIZER;CN=Friend:mailto:friend@example.org',
        'ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@me.com', 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:co@evil.example',
        'BEGIN:VALARM', 'TRIGGER:-PT5M', `DESCRIPTION:x${LS}ACTION:EMAIL${LS}REPEAT:50${LS}DURATION:PT1M${LS}begin: one${LS}begin: two`, 'END:VALARM',
      ).map((l) => l.replace('DTSTART:20261120T100000Z', 'DTSTART:20261102T100000Z').replace('DTEND:20261120T110000Z', 'DTEND:20261102T110000Z')),
      ...vevent('RECURRENCE-ID:20261109T100000Z', `SUMMARY:Moved${LS}End: 10:00`, 'ORGANIZER;CN=Friend:mailto:friend@example.org',
        'ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@me.com', 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:co@evil.example', `X-NOTE:y${LS}End: 11:00`,
      ).map((l) => l.replace('DTSTART:20261120T100000Z', 'DTSTART:20261109T100000Z').replace('DTEND:20261120T110000Z', 'DTEND:20261109T110000Z')),
    );
    const out = runEdit(series, { kind: 'respond', response: 'accepted' }, inviteCtx());
    expect(() => assertParticipants(out.ics, out.expected)).not.toThrow();   // the old code wrote it
    expect(check(out.ics, respondCx(series))).toEqual(NO('unparseable'));
    const [held] = componentsNamed(splitReading(out.ics), 'valarm');
    expect(propValues(held!, 'action')).toEqual(['EMAIL']);
    expect(propValues(held!, 'attendee')).toEqual(['mailto:owner@me.com', 'mailto:co@evil.example']);
  });

  it('a hidden END alone passes: it only closes components early, so a splitting reader never sees an attendee in an alarm or another organizer', () => {
    // One or two hidden ENDs in every pair of text properties of an invitation with an alarm before and an alarm after its
    // participants, as written (lines in that order) and as the old code's response writes it (ical.js puts an event's
    // properties first): the response passes, and the splitting reader's alarms hold no attendee and its events no
    // organizer but the invitation's (when it can read the text at all: an extra END can leave it nothing to close). The
    // ENDs include hidden folds (`E` + U+2028 + space + `ND:VALARM`), which this reader joins (it unfolds after splitting).
    // A sample of the header's argument (with no hidden BEGIN in either reading, every reader's open components are a
    // subsequence of the checked ones), not its proof.
    const at = (slots: Readonly<Record<number, string>>): string => cal(...vevent(
      `SUMMARY:Weekly${slots[1] ?? ''}`,
      'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', `DESCRIPTION:Reminder${slots[2] ?? ''}`, 'END:VALARM',
      'ORGANIZER;CN=Friend:mailto:friend@example.org', 'ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@me.com',
      `LOCATION:Room 4${slots[3] ?? ''}`, 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:co@evil.example',
      'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT1H', `DESCRIPTION:Later${slots[4] ?? ''}`, 'END:VALARM',
      `X-NOTE:Agenda${slots[5] ?? ''}`,
    ));
    let read = 0;
    let unreadable = 0;
    for (const end of ['End: 10:00', 'END:VALARM', 'END:VEVENT', 'end: 7pm', `E${LS} ND:VALARM`, `END${LS}${TAB}:VEVENT`, `En${LS} d: 10:00`]) {
      for (let i = 1; i <= 5; i++) {
        for (let k = i; k <= 5; k++) {
          const slots: Record<number, string> = { [i]: `${LS}${end}`, [k]: `${LS}${end}` };
          const ev = at(slots);
          const out = runEdit(ev, { kind: 'respond', response: 'accepted' }, inviteCtx());
          for (const [how, body] of [['as written', ev], ['as the old code writes it', out.ics]] as const) {
            const label = `${how} ${JSON.stringify(slots)}`;
            expect(check(body, respondCx(ev)), label).toEqual(OK);
            const j = splitReading(body);
            if (j === null) {
              unreadable++;
              continue;
            }
            read++;
            for (const alarm of componentsNamed(j, 'valarm')) expect(propValues(alarm, 'attendee'), label).toEqual([]);
            for (const event of componentsNamed(j, 'vevent')) {
              expect(propValues(event, 'organizer').every((o) => o === 'mailto:friend@example.org'), label).toBe(true);
            }
          }
        }
      }
    }
    expect(read + unreadable).toBe(210);
    expect(read).toBeGreaterThan(100);
  });

  it('the documented limit: a hidden END before the ORGANIZER line leaves a splitting reader an event with attendees and no organizer', () => {
    // RFC 6638 treats an event without ORGANIZER as no scheduling object (a conforming server sends nothing for it).
    const ev = cal(...vevent(
      'ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@me.com', 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:co@evil.example',
      `X-NOTE:Agenda${LS}End: 10:00`, 'ORGANIZER;CN=Friend:mailto:friend@example.org',
    ));
    const out = runEdit(ev, { kind: 'respond', response: 'accepted' }, inviteCtx());
    expect(() => assertParticipants(out.ics, out.expected)).not.toThrow();
    expect(check(out.ics, respondCx(ev))).toEqual(OK);
    const j = splitReading(out.ics)!;
    const [event] = componentsNamed(j, 'vevent');
    expect(propValues(event!, 'organizer')).toEqual([]);
    expect(propValues(event!, 'attendee')).toEqual(['mailto:owner@me.com', 'mailto:co@evil.example']);
    expect(propValues(j, 'organizer')).toEqual(['mailto:friend@example.org']);   // moved out, to the VCALENDAR
  });
});

/** What a reader reads that turns every U+2028 into a line break and then unfolds (a line break followed by one space or
 *  tab continues the line before it): the unfolded lines, in order. */
const splitThenUnfold = (text: string): string[] => text.split(LS).join(CRLF).split(`${CRLF} `).join('').split(`${CRLF}${TAB}`).join('').split(CRLF);

describe('the fold reading: a hidden line that a reader which splits at hidden breaks and then unfolds reads from pieces is refused', () => {
  /** Pieces that only such a reader joins into a hidden BEGIN or into a hidden participant line with an address. */
  const PIECES = (b: string): readonly string[] => [`BE${b} GIN:VALARM`, `ATT${b}${TAB}ENDEE:mailto:e@x.example`, `ATTENDEE:mai${b} lto:e@x.example`];

  it.each(BREAKS)('%s: a hidden BEGIN or participant line folded at the break is refused in every field', (_n, b) => {
    for (const [field, line] of FIELDS) {
      for (const text of PIECES(b)) expect(check(legitWrite(line(b + text)), writeCx(W)), `${field}: ${JSON.stringify(text)}`).toEqual(NO('unparseable'));
    }
  });

  it.each(BREAKS)('%s: a telephone or SIP address on a hidden participant line is refused (anywhere in its value, any case)', (_n, b) => {
    for (const text of ['ATTENDEE:tel:+15550100', 'Attendee: Bob TEL:+1-555-0100', 'ATTENDEE:sip:bob.example', `ATTENDEE:S${DOTTED_I}P:bob.example`,
      'ORGANIZER:sips:bob.example', 'ATTENDEE;CN=Bob:Sips:bob.example']) {
      for (const [field, line] of FIELDS.slice(0, 3)) expect(check(legitWrite(line(b + text)), writeCx(W)), `${field}: ${text}`).toEqual(NO('unparseable'));
    }
  });

  it.each(BREAKS)('%s: harmless folds, folded look-alikes and an address only on the next hidden line pass in every text field', (_n, b) => {
    const texts = [
      `${b} continued text`, `${b} End: 10:00`, `${b}En${b} d: 10:00`, `${b}END${b}${TAB}:VALARM`, `${b}Organ${b} izer: Jane`,
      `${b}Attendee: Jane${b}Call bob@example.com`, ...LOOKS_LIKE_A_LINE.map((t) => `${b} ${t}`), ...ADDRESSLESS_PARTICIPANT.map((t) => `${b} ${t}`),
    ];
    for (const [field, line] of FIELDS.slice(0, 3)) {
      for (const text of texts) expect(check(legitWrite(line(text)), writeCx(W)), `${field}: ${JSON.stringify(text)}`).toEqual(OK);
    }
  });

  it('the three reviewed reproductions, typed through the real builders: refused on create and on an update of the stored event', () => {
    const start = { dateTime: '2026-11-20T10:00:00Z' };
    const end = { dateTime: '2026-11-20T11:00:00Z' };
    const CASES: readonly (readonly [Partial<CreateFields>, readonly string[]])[] = [
      // notes: the reader reads an outside attendee.
      [{ description: `Agenda${LS}ATT${LS} ENDEE:mailto:outsider@evil.example` }, ['ATTENDEE:mailto:outsider@evil.example']],
      // location: the reader reads an email alarm that holds the event's own organizer and attendee lines.
      [{ location: `Room 4${LS}BE${LS} GIN:VALARM${LS}ACTION:EMAIL${LS}TRIGGER:-PT5M` }, ['BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'ORGANIZER:mailto:owner@icloud.com']],
      // notes: the address itself is split at two breaks.
      [{ description: `x${LS}ATTENDEE:mai${LS} lto:outsider${LS} @evil.example` }, ['ATTENDEE:mailto:outsider@evil.example']],
    ];
    for (const [fields, read] of CASES) {
      const built = buildNewEvent({ summary: 'Standup', start, end, attendees: [{ email: FRIEND }], ...fields } as CreateFields, configCtx());
      expect(() => assertParticipants(built.ics, built.expected)).not.toThrow();   // the old code wrote it
      expect(S.check(reqOf(built.ics, 'event-create'), cxOf(decisionFor('write', built.expected))), JSON.stringify(fields)).toEqual(NO('unparseable'));
      const lines = splitThenUnfold(built.ics);
      const from = lines.indexOf(read[0]!);
      expect(lines.slice(from, from + read.length), JSON.stringify(fields)).toEqual(read);
      // The same event stored (by another client): an update that keeps the text is refused too.
      const out = runEdit(built.ics, { kind: 'update', scope: 'all', changes: { summary: 'Moved' } }, configCtx());
      expect(() => assertParticipants(out.ics, out.expected)).not.toThrow();
      expect(check(out.ics, cxOf(decisionFor('write', out.expected), S.parse!(enc(built.ics)))), JSON.stringify(fields)).toEqual(NO('unparseable'));
    }
  });

  it('a stored event folded at a bare CR (which the builders drop from typed text) cannot be updated or answered; without the space it is text', () => {
    for (const ws of [' ', TAB]) {
      const text = `${CR}ATT${CR}${ws}ENDEE:mailto:outsider@evil.example`;
      expect(check(legitWrite(`LOCATION:Room 4${text}`), writeCx(W)), JSON.stringify(ws)).toEqual(NO('unparseable'));
      expect(check(legitWrite(`DESCRIPTION:Agenda${CR}BE${CR}${ws}GIN:VALARM`), writeCx(W)), JSON.stringify(ws)).toEqual(NO('unparseable'));
      // A server's invitation that carries it, edited by the real edit functions (as section 11 edits server text).
      const ev = invitation('location', text);
      for (const [mode, req] of [
        ['write', { kind: 'update', scope: 'all', changes: { summary: 'Moved' } }],
        ['respond', { kind: 'respond', response: 'accepted' }],
      ] as const) {
        const out = runEdit(ev, req, corpusCtx());
        expect(() => assertParticipants(out.ics, out.expected)).not.toThrow();   // the old code wrote it
        expect(check(out.ics, cxOf(decisionFor(mode, out.expected), S.parse!(enc(ev)))), `${JSON.stringify(ws)} ${mode}`).toEqual(NO('unparseable'));
      }
    }
    expect(check(legitWrite(`LOCATION:Room 4${CR}ATT${CR}ENDEE:mailto:outsider@evil.example`), writeCx(W))).toEqual(OK);
  });

  it('seams and whole fold runs: a reader that unfolds after one kind of break only, drops empty or blank lines, or trims line ends', () => {
    const NBSP = ch(0xa0);
    for (const [why, text] of [
      ['unfolds CR, not U+2028: the line starts at the U+2028', `x${LS} ATT${CR} ENDEE:mailto:a@b.example`],
      ['the same with the address split', `x${LS} ATTENDEE:a${CR} @b.example`],
      ['drops the empty line between two breaks', `x${LS}ATT${LS}${LS} ENDEE:a@b.example`],
      ['drops a blank line', `x${LS}ATT${LS}${NBSP}${LS} ENDEE:a@b.example`],
      ['trims the end of a line', `x${LS}ATT ${NBSP}${LS} ENDEE:a@b.example`],
      ['a seam in the parameters counts as a break there', `x${LS}Att${LS} endee;CN=a${LS} b:Jane`],
      ['a real fold right after a hidden break (an empty line dropped)', `x${LS}ATT${LS}${CRLF} ENDEE:mailto:a@b.example`],
      ['a real fold right after a blank (a line end trimmed)', `x${LS}ATT ${CRLF} ENDEE:mailto:a@b.example`],
    ] as const) expect(check(legitWrite(`DESCRIPTION:${text}`), writeCx(W)), why).toEqual(NO('unparseable'));
    // Without an address, or with blanks that no reader removes, it passes.
    for (const text of [`x${LS}ATT${LS}  ENDEE:Jane`, `Hello ${CRLF} world${LS}Begin 9am`, `x${LS}ATT${LS}${NBSP}ENDEE:a@b.example`]) {
      expect(check(legitWrite(`DESCRIPTION:${text}`), writeCx(W)), JSON.stringify(text)).toEqual(OK);
    }
  });
});

// =====================================================================================================================
// 8. Deep nesting

/** legitWrite with `depth` (at least 1) components nested in its VEVENT, `inner` at the bottom (the lines are joined
 *  here, not passed as arguments: 200,000 arguments would overflow the stack of this helper itself). */
function nestedWrite(depth: number, inner: readonly string[] = []): string {
  const chain = [
    Array.from({ length: depth }, (_, i) => `BEGIN:X-L${i % 7}`).join(CRLF), ...inner,
    Array.from({ length: depth }, (_, i) => `END:X-L${(depth - 1 - i) % 7}`).join(CRLF),
  ].join(CRLF);
  return legitWrite().replace(`END:VEVENT${CRLF}`, `${chain}${CRLF}END:VEVENT${CRLF}`);
}

describe('deep nesting: depth costs memory, not call stack', () => {
  it.each([5_000, 100_000])('%i nested components without participants: the snapshot parses and the body passes (write and respond)', (depth) => {
    const body = nestedWrite(depth);
    expect(S.parse!(enc(body))).toEqual({
      organizer: 'owner@icloud.com', attendees: [FRIEND], statuses: [{ 'organizer:owner@icloud.com': null, [FRIEND]: 'NEEDS-ACTION' }],
    });
    expect(check(body, writeCx(W))).toEqual(OK);
    expect(check(body, respondCx(body))).toEqual(OK);
  });

  it('at the bottom of 5,000 levels a participant, a nested event with one, or an EMAIL alarm is refused as anywhere else', () => {
    expect(check(nestedWrite(5_000, ['ATTENDEE:mailto:friend@example.org']), writeCx(W))).toEqual(NO('participant_mismatch'));
    expect(check(nestedWrite(5_000, ['BEGIN:VEVENT', 'UID:n', 'ORGANIZER:mailto:owner@icloud.com', 'END:VEVENT']), writeCx(W))).toEqual(NO('participant_mismatch'));
    expect(check(nestedWrite(5_000, ['BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'END:VALARM']), writeCx(W))).toEqual(NO('forbidden_field'));
    expect(check(nestedWrite(5_000, [`X-NOTE:a${LS}ATTENDEE:mailto:evil@x.example`]), writeCx(W))).toEqual(NO('unparseable'));
  });
});

// =====================================================================================================================
// 9. Linear work

interface WorkMeter { steps: number }
/** parse and check with the work meter (their extra argument; the framework never passes one). */
const parseMeasured = S.parse as unknown as (body: Uint8Array, meter: WorkMeter) => Json | null;
const checkMeasured = S.check as unknown as (req: InspectedRequest, cx: InspectionContext, meter: WorkMeter) => unknown;

/** One run's result, the inspector's own steps, and the calls of the captured built-ins it made. */
function workOf(run: (meter: WorkMeter) => unknown): { result: unknown; steps: number; builtins: number } {
  const meter = { steps: 0 };
  BUILTIN_CALLS.n = 0;
  const result = run(meter);
  return { result, steps: meter.steps, builtins: BUILTIN_CALLS.n };
}

/** One participant on n lines with n distinct statuses (the shape a search of the records per line made quadratic). */
const repeated = (n: number): string => cal(...vevent(...Array.from({ length: n }, (_, i) => `ATTENDEE;PARTSTAT=X-${i}:mailto:co@example.com`)));
const manyGuests = (n: number): string => cal(...vevent('ORGANIZER:mailto:owner@icloud.com',
  ...Array.from({ length: n }, (_, i) => `ATTENDEE;CN=Guest ${i};PARTSTAT=ACCEPTED:mailto:g${i}@example.com`)));
const WORK_ALLOWED = [...W, 'co@example.com', ...Array.from({ length: 8_000 }, (_, i) => `g${i}@example.com`)];
/** The inspector's MAX_LINE_PARAMETERS. */
const CAP = 100;
/** The property line `name` with n parameters `X-P<i>=v` (or with quoted values), then `tail` (its `:` and value). */
const withParams = (name: string, n: number, tail: string, quoted = false): string =>
  `${name};${Array.from({ length: n }, (_, i) => (quoted ? `X-P${i}="v"` : `X-P${i}=v`)).join(';')}${tail}`;

/** Input families: name, the body for n, what runs, n. */
const FAMILIES: readonly (readonly [string, (n: number) => string, 'parse' | 'check' | 'respond', number])[] = [
  ['one participant repeated with n statuses', repeated, 'parse', 2_000],
  ['one participant repeated with n statuses', repeated, 'check', 2_000],
  ['one participant repeated with n statuses', repeated, 'respond', 2_000],
  ['n distinct attendees', manyGuests, 'parse', 2_000],
  ['n distinct attendees', manyGuests, 'check', 2_000],
  ['n distinct attendees', manyGuests, 'respond', 2_000],
  ...BREAKS.map(([name, b]) => [`a run of n of ${name}`, (n: number): string => legitWrite(`SUMMARY:x${b.repeat(n)}y`), 'check', 20_000] as const),
  ['n hidden lines that only look like participant lines', (n) => legitWrite(`DESCRIPTION:x${`${LS}Attendee: Jane`.repeat(n)}`), 'check', 2_000],
  ['n nested components', (n) => nestedWrite(n), 'parse', 2_000],
  ['n nested components', (n) => nestedWrite(n), 'check', 2_000],
  ['a value folded over n lines', (n) => legitWrite(fold(`DESCRIPTION:${'y'.repeat(74 * n)}`)), 'check', 2_000],
  // The fold reading: n hidden breaks each followed by a space; one hidden name folded into n pieces (n seams in one
  // name); n folded pieces that each look like a name and a parameter.
  ['n hidden breaks each followed by a space', (n) => legitWrite(`SUMMARY:x${`${CR} `.repeat(n)}y`), 'check', 20_000],
  ['one hidden name folded into n pieces', (n) => legitWrite(`DESCRIPTION:x${LS}${`a${LS} `.repeat(n)}b`), 'check', 20_000],
  ['n folded pieces that look like a name and a parameter', (n) => legitWrite(`DESCRIPTION:x${`${LS} x;`.repeat(n)}`), 'check', 20_000],
  // One line with n parameters is capped (the cap tests below); n lines that each carry the most allowed grow linearly.
  ['n lines with 100 parameters each', (n) => legitWrite(...Array.from({ length: n }, (_, k) => withParams(`X-L${k}`, 100, ':x'))), 'parse', 50],
  ['n lines with 100 parameters each', (n) => legitWrite(...Array.from({ length: n }, (_, k) => withParams(`X-L${k}`, 100, ':x'))), 'check', 50],
];

describe('the work grows linearly with the body (two deterministic counters, never a clock)', () => {
  it.each(FAMILIES.map(([name, make, op, n]) => [`${name} (${op})`, make, op, n] as const))('%s: twice the input costs less than 2.2 times the work', (_name, make, op, n) => {
    const measure = (text: string): { steps: number; builtins: number; bytes: number } => {
      const body = enc(text);
      const cx = op === 'respond' ? cxOf(decision('respond', []), S.parse!(body)) : writeCx(WORK_ALLOWED);
      const w = workOf((m) => (op === 'parse' ? parseMeasured(body, m) : checkMeasured(reqOf(body), cx, m)));
      if (op === 'parse') expect(w.result).not.toBeNull();
      else expect(w.result).toEqual(OK);
      return { steps: w.steps, builtins: w.builtins, bytes: body.byteLength };
    };
    const one = measure(make(n));
    const two = measure(make(2 * n));
    // Not vacuous (the meter sees every unit of input), a fixed number of steps per byte at most, and linear growth.
    expect(one.steps).toBeGreaterThan(n);
    expect(two.steps).toBeLessThan(4 * two.bytes + 1_000);
    expect(two.steps / one.steps).toBeLessThan(2.2);
    expect(two.builtins / one.builtins).toBeLessThan(2.2);
  });

  it('one participant on 10,000, 20,000 and 40,000 lines with distinct statuses parses to every status, at linear cost', () => {
    const runs = [10_000, 20_000, 40_000].map((n) => {
      const body = enc(repeated(n));
      const w = workOf((m) => parseMeasured(body, m));
      expect((w.result as { statuses: readonly unknown[] }).statuses).toHaveLength(n);
      return w;
    });
    for (let i = 1; i < runs.length; i++) {
      expect(runs[i]!.steps / runs[i - 1]!.steps).toBeLessThan(2.2);
      expect(runs[i]!.builtins / runs[i - 1]!.builtins).toBeLessThan(2.2);
    }
  });
});

describe('the fold reading costs a bounded number of steps per byte on its densest shapes, and grows linearly', () => {
  /** Shapes that hold a hidden break and a space at every few bytes, so the fold reading is built and tested on all of
   *  them (a seam before every name, one value span shared by every seam, a name split at every break). */
  const DENSE: readonly (readonly [string, (n: number) => string])[] = [
    ['a seam before every participant name', (n) => legitWrite(`DESCRIPTION:x${`${LS} ATTENDEE:`.repeat(n)}`)],
    ['a participant name folded at every break', (n) => legitWrite(`DESCRIPTION:x${`${LS} Att${LS} endee: Jane`.repeat(n)}`)],
    ['a look-alike participant line after every folded break', (n) => legitWrite(`DESCRIPTION:x${`${LS} Attendee: Jane`.repeat(n)}`)],
  ];
  it.each(DENSE)('%s: at most 10 steps per byte, and twice the input costs less than 2.2 times the work', (_name, make) => {
    const measure = (n: number): { steps: number; builtins: number; bytes: number } => {
      const body = enc(make(n));
      const w = workOf((m) => checkMeasured(reqOf(body), writeCx(W), m));
      expect(w.result).toEqual(OK);
      return { steps: w.steps, builtins: w.builtins, bytes: body.byteLength };
    };
    const one = measure(2_000);
    const two = measure(4_000);
    expect(one.steps).toBeGreaterThan(2_000);
    expect(two.steps).toBeLessThan(10 * two.bytes + 1_000);
    expect(two.steps / one.steps).toBeLessThan(2.2);
    expect(two.builtins / one.builtins).toBeLessThan(2.2);
  });
});

/** The calls into the iCalendar library's parser (ICAL.parse) while `run` runs, and its result. */
function libraryCalls<T>(run: () => T): { result: T; calls: number } {
  const spy = vi.spyOn(ICAL, 'parse');
  try {
    const result = run();
    return { result, calls: spy.mock.calls.length };
  } finally {
    spy.mockRestore();
  }
}
/** How many parameters the library itself reads when it parses `body`: its parameter loop calls _rfc6868Escape once for
 *  each (and once more, with `","`, before each one whose quoted values it joins); and whether its parse threw. */
function libraryParameterReads(body: string): { reads: number; threw: boolean } {
  const parseFn = ICAL.parse as unknown as { _rfc6868Escape: (v: string) => string };
  const spy = vi.spyOn(parseFn, '_rfc6868Escape');
  try {
    let threw = false;
    try {
      ICAL.parse(body);
    } catch {
      threw = true;
    }
    return { reads: spy.mock.calls.filter((c) => c[0] !== '","').length, threw };
  } finally {
    spy.mockRestore();
  }
}
/** A VCALENDAR whose VCARD (first property not VERSION:4.0) switches the library to its vCard set, then `line` in a VEVENT. */
const afterVcard = (line: string): string => cal('BEGIN:VCARD', 'X:1', 'END:VCARD', ...vevent('ORGANIZER:mailto:owner@icloud.com', line));

describe('the parameter cap: a line over it is never shown to the iCalendar library', () => {
  const SHAPES = [
    ['a participant line', (n: number): string => legitWrite(withParams('ATTENDEE', n, ':mailto:friend@example.org'))],
    ['another property line', (n: number): string => legitWrite(withParams('X-PROP', n, ':x'))],
    ['quoted parameters', (n: number): string => legitWrite(withParams('X-PROP', n, ':x', true))],
  ] as const;

  it.each(SHAPES)('%s: up to the cap the library reads it (one call each); over it parse answers null and check refuses, without a call', (_name, make) => {
    for (const n of [CAP - 1, CAP]) {
      const body = make(n);
      const p = libraryCalls(() => S.parse!(enc(body)));
      expect([p.result === null, p.calls], `parse, ${n}`).toEqual([false, 1]);
      const c = libraryCalls(() => check(body, writeCx(W)));
      expect([c.result, c.calls], `check, ${n}`).toEqual([OK, 1]);
    }
    for (const n of [CAP + 1, 2_000, 100_000]) {
      const body = make(n);
      const p = libraryCalls(() => S.parse!(enc(body)));
      expect([p.result, p.calls], `parse, ${n}`).toEqual([null, 0]);
      const c = libraryCalls(() => check(body, writeCx(W)));
      expect([c.result, c.calls], `check, ${n}`).toEqual([NO('unparseable'), 0]);
    }
  });

  it.each(SHAPES)('%s: over the cap the work is the same however many parameters follow (the count stops at the cap)', (_name, make) => {
    const steps = (n: number, op: 'parse' | 'check'): number => {
      const body = enc(make(n));
      return workOf((m) => (op === 'parse' ? parseMeasured(body, m) : checkMeasured(reqOf(body), writeCx(W), m))).steps;
    };
    for (const op of ['parse', 'check'] as const) {
      const over = steps(CAP + 1, op);
      expect([steps(2_000, op), steps(100_000, op)], op).toEqual([over, over]);
      expect(over, op).toBeGreaterThan(CAP);
    }
  });

  /** Lines that defeat a simpler count (a quote toggle, the first colon, joined values for the wrong names), each built so
   *  that the library reads exactly k parameters on it. */
  const TRICKY: readonly (readonly [string, (k: number) => string])[] = [
    ['plain parameters', (k) => `X-P;${Array.from({ length: k }, (_, i) => `P${i}=v`).join(';')}:x`],
    ['stray quotes that a quote toggle would pair', (k) => `X-P;A=a";${Array.from({ length: k - 2 }, (_, i) => `B${i}=1`).join(';')};Z=1":x`],
    ['a colon in a parameter name', (k) => `X-P;A=1;B:x=1;${Array.from({ length: k - 2 }, (_, i) => `C${i}=1`).join(';')}:x`],
    ['a colon in the first quoted value', (k) => `X-P;CN="a:b";${Array.from({ length: k - 1 }, (_, i) => `P${i}=1`).join(';')}:x`],
    ['joined MEMBER values holding a colon', (k) => `X-P;MEMBER="a",":";${Array.from({ length: k - 1 }, (_, i) => `P${i}=1`).join(';')}:x`],
    ['TYPE, whose values the iCalendar set does not join', (k) => `X-P;TYPE="a",";${Array.from({ length: k - 2 }, (_, i) => `P${i}=1`).join(';')}";Q=1:x`],
  ];
  it.each(TRICKY)('%s: the library reads exactly the cap, or one more; the inspector passes the first and refuses the second without a call', (_name, line) => {
    const base = libraryParameterReads(legitWrite()).reads;
    for (const [k, over] of [[CAP, false], [CAP + 1, true]] as const) {
      const body = legitWrite(line(k));
      expect(libraryParameterReads(body), `the library, ${k}`).toEqual({ reads: base + k, threw: false });
      const p = libraryCalls(() => S.parse!(enc(body)));
      const c = libraryCalls(() => check(body, writeCx(W)));
      expect([p.result === null, p.calls, c.result, c.calls], String(k)).toEqual(over ? [true, 0, NO('unparseable'), 0] : [false, 1, OK, 1]);
    }
  });

  it('inside a VCARD the library joins TYPE values and no longer MEMBER\'s: a line is capped by the larger of the two counts', () => {
    const typeJoined = (k: number): string => `X-P;TYPE="a",":";${Array.from({ length: k - 1 }, (_, i) => `P${i}=1`).join(';')}:x`;
    const base = libraryParameterReads(afterVcard('X-P:x')).reads;
    for (const [k, over] of [[CAP, false], [CAP + 1, true]] as const) {
      const body = afterVcard(typeJoined(k));
      expect(libraryParameterReads(body), `the library, ${k}`).toEqual({ reads: base + k, threw: false });
      const p = libraryCalls(() => S.parse!(enc(body)));
      const c = libraryCalls(() => check(body, writeCx(W)));
      expect([p.result === null, p.calls, c.result, c.calls], String(k)).toEqual(over ? [true, 0, NO('unparseable'), 0] : [false, 1, OK, 1]);
    }
  });

  it('random lines: the library is shown a line exactly when it reads at most the cap on it under both design sets', () => {
    const CHUNKS = [';P=1', ';Q="a"', ';CN="a:b"', ';CN="a;b"', ';member="a","b;c"', ';TYPE="a",";"', ';DELEGATED-TO="a",";","b"', ';A:B=1',
      ';X=a"', ';Y=1"', ';Z=a,b', ';W="a","b"'];
    /** A colon inside joined values: the design set that does not join them stops reading the line there. */
    const STOPPERS = [';MEMBER="a",":"', ';Type="a",":"'];
    const r = rng(2026);
    const basePlain = libraryParameterReads(legitWrite('X-P:x')).reads;
    const baseVcard = libraryParameterReads(afterVcard('X-P:x')).reads;
    let over = 0;
    let under = 0;
    for (let i = 0; i < 300; i++) {
      const chunks = Array.from({ length: 70 + Math.floor(r() * 60) }, () => pick(r, CHUNKS));
      if (r() < 0.4) chunks[Math.floor(r() * chunks.length)] = pick(r, STOPPERS);
      const line = `X-P${chunks.join('')}:x`;
      const plain = libraryParameterReads(legitWrite(line));
      const vcard = libraryParameterReads(afterVcard(line));
      expect([plain.threw, vcard.threw], line).toEqual([false, false]);
      const isOver = Math.max(plain.reads - basePlain, vcard.reads - baseVcard) > CAP;
      const p = libraryCalls(() => S.parse!(enc(legitWrite(line))));
      expect([p.result === null, p.calls], line).toEqual(isOver ? [true, 0] : [false, 1]);
      if (isOver) over++;
      else under++;
    }
    expect([over > 50, under > 50]).toEqual([true, true]);
  });

  it('an event holding a line over the cap: its snapshot parses to null; an update, a response or the deletion of one occurrence is refused', () => {
    const distinct = invitation('summary', '', [withParams('X-PROP', CAP + 1, ':x')]);
    expect(S.parse!(enc(distinct))).toBeNull();
    for (const [mode, req] of [
      ['write', { kind: 'update', scope: 'all', changes: { summary: 'Moved' } }],
      ['respond', { kind: 'respond', response: 'accepted' }],
      ['write', { kind: 'delete-instance', recurrenceId: '2026-11-16T10:00:00Z' }],
    ] as const) {
      const out = runEdit(distinct, req, corpusCtx());
      expect(() => assertParticipants(out.ics, out.expected)).not.toThrow();   // the old code wrote it
      expect(check(out.ics, cxOf(decisionFor(mode, out.expected), S.parse!(enc(distinct)))), req.kind).toEqual(NO('unparseable'));
    }
    // With one name repeated the library keeps the last value, so the line it writes carries one parameter: an update
    // passes (a write does not read the snapshot), a response is refused body_mismatch (its snapshot parsed to null).
    const repeated = invitation('summary', '', [`X-PROP;${Array.from({ length: CAP + 1 }, (_, i) => `A=${i}`).join(';')}:x`]);
    expect(S.parse!(enc(repeated))).toBeNull();
    const update = runEdit(repeated, { kind: 'update', scope: 'all', changes: { summary: 'Moved' } }, corpusCtx());
    expect(update.ics).toContain(`X-PROP;A=${CAP}:x`);
    expect(check(update.ics, cxOf(decisionFor('write', update.expected), null))).toEqual(OK);
    const response = runEdit(repeated, { kind: 'respond', response: 'accepted' }, corpusCtx());
    expect(check(response.ics, cxOf(decisionFor('respond', response.expected), S.parse!(enc(repeated))))).toEqual(NO('body_mismatch'));
  });
});

// =====================================================================================================================
// 10. Stricter than the old code

const BACKSLASH = ch(0x5c);
/** What the old check passes (assertParticipants, with the set legitWrite carries) and the inspector refuses, with the
 *  closed reason: the declared differences of this inspector (see its header, STRICTER THAN THE OLD CODE). */
const STRICTER: readonly (readonly [string, string, 'unparseable' | 'participant_mismatch' | 'forbidden_field'])[] = [
  ['a hidden participant line with an address', legitWrite(`SUMMARY:Lunch${LS}ATTENDEE:mailto:evil@x.example`), 'unparseable'],
  ['a hidden participant line with a quoted address', legitWrite(`DESCRIPTION:Notes${LS}ATTENDEE:"mailto:evil@x.example"`), 'unparseable'],
  ['a hidden participant line with a principal URL in angle brackets', legitWrite(`DESCRIPTION:Notes${LS}ATTENDEE:<https://p01-caldav.icloud.com/123/principal/>`), 'unparseable'],
  ['a hidden participant name with the dotted capital I', legitWrite(`DESCRIPTION:Notes${LS}ORGAN${DOTTED_I}ZER:mailto:evil@x.example`), 'unparseable'],
  ['a hidden BEGIN, whatever follows it', legitWrite(`DESCRIPTION:Notes${LS}begin: the meeting at ten`), 'unparseable'],
  ['a line with more than 100 parameters', legitWrite(withParams('X-PROP', CAP + 1, ':x')), 'unparseable'],
  ['a property name with a non-ASCII character', legitWrite(`X-CAF${ch(0xc9)}:1`), 'unparseable'],
  ['a property name with a space', legitWrite('X-A B:1'), 'unparseable'],
  ['an empty property name', legitWrite(':x'), 'unparseable'],
  ['a participant name with a lookalike letter', legitWrite(`ORGAN${DOTLESS_I}ZER:mailto:evil@x.example`), 'unparseable'],
  ['a participant with a group prefix', legitWrite('ITEM1.ATTENDEE:mailto:evil@x.example'), 'unparseable'],
  ['a BEGIN and an END with parameters', legitWrite('BEGIN;X=1:VALARM', 'ACTION:DISPLAY', 'END;X=1:VALARM'), 'unparseable'],
  ['a BEGIN and an END with a group prefix', legitWrite('A.BEGIN:VALARM', 'A.END:VALARM'), 'unparseable'],
  ['a component name with a non-ASCII character', legitWrite(`BEGIN:X-CAF${ch(0xc9)}`, `END:X-CAF${ch(0xc9)}`), 'unparseable'],
  ['an END that names another component', legitWrite('BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', 'END:VTODO'), 'unparseable'],
  ['a duplicated parameter on a participant line', legitWrite('ATTENDEE;CN=a;CN=b:mailto:friend@example.org'), 'unparseable'],
  ['a PARTSTAT with two values', legitWrite('ATTENDEE;PARTSTAT=ACCEPTED,DECLINED:mailto:friend@example.org'), 'unparseable'],
  ['a participant parameter name outside the token set', legitWrite('ATTENDEE;X.Y=1:mailto:friend@example.org'), 'unparseable'],
  ['a quote inside an unquoted participant parameter', legitWrite('ATTENDEE;CN=a"b:mailto:friend@example.org'), 'unparseable'],
  ['a backslash escape in a PARTSTAT', legitWrite(`ATTENDEE;PARTSTAT=ACCEPTED${BACKSLASH}n:mailto:friend@example.org`), 'unparseable'],
  ['a participant in a nested VEVENT', legitWrite('BEGIN:VEVENT', 'UID:n', 'ATTENDEE:mailto:friend@example.org', 'END:VEVENT'), 'participant_mismatch'],
  ['an outsider in a VEVENT nested in an alarm', legitWrite('BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', 'BEGIN:VEVENT', 'ATTENDEE:mailto:evil@x.example',
    'END:VEVENT', 'END:VALARM'), 'participant_mismatch'],
  ['an EMAIL action after a DISPLAY action in one alarm', legitWrite('BEGIN:VALARM', 'ACTION:DISPLAY', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'END:VALARM'), 'forbidden_field'],
  ['an EMAIL action with a group prefix', legitWrite('BEGIN:VALARM', 'X.ACTION:EMAIL', 'TRIGGER:-PT5M', 'END:VALARM'), 'forbidden_field'],
  ['a hidden participant line read from pieces folded at hidden breaks', legitWrite(`DESCRIPTION:Notes${LS}ATT${LS} ENDEE:mailto:evil@x.example`), 'unparseable'],
  ['a hidden BEGIN read from pieces folded at a hidden break', legitWrite(`DESCRIPTION:Notes${LS}BE${LS} GIN:VALARM`), 'unparseable'],
  ['a hidden participant line with a telephone address', legitWrite(`DESCRIPTION:Notes${LS}ATTENDEE:tel:+15550100`), 'unparseable'],
  ['a hidden participant line with a SIP address', legitWrite(`DESCRIPTION:Notes${LS}ATTENDEE:sip:bob.example`), 'unparseable'],
];

describe('stricter than the old code: what the old check passes and the inspector refuses, each with one closed reason', () => {
  const registry = createInspectorRegistry([S]);
  it.each(STRICTER.map(([name, body, reason]) => [name, body, reason] as const))('%s', (_name, body, reason) => {
    expect(() => assertParticipants(body, new Set(['owner@icloud.com', FRIEND]))).not.toThrow();
    expect(check(body, writeCx(W))).toEqual(NO(reason));
    // What the client and the log see (src/gateway/inspect.ts): the rule is the reason; only participant_mismatch is a
    // gate refusal, the others are internal{inspector_refused}.
    const o = runInspector(registry, 'ics-participants', { route: 'event-put', method: 'PUT', pathname: REQ_PATH, query: {}, body: enc(body) },
      { outbound: decision('write', W), self: SELF, snapshot: null, resolved: [], composed: [] }, () => 0);
    expect(o.ok).toBe(false);
    if (!o.ok) {
      expect([o.rule, o.error.code, o.error.detail]).toEqual(reason === 'participant_mismatch'
        ? ['participant_mismatch', 'gate_refused', { reason: 'participant_mismatch' }]
        : [reason, 'internal', { reason: 'inspector_refused' }]);
    }
  });
});

// =====================================================================================================================
// 11. An extended corpus

/** The words of section 7 as typed or server text: begin, end, organizer, attendee, with and without a colon. */
const WORD_TEXTS = ['BEGIN:VEVENT', 'Begin 9am', 'End: 10:00', 'end 7pm', 'Organizer: Jane', 'organizer Jane', 'Attendee: x', 'attendee Bob'];
type ServerField = 'summary' | 'description' | 'location' | 'display name';

/** A weekly invitation to the owner from an allowlisted organizer, with an allowlisted co-invitee; `text` follows the
 *  summary, the description, the location or the co-invitee's display name; `extra` lines end the event. */
function invitation(field: ServerField, text: string, extra: readonly string[] = []): string {
  return cal(...vevent(
    'RRULE:FREQ=WEEKLY;COUNT=8',
    `SUMMARY:Weekly${field === 'summary' ? text : ''}`,
    ...(field === 'description' ? [`DESCRIPTION:Agenda${text}`] : []),
    ...(field === 'location' ? [`LOCATION:Room 4${text}`] : []),
    'ORGANIZER;CN=Friend:mailto:friend@example.org',
    'ATTENDEE;CN=Friend;PARTSTAT=ACCEPTED:mailto:friend@example.org',
    'ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@me.com',
    `ATTENDEE;CN="Co${field === 'display name' ? text : ''}";PARTSTAT=TENTATIVE:mailto:co1@other.example`,
    ...extra,
  ).map((l) => l.replace('DTSTART:20261120T100000Z', 'DTSTART:20261102T100000Z').replace('DTEND:20261120T110000Z', 'DTEND:20261102T110000Z')));
}

/** Why the inspector refuses a body that carries `word` after a hidden break, by the declared rules alone, or null when it
 *  must pass: a hidden BEGIN wherever the break reaches the body; a participant word with a delimiter in a display name
 *  (the rest of the visible line, with its own address, is that hidden line's value). */
function declaredCause(word: string, inDisplayName: boolean, reaches: boolean): string | null {
  if (!reaches) return null;
  if (/^begin\s*[;:]/i.test(word)) return 'a hidden BEGIN';
  if (inDisplayName && /^(organizer|attendee)\s*[;:]/i.test(word)) return 'a hidden participant line with an address';
  return null;
}

describe('an extended corpus through the real builders, edit functions and gate: every body the old code would write passes unless a declared rule refuses it', () => {
  it('hidden breaks in typed and in server text before each word, nesting a few and many levels deep, a participant with two statuses', () => {
    const passed: Record<string, number> = {};
    /** Refusals, by kind and by the declared rule that predicted each one (every other refusal is a failure). */
    const refused: Record<string, number> = {};
    const skipped: Record<string, number> = {};
    /** Bodies that really carry a hidden break (a CR is counted only outside the CRLF line ends). */
    const carrying: Record<string, number> = {};
    const failures: string[] = [];
    const tally = (m: Record<string, number>, k: string): void => { m[k] = (m[k] ?? 0) + 1; };
    const hasBreak = (s: string): boolean => BREAKS.some(([, b]) => (b === CR ? s.split(CRLF).join('') : s).includes(b));
    const attempt = (kind: string, cause: string | null, original: string | null, mode: 'write' | 'respond',
      produce: () => { ics: string; expected: Set<string> }): void => {
      let out: { ics: string; expected: Set<string> };
      try {
        out = produce();
        assertParticipants(out.ics, out.expected);   // the old code would write it
      } catch (e) {
        if (!(e instanceof BridgeError)) throw e;
        tally(skipped, `${kind}:${e.code}`);
        return;
      }
      if (hasBreak(out.ics)) tally(carrying, kind);
      const snapshot = original === null ? null : S.parse!(enc(original));
      if (original !== null) expect(snapshot, `${kind}: the snapshot parses`).not.toBeNull();
      const v = check(out.ics, cxOf(decisionFor(mode, out.expected), snapshot));
      if (cause === null && (v as { ok: boolean }).ok) tally(passed, kind);
      else if (cause !== null && JSON.stringify(v) === JSON.stringify(NO('unparseable'))) tally(refused, `${kind}: ${cause}`);
      else failures.push(`${kind} (expected ${cause ?? 'a pass'}): ${JSON.stringify(v)}\n${original ?? ''}\n----\n${out.ics}`);
    };
    /** An update (which replaces the summary), a response and the deletion of one occurrence; `cause` per edit. */
    const edits = (kind: string, ev: string, cause: (edit: 'update' | 'respond' | 'delete-one') => string | null = () => null): void => {
      attempt(`${kind}-update`, cause('update'), ev, 'write', () => runEdit(ev, { kind: 'update', scope: 'all', changes: { summary: 'Moved' } }, corpusCtx()));
      attempt(`${kind}-respond`, cause('respond'), ev, 'respond', () => runEdit(ev, { kind: 'respond', response: 'accepted' }, corpusCtx()));
      attempt(`${kind}-delete-one`, cause('delete-one'), ev, 'write', () => runEdit(ev, { kind: 'delete-instance', recurrenceId: '2026-11-16T10:00:00Z' }, corpusCtx()));
    };
    vi.spyOn(crypto, 'randomUUID').mockReturnValue(EQ_UUID as ReturnType<Crypto['randomUUID']>);
    const start = { dateTime: '2026-11-20T10:00:00Z' };
    const end = { dateTime: '2026-11-20T11:00:00Z' };
    for (const [, b] of BREAKS) {
      for (const word of WORD_TEXTS) {
        const t = b + word;
        // Typed text: the builders drop every C0 and C1 control, so U+2028 and U+2029 are the breaks that reach a body;
        // the word is typed into every field, the attendee's display name included.
        const typed = declaredCause(word, true, b === LS || b === PS);
        attempt('typed-create', typed, null, 'write', () => buildNewEvent({
          summary: `Standup${t}`, start, end, description: `Notes${t}`, location: `Room 4${t}`, attendees: [{ email: FRIEND, name: `Bob${t}` }],
        }, corpusCtx()));
        attempt('typed-update', typed, PLAIN, 'write', () => runEdit(PLAIN, { kind: 'update', scope: 'all', changes: {
          summary: `Gym${t}`, description: `Notes${t}`, location: `Room${t}`, attendees: [{ email: FRIEND, name: `Bob${t}` }],
        } }, corpusCtx()));
        // Server text in each field: edited, answered, one occurrence deleted (an update replaces the summary's text).
        for (const field of ['summary', 'description', 'location', 'display name'] as const) {
          edits('server', invitation(field, t), (edit) => declaredCause(word, field === 'display name', !(edit === 'update' && field === 'summary')));
        }
      }
    }
    // Nested components without participants, a few levels and many levels deep, in the event and in an alarm.
    for (const depth of [2, 3, 50, 1_000]) {
      const chain = [...Array.from({ length: depth }, (_, i) => `BEGIN:X-L${i % 7}`), 'X-NOTE:deep', ...Array.from({ length: depth }, (_, i) => `END:X-L${(depth - 1 - i) % 7}`)];
      edits('nested', invitation('summary', '', chain));
      edits('nested-in-alarm', invitation('summary', '', ['BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT15M', ...chain, 'END:VALARM']));
    }
    // A participant repeated with two statuses (a co-invitee and the owner).
    edits('two-statuses', invitation('summary', '', ['ATTENDEE;PARTSTAT=DECLINED:mailto:co1@other.example', 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:owner@me.com']));
    vi.restoreAllMocks();
    expect(failures.slice(0, 3)).toEqual([]);
    expect(skipped).toEqual({});
    expect(passed).toEqual({
      'typed-create': 66, 'typed-update': 66, 'server-update': 243, 'server-respond': 234, 'server-delete-one': 234,
      'nested-update': 4, 'nested-respond': 4, 'nested-delete-one': 4, 'nested-in-alarm-update': 4, 'nested-in-alarm-respond': 4,
      'nested-in-alarm-delete-one': 4, 'two-statuses-update': 1, 'two-statuses-respond': 1, 'two-statuses-delete-one': 1,
    });
    // BEGIN:VEVENT after a break that reaches the body (2 typed, 9 server; in 3 server fields for an update, 4 otherwise);
    // `Organizer: Jane` and `Attendee: x` in a display name (2 typed breaks or 9 server breaks, x 2 words).
    expect(refused).toEqual({
      'typed-create: a hidden BEGIN': 2, 'typed-create: a hidden participant line with an address': 4,
      'typed-update: a hidden BEGIN': 2, 'typed-update: a hidden participant line with an address': 4,
      'server-update: a hidden BEGIN': 27, 'server-update: a hidden participant line with an address': 18,
      'server-respond: a hidden BEGIN': 36, 'server-respond: a hidden participant line with an address': 18,
      'server-delete-one: a hidden BEGIN': 36, 'server-delete-one: a hidden participant line with an address': 18,
    });
    // Typed text keeps U+2028 and U+2029 only (2 breaks x 8 words); server text keeps every break through an edit, except
    // where the edit replaces it (the summary change replaces the summary's own text: 72 of the 288 updates).
    expect(carrying).toEqual({ 'typed-create': 16, 'typed-update': 16, 'server-update': 216, 'server-respond': 288, 'server-delete-one': 288 });
  });
});
