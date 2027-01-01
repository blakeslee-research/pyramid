// D6a "the category log interface" (P5 owed item): the widened ToolLog (src/gateway/contract.ts) as the call contexts build
// it (src/gateway/call-context.ts createToolLog, re-exported by src/gateway/dav-call.ts for the calendar and contacts
// contexts). Before D6a the category operations wrote these lines through the service logger, passed to them as
// MailOpsTrace / CalendarOpsTrace / ContactsOpsTrace; D6a is invisible, so every line must come out BYTE-IDENTICAL.
//
//  1. One assertion per distinct line shape the three trace types wrote: the line through `ctx.log.line(...)` and the
//     line the old trace code wrote (the same service logger called with the old fields) are both exactly the pinned JSON
//     string. The shapes are listed with the old statement they replace.
//  2. The narrow `event` form is unchanged (mail's protected-folder gate line).
//  3. The closed vocabularies drop anything else, never throw, and write nothing once the call has ended.
//  4. The closed sets are pinned against their SOURCES (types where the source is typed, the source text where it is a
//     string literal passed to a callback), so a reason added upstream fails here instead of silently vanishing from a line.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { AttendeeGate, CalendarWriteCheck } from '../../../src/core/gate';
import { createLogger, type Logger, type LogFields } from '../../../src/core/log';
import type { UnsafeReason } from '../../../src/protocols/ical/rrule-safety';
import { createToolLog, TOOL_LOG_DECISIONS, TOOL_LOG_REASONS, TOOL_LOG_UPSTREAMS } from '../../../src/gateway/call-context';
import { createToolLog as davCreateToolLog } from '../../../src/gateway/dav-call';
import type {
  ToolLog, ToolLogDecision, ToolLogGateRefusal, ToolLogLine, ToolLogReason, ToolLogSeriesSkip, ToolLogUpstream,
} from '../../../src/gateway/contract';

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
/** Compiles only when T is `true` (pnpm typecheck runs over the tests). */
function assertType<T extends true>(): T | undefined {
  return undefined;
}

const CID = 'cid-d6a-0001';

/** A logger over a sink that keeps every line, the ToolLog over it, and the switch that ends the call. */
function harness(): { readonly lines: string[]; readonly log: Logger; readonly tool: ToolLog; end(): void } {
  const lines: string[] = [];
  const log = createLogger((l) => { lines.push(l); });
  let ended = false;
  return { lines, log, tool: createToolLog(log, CID, () => ended), end: () => { ended = true; } };
}

/** The one line `line(l)` writes. */
function viaToolLog(l: ToolLogLine): string {
  const h = harness();
  h.tool.line(l);
  expect(h.lines).toHaveLength(1);
  return h.lines[0] as string;
}

/** The one line the old trace code wrote: `trace.log[level](event, fields)` over the same service logger. */
function viaOldTrace(level: 'info' | 'warn' | 'error', event: 'gate' | 'upstream', f: LogFields): string {
  const h = harness();
  h.log[level](event, f);
  expect(h.lines).toHaveLength(1);
  return h.lines[0] as string;
}

/** The old compose.ts errName (the constructor name, or the typeof). */
function oldErrName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}
const oldCode = (e: unknown): string => (e instanceof BridgeError ? e.code : oldErrName(e));

// ---------------------------------------------------------------------------------------------------------------------
// 1. Every line shape the three trace types wrote

interface Shape {
  /** The old statement. */
  readonly was: string;
  readonly line: ToolLogLine;
  readonly old: readonly ['info' | 'warn' | 'error', 'gate' | 'upstream', LogFields];
  readonly json: string;
}

const SENT_COPY_ERRORS: readonly (readonly [string, unknown, string])[] = [
  ['a BridgeError', new BridgeError('upstream_unavailable', { reason: 'connection_broken' }), 'upstream_unavailable'],
  ['an outcome_unknown BridgeError', new BridgeError('outcome_unknown'), 'outcome_unknown'],
  ['a TypeError (a state failure)', new TypeError('x'), 'TypeError'],
  ['a plain Error', new Error('x'), 'Error'],
  ['a thrown string', 'boom', 'string'],
  ['a thrown null', null, 'object'],
  ['a thrown undefined', undefined, 'undefined'],
];

const SHAPES: readonly Shape[] = [
  // ---- mail (src/categories/mail/ops/compose.ts, MailOpsTrace) ----
  {
    was: "log.warn('upstream', { cid, upstream: 'imap', reason: 'sent_copy_claimed' })",
    line: { level: 'warn', event: 'upstream', upstream: 'imap', reason: 'sent_copy_claimed' },
    old: ['warn', 'upstream', { cid: CID, upstream: 'imap', reason: 'sent_copy_claimed' }],
    json: `{"level":"warn","event":"upstream","cid":"${CID}","upstream":"imap","reason":"sent_copy_claimed"}`,
  },
  ...SENT_COPY_ERRORS.map(([what, e, code]): Shape => ({
    was: `log.warn('upstream', { cid, upstream: 'imap', reason: 'sent_copy_failed', code: <${what}> })`,
    line: { level: 'warn', event: 'upstream', upstream: 'imap', reason: 'sent_copy_failed', codeOf: e },
    old: ['warn', 'upstream', { cid: CID, upstream: 'imap', reason: 'sent_copy_failed', code: oldCode(e) }],
    json: `{"level":"warn","event":"upstream","cid":"${CID}","code":"${code}","upstream":"imap","reason":"sent_copy_failed"}`,
  })),
  {
    was: "log.info('upstream', { cid, upstream: 'smtp', reason: 'sent', count: recipients.length })",
    line: { level: 'info', event: 'upstream', upstream: 'smtp', reason: 'sent', count: 3 },
    old: ['info', 'upstream', { cid: CID, upstream: 'smtp', reason: 'sent', count: 3 }],
    json: `{"level":"info","event":"upstream","cid":"${CID}","upstream":"smtp","reason":"sent","count":3}`,
  },
  // ---- calendar (src/categories/calendar/ops/write.ts and list.ts, CalendarOpsTrace) ----
  ...(['none', 'allow', 'stripped'] as const).map((d): Shape => ({
    was: `logGate: log.info('gate', { cid, decision: '${d}', reason: op })`,
    line: { level: 'info', event: 'gate', decision: d, reason: 'create' },
    old: ['info', 'gate', { cid: CID, decision: d, reason: 'create' }],
    json: `{"level":"info","event":"gate","cid":"${CID}","decision":"${d}","reason":"create"}`,
  })),
  ...(['participants_not_allowlisted', 'organizer_not_allowlisted', 'draft_only'] as const).flatMap((r) => (['create', 'update', 'delete', 'respond'] as const).map((op): Shape => ({
    was: `logGate: log.info('gate', { cid, decision: 'refused:${r}', reason: '${op}' })`,
    line: { level: 'info', event: 'gate', decision: `refused:${r}`, reason: op },
    old: ['info', 'gate', { cid: CID, decision: `refused:${r}`, reason: op }],
    json: `{"level":"info","event":"gate","cid":"${CID}","decision":"refused:${r}","reason":"${op}"}`,
  }))),
  {
    was: "probeWritable: log.warn('gate', { cid, decision: 'readonly', reason: 'calendar_write' })",
    line: { level: 'warn', event: 'gate', decision: 'readonly', reason: 'calendar_write' },
    old: ['warn', 'gate', { cid: CID, decision: 'readonly', reason: 'calendar_write' }],
    json: `{"level":"warn","event":"gate","cid":"${CID}","decision":"readonly","reason":"calendar_write"}`,
  },
  {
    was: "probeWritable: log.warn('gate', { cid, decision: 'refused:shared_calendar', reason: 'calendar_write' })",
    line: { level: 'warn', event: 'gate', decision: 'refused:shared_calendar', reason: 'calendar_write' },
    old: ['warn', 'gate', { cid: CID, decision: 'refused:shared_calendar', reason: 'calendar_write' }],
    json: `{"level":"warn","event":"gate","cid":"${CID}","decision":"refused:shared_calendar","reason":"calendar_write"}`,
  },
  {
    was: "assertBody: log.error('gate', { cid, decision: 'refused:participant_mismatch', reason: 'assert_participants' })",
    line: { level: 'error', event: 'gate', decision: 'refused:participant_mismatch', reason: 'assert_participants' },
    old: ['error', 'gate', { cid: CID, decision: 'refused:participant_mismatch', reason: 'assert_participants' }],
    json: `{"level":"error","event":"gate","cid":"${CID}","decision":"refused:participant_mismatch","reason":"assert_participants"}`,
  },
  // runEdit (update, delete of one instance, respond) and the delete-all gate: `refused:${e.detail.reason ?? ''}`.
  ...([['participants_not_allowlisted', 'update'], ['organizer_not_allowlisted', 'respond'], ['draft_only', 'delete'], ['participant_mismatch', 'update'], ['', 'delete']] as const)
    .map(([r, op]): Shape => ({
      was: `runEdit / delete: log.warn('gate', { cid, decision: \`refused:\${'${r}'}\`, reason: '${op}' })`,
      line: { level: 'warn', event: 'gate', decision: `refused:${r}` as ToolLogDecision, reason: op },
      old: ['warn', 'gate', { cid: CID, decision: `refused:${r}`, reason: op }],
      json: `{"level":"warn","event":"gate","cid":"${CID}","decision":"refused:${r}","reason":"${op}"}`,
    })),
  ...(['ical_skipped', 'expansion_limit'] as const).map((r): Shape => ({
    was: `listEventsOp: log.warn('upstream', { cid, upstream: 'caldav', reason: '${r}', count })`,
    line: { level: 'warn', event: 'upstream', upstream: 'caldav', reason: r, count: 4 },
    old: ['warn', 'upstream', { cid: CID, upstream: 'caldav', reason: r, count: 4 }],
    json: `{"level":"warn","event":"upstream","cid":"${CID}","upstream":"caldav","reason":"${r}","count":4}`,
  })),
  ...(['rrule_malformed', 'rrule_unsupported', 'rrule_too_large', 'rrule_unsatisfiable', 'rrule_sparse', 'rrule_start', 'rrule_multiple',
    'series_too_large', 'library_error', 'listing_budget'] as const).map((r): Shape => ({
    was: `listEventsOp: log.warn('upstream', { cid, upstream: 'caldav', reason: \`series_skipped:\${'${r}'}\`, count })`,
    line: { level: 'warn', event: 'upstream', upstream: 'caldav', reason: `series_skipped:${r}`, count: 2 },
    old: ['warn', 'upstream', { cid: CID, upstream: 'caldav', reason: `series_skipped:${r}`, count: 2 }],
    json: `{"level":"warn","event":"upstream","cid":"${CID}","upstream":"caldav","reason":"series_skipped:${r}","count":2}`,
  })),
  ...(['vtimezone_unsafe', 'zone_cap'] as const).map((r): Shape => ({
    was: `listEventsOp: log.warn('upstream', { cid, upstream: 'caldav', reason: '${r}', count })`,
    line: { level: 'warn', event: 'upstream', upstream: 'caldav', reason: r, count: 1 },
    old: ['warn', 'upstream', { cid: CID, upstream: 'caldav', reason: r, count: 1 }],
    json: `{"level":"warn","event":"upstream","cid":"${CID}","upstream":"caldav","reason":"${r}","count":1}`,
  })),
  // ---- contacts (src/categories/contacts/index.ts and ops/write.ts, ContactsOpsTrace) ----
  {
    was: "indexAfterWrite: log.warn('upstream', { cid, upstream: 'carddav', reason: 'index_update_failed' })",
    line: { level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'index_update_failed' },
    old: ['warn', 'upstream', { cid: CID, upstream: 'carddav', reason: 'index_update_failed' }],
    json: `{"level":"warn","event":"upstream","cid":"${CID}","upstream":"carddav","reason":"index_update_failed"}`,
  },
  {
    was: "refuseDuplicateName: log.warn('gate', { cid, decision: 'refused', reason: 'duplicate_contact_name' })",
    line: { level: 'warn', event: 'gate', decision: 'refused', reason: 'duplicate_contact_name' },
    old: ['warn', 'gate', { cid: CID, decision: 'refused', reason: 'duplicate_contact_name' }],
    json: `{"level":"warn","event":"gate","cid":"${CID}","decision":"refused","reason":"duplicate_contact_name"}`,
  },
  ...(['contact_point_protected', 'gate'] as const).map((r): Shape => ({
    was: `updateOp: log.warn('gate', { cid, decision: 'refused', reason: e.detail.reason ?? 'gate' }) (${r})`,
    line: { level: 'warn', event: 'gate', decision: 'refused', reason: r },
    old: ['warn', 'gate', { cid: CID, decision: 'refused', reason: r }],
    json: `{"level":"warn","event":"gate","cid":"${CID}","decision":"refused","reason":"${r}"}`,
  })),
  {
    was: "multigetBatches: log.warn('upstream', { upstream: 'carddav', reason: 'card_too_large', count: 1 }) (NO cid)",
    line: { level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'card_too_large', count: 1, cid: false },
    old: ['warn', 'upstream', { upstream: 'carddav', reason: 'card_too_large', count: 1 }],
    json: '{"level":"warn","event":"upstream","upstream":"carddav","reason":"card_too_large","count":1}',
  },
  {
    was: "syncIndex: log.warn('upstream', { cid, upstream: 'carddav', reason: 'card_etag_missing', count: unstorable })",
    line: { level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'card_etag_missing', count: 7 },
    old: ['warn', 'upstream', { cid: CID, upstream: 'carddav', reason: 'card_etag_missing', count: 7 }],
    json: `{"level":"warn","event":"upstream","cid":"${CID}","upstream":"carddav","reason":"card_etag_missing","count":7}`,
  },
];

describe('the widened ToolLog writes every line the three trace types wrote, byte for byte', () => {
  for (const s of SHAPES) {
    it(s.was, () => {
      expect(viaOldTrace(...s.old)).toBe(s.json);
      expect(viaToolLog(s.line)).toBe(s.json);
    });
  }

  it('the order of the members of a ToolLogLine does not matter (the logger orders the fields)', () => {
    const a = viaToolLog({ count: 2, reason: 'ical_skipped', upstream: 'caldav', event: 'upstream', level: 'warn' });
    expect(a).toBe(`{"level":"warn","event":"upstream","cid":"${CID}","upstream":"caldav","reason":"ical_skipped","count":2}`);
  });

  it('the calendar and contacts contexts take the very builder the mail context uses (dav-call re-exports it)', () => {
    expect(davCreateToolLog).toBe(createToolLog);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. The narrow form

describe('event (the narrow form) is unchanged', () => {
  it('gate: one warn line with decision refused (mail\'s protected-folder line)', () => {
    const h = harness();
    h.tool.event('gate', { reason: 'protected_folder' });
    expect(h.lines).toEqual([`{"level":"warn","event":"gate","cid":"${CID}","decision":"refused","reason":"protected_folder"}`]);
  });

  it('source writes event upstream; route, status, count and ms (as durMs) are kept; a reason outside the pattern is dropped', () => {
    const h = harness();
    h.tool.event('source', { route: 'r', status: 404, count: 2, ms: 15, reason: 'Not A Reason' });
    expect(h.lines).toEqual([`{"level":"warn","event":"upstream","cid":"${CID}","route":"r","status":404,"durMs":15,"count":2}`]);
  });

  it('an unknown code writes nothing', () => {
    const h = harness();
    h.tool.event('nope' as never, {});
    expect(h.lines).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 3. Closed vocabularies, no throw, nothing after the end

describe('line keeps to its closed vocabularies', () => {
  it('a value outside a closed set is dropped from the line, never echoed', () => {
    const l = viaToolLog({
      level: 'warn', event: 'upstream', upstream: 'zq-canary' as ToolLogUpstream, decision: 'refused:Owner <x@y>' as ToolLogDecision,
      reason: 'series_skipped:zq-canary' as ToolLogReason, count: -1,
    });
    expect(l).toBe(`{"level":"warn","event":"upstream","cid":"${CID}"}`);
  });

  it('a count that is not a non-negative safe integer is dropped', () => {
    for (const count of [1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
      expect(viaToolLog({ level: 'warn', event: 'upstream', reason: 'zone_cap', count })).toBe(`{"level":"warn","event":"upstream","cid":"${CID}","reason":"zone_cap"}`);
    }
  });

  it('an unknown level or event writes nothing; neither member throws, whatever it is given', () => {
    const h = harness();
    h.tool.line({ level: 'debug', event: 'upstream' } as unknown as ToolLogLine);
    h.tool.line({ level: 'warn', event: 'quota' } as unknown as ToolLogLine);
    h.tool.line(null as unknown as ToolLogLine);
    h.tool.line(Object.defineProperty({ level: 'warn', event: 'gate' }, 'reason', { enumerable: true, get: () => { throw new Error('getter'); } }) as unknown as ToolLogLine);
    expect(() => h.tool.event(undefined as never, undefined as never)).not.toThrow();
    // The accessor is never run: its line is written without the reason.
    expect(h.lines).toEqual([`{"level":"warn","event":"gate","cid":"${CID}"}`]);
  });

  it('a codeOf value that throws when read never fails the call (the line is dropped)', () => {
    const h = harness();
    const hostile = new Proxy({}, { getPrototypeOf: () => { throw new Error('proto'); }, get: () => { throw new Error('get'); } });
    expect(() => h.tool.line({ level: 'warn', event: 'upstream', reason: 'sent_copy_failed', codeOf: hostile })).not.toThrow();
  });

  it('nothing is written once the call has ended, by either member', () => {
    const h = harness();
    h.tool.line({ level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'index_update_failed' });
    h.end();
    h.tool.line({ level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'index_update_failed' });
    h.tool.event('gate', { reason: 'protected_folder' });
    expect(h.lines).toHaveLength(1);
  });

  it('the ToolLog is frozen (a category cannot replace a member)', () => {
    const h = harness();
    expect(Object.isFrozen(h.tool)).toBe(true);
    expect(Object.isFrozen(h.tool.line)).toBe(true);
    expect(Object.keys(h.tool)).toEqual(['event', 'line']);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 4. The closed sets, pinned against their sources

const RECURRENCE_SRC: string = (import.meta.glob('/src/protocols/ical/recurrence.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/protocols/ical/recurrence.ts'] ?? '';
const ICAL_MAP_SRC: string = (import.meta.glob('/src/protocols/ical/ical-map.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/protocols/ical/ical-map.ts'] ?? '';
const VCARD_MAP_SRC: string = (import.meta.glob('/src/protocols/vcard/vcard-map.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/protocols/vcard/vcard-map.ts'] ?? '';

/** The arguments of every call `name?.(…)` / `name(…)` in `src`, as written. */
function callArguments(src: string, name: string): string[] {
  const re = new RegExp(`\\b${name}\\??\\.?\\(([^()]*)\\)`, 'g');
  return [...src.matchAll(re)].map((m) => (m[1] ?? '').trim());
}
const literal = (arg: string): string | null => /^'([a-z_]+)'$/.exec(arg)?.[1] ?? null;

describe('the closed sets are exactly the values their sources can produce', () => {
  it('the runtime lists equal the contract types', () => {
    assertType<Equal<(typeof TOOL_LOG_UPSTREAMS)[number], ToolLogUpstream>>();
    assertType<Equal<(typeof TOOL_LOG_DECISIONS)[number], ToolLogDecision>>();
    assertType<Equal<(typeof TOOL_LOG_REASONS)[number], ToolLogReason>>();
    for (const list of [TOOL_LOG_UPSTREAMS, TOOL_LOG_DECISIONS, TOOL_LOG_REASONS] as readonly (readonly string[])[]) {
      expect(new Set(list).size).toBe(list.length);
      expect(Object.isFrozen(list)).toBe(true);
    }
  });

  it('series skips: rrule-safety\'s UnsafeReason and recurrence.ts\'s other onSkip literals, exactly', () => {
    assertType<Equal<ToolLogSeriesSkip, UnsafeReason | 'library_error' | 'listing_budget'>>();
    const args = callArguments(RECURRENCE_SRC, 'onSkip');
    expect(args.length).toBeGreaterThan(0);
    // Every argument is a literal or the series check's (typed) reason.
    for (const a of args) expect(literal(a) !== null || a === 'check.reason', a).toBe(true);
    expect(args.map(literal).filter((x): x is string => x !== null).sort()).toEqual(['library_error', 'listing_budget']);
    for (const r of ['library_error', 'listing_budget']) expect(TOOL_LOG_REASONS).toContain(`series_skipped:${r}`);
  });

  it('zone skips: exactly the literals recurrence.ts passes to onZoneSkip, each a reason', () => {
    const args = callArguments(RECURRENCE_SRC, 'onZoneSkip');
    expect(args.length).toBeGreaterThan(0);
    for (const a of args) expect(literal(a), a).not.toBeNull();
    const zone = [...new Set(args.map((a) => literal(a) as string))].sort();
    expect(zone).toEqual(['vtimezone_unsafe', 'zone_cap']);
    for (const r of zone) expect(TOOL_LOG_REASONS).toContain(r);
  });

  it('gate decisions: the attendee gate\'s decisions and refusal reasons, the write check\'s reason, and the participant mismatch', () => {
    assertType<Equal<AttendeeGate['decision'], 'none' | 'allow' | 'stripped' | 'refused'>>();
    assertType<Equal<Extract<AttendeeGate, { decision: 'refused' }>['reason'], 'participants_not_allowlisted' | 'organizer_not_allowlisted' | 'draft_only'>>();
    assertType<Equal<Extract<CalendarWriteCheck, { code: 'gate_refused' }>['reason'], 'shared_calendar'>>();
    assertType<Equal<ToolLogGateRefusal,
      Extract<AttendeeGate, { decision: 'refused' }>['reason'] | Extract<CalendarWriteCheck, { code: 'gate_refused' }>['reason'] | 'participant_mismatch'>>();
    // ical-map raises gate_refused with a literal reason only for the participant mismatch and for a guest list that would
    // uninvite the guests an event has (the gate's own reason for them); its other gate_refused carry
    // the attendee gate's typed reason.
    const icalLiterals = [...ICAL_MAP_SRC.matchAll(/new BridgeError\('gate_refused', \{ reason: '([a-z_]+)'/g)].map((m) => m[1]);
    expect([...new Set(icalLiterals)].sort()).toEqual(['participant_mismatch', 'participants_not_allowlisted']);
    for (const r of icalLiterals) expect(TOOL_LOG_DECISIONS).toContain(`refused:${r}`);
    expect(ICAL_MAP_SRC.match(/new BridgeError\('gate_refused', \{ reason: g\.reason \}\)/g)?.length).toBeGreaterThan(0);
  });

  it('contacts gate reasons: every literal gate_refused reason of vcard-map (the edit\'s refusals), and the fallback `gate`', () => {
    const literals = [...new Set([...VCARD_MAP_SRC.matchAll(/new BridgeError\('gate_refused', \{ reason: '([a-z_]+)'/g)].map((m) => m[1] as string))];
    expect(literals).toEqual(['contact_point_protected']);
    // No other spelling of a gate refusal in vcard-map (a computed reason would escape the literal scan).
    expect(VCARD_MAP_SRC.match(/'gate_refused'/g)?.length).toBe(VCARD_MAP_SRC.match(/new BridgeError\('gate_refused', \{ reason: '[a-z_]+'/g)?.length);
    for (const r of [...literals, 'gate', 'duplicate_contact_name']) expect(TOOL_LOG_REASONS).toContain(r);
  });
});
