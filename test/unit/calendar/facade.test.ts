// The calendar service FACADE (src/calendar/service.ts) beside the frozen old service (test/oracle/calendar-service-head.ts:
// src/calendar/service.ts as it was before it became the facade). Each method of the facade must do exactly what the old
// method did before its first CalDAV or storage call (the family check, the input checks, the write policy, for a create
// the pure event build), in the same order and with the same errors, and then make ONE call through the calendar call entry
// (runCalendarCall) with ONE category operation.
//
// HOW THE TWO SIDES ARE COMPARED. Each run builds its own scripted world (test/kit/scripted-dav-world.ts over the seed
// src/categories/calendar/conformance.ts CALENDAR_WORLD_SEED, plus a weekly series, an invitation and an event in the
// read-only calendar) behind the real egress, and records ONE timeline of everything observable, in order:
//   S <method> <args>   a storage call (the state stub, through a recording proxy)
//   R <request>          a DAV request as the egress receives it (service, method, URL, headers in order, response limit,
//                        body), and r <status> its answer
//   L <line>             a log line (the real logger's JSON line)
//   N / U / P            a read of deps.now(), a random UUID draw, a lookup of the binding policy (requireBindingPolicy)
// The old side and the new side run the same call over identical worlds; the timelines, the result or the error (code,
// detail with its key order, message) and the state after the call (the stored events, every request the server received,
// the cache, the counters, the backups, the circuit) must be equal.
//
// WHAT IS PINNED HERE:
//  1. every validation branch of every tool, in order: each single-field violation and each pair of violations, against
//     the old service (error, detail, nothing sent or stored);
//  2. the policy lookup: never made by a read, made once by a write, after the input checks;
//  3. the clock and the UUID of a create, read where the old code read them;
//  4. one DAV client per service instance (the circuit checked once per instance), never one per call;
//  5. the test seam (__setIcsMutatorForTest) still alters the outgoing body and still feeds the participant assertion;
//  6. a full success path per tool, and the errors raised after the first I/O (a bad id, a conflict, a read-only calendar),
//     beside the old service;
//  7. the facade's own wiring: one runCalendarCall per method with the expected spec (tool, kind, the per-instance DAV
//     client, the very policy object resolved, the client's event id as the backup target) and the operation's input as
//     the old method had it (ids as the client gave them);
//  8. second-format ids: a read and a write addressed through the real tool handlers by `e2.icloud.…` / `k2.icloud.…`
//     behave exactly as with the first-format id, and nothing they produce (result, cursor, backup, audit row, log line)
//     carries a second-format id.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const hooks = vi.hoisted(() => ({ onPolicy: null as null | (() => void) }));

vi.mock('../../../src/config/binding-policy', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/config/binding-policy')>();
  return {
    ...real,
    requireBindingPolicy: vi.fn((...a: Parameters<typeof real.requireBindingPolicy>) => {
      hooks.onPolicy?.();
      return real.requireBindingPolicy(...a);
    }),
  };
});
vi.mock('../../../src/gateway/calendar-call', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/gateway/calendar-call')>();
  return { ...real, runCalendarCall: vi.fn(real.runCalendarCall) };
});
vi.mock('../../../src/categories/calendar/ops/list', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/calendar/ops/list')>();
  return { ...real, listCalendarsOp: vi.fn(real.listCalendarsOp), listEventsOp: vi.fn(real.listEventsOp) };
});
vi.mock('../../../src/categories/calendar/ops/get', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/calendar/ops/get')>();
  return { ...real, getEventOp: vi.fn(real.getEventOp) };
});
vi.mock('../../../src/categories/calendar/ops/write', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/categories/calendar/ops/write')>();
  return {
    ...real, createEventOp: vi.fn(real.createEventOp), updateEventOp: vi.fn(real.updateEventOp), deleteEventOp: vi.fn(real.deleteEventOp),
    respondOp: vi.fn(real.respondOp),
  };
});

import type { CallToolResult, McpServer } from '@modelcontextprotocol/server';
import { __setIcsMutatorForTest as setNewMutator, createCalendarService as newService } from '../../../src/calendar/service';
import { CAL_LAYOUT, CALENDAR_WORLD_SEED } from '../../../src/categories/calendar/conformance';
import { getEventOp } from '../../../src/categories/calendar/ops/get';
import { listCalendarsOp, listEventsOp, type CalendarOpsEnv, type CheckedListQuery } from '../../../src/categories/calendar/ops/list';
import { createEventOp, deleteEventOp, respondOp, updateEventOp } from '../../../src/categories/calendar/ops/write';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { parseConfig, type Config } from '../../../src/core/config';
import type { AppDeps, ServiceContext } from '../../../src/core/context';
import { b64urlEncode } from '../../../src/core/crypto';
import { createEgress, type Egress } from '../../../src/core/egress';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { decodePathId, encodeCursor, encodePathId, queryHash } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import { createLogger } from '../../../src/core/log';
import type { CalendarService } from '../../../src/core/services';
import { runCalendarCall, type CalendarCallSpec } from '../../../src/gateway/calendar-call';
import type { ToolDeps } from '../../../src/mcp/server';
import { registerCalendarTools } from '../../../src/mcp/tools/calendar';
import { DavClient as TreeDavClient } from '../../../src/protocols/dav/client';
import { parseTimeIn } from '../../../src/protocols/ical/ical-map';
import type { Services } from '../../../src/services/registry';
import { __setIcsMutatorForTest as setOldMutator, createCalendarService as oldService } from '../../oracle/calendar-service-head';
import { DavClient as FrozenDavClient } from '../../oracle/dav-client-head';
import { FakeState } from '../../fakes/fake-state';
import { noNetworkConnect, testEnv, testScope } from '../../fakes/test-deps';
import { APPLE_INVITATION, WEEKLY_DST } from '../../fixtures/ical/events';
import { ScriptedDavWorld } from '../../kit/scripted-dav-world';
import { SRC_FILES, stripSource } from '../../security/scan-lib';

// =====================================================================================================================
// The world

const T0 = Date.UTC(2026, 10, 16, 9, 30, 0);
const CID = 'cid-facade-0001';
const HOME_CAL = `${CAL_LAYOUT.home}home/`;
const WORK_CAL = `${CAL_LAYOUT.home}work/`;
const AT_CAL = `${CAL_LAYOUT.home}a@b/`;
const RO_CAL = `${CAL_LAYOUT.home}ro/`;
/** The seed's events: an invitation from boss@example.com, a plain event, one in the '@' calendar. */
const E1 = `${HOME_CAL}E1.ics`;
const E2 = `${HOME_CAL}E2.ics`;
const E3 = `${AT_CAL}E3.ics`;
/** Added here: a weekly series (Europe/Berlin), an invitation from an allowlisted organizer, an event in a read-only calendar. */
const WEEKLY = `${HOME_CAL}weekly.ics`;
const INVITE = `${HOME_CAL}invite.ics`;
const RO_EVENT = `${RO_CAL}R1.ics`;
const WEEKLY_RID = '2026-10-21T07:00:00Z';
const CRLF = '\r\n';
const RO_ICS = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//facade//test//EN', 'BEGIN:VEVENT', 'UID:R1', 'DTSTAMP:20261116T000000Z',
  'DTSTART:20261121T100000Z', 'DTEND:20261121T110000Z', 'SUMMARY:Read only', 'END:VEVENT', 'END:VCALENDAR', ''].join(CRLF);
/** Europe/Berlin (the weekly series' zone) and an allowlist that admits both invitations' organizers. */
const BASE_ENV: Partial<Env> = {
  OWNER_TIMEZONE: 'Europe/Berlin', OUTBOUND_ALLOWLIST: 'owner@icloud.com,friend@example.org,boss@example.com,co@example.com',
};
/** A declared gateway config whose calendar binding is read-only (writes: disabled{read_only}). */
const READ_ONLY_DECLARED = { version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] };

const eid = (path: string): string => encodePathId('e1', path);
const kid = (path: string): string => encodePathId('k1', path);
const e2 = (path: string): string => `e2.icloud.${b64urlEncode(path)}`;
const k2 = (path: string): string => `k2.icloud.${b64urlEncode(path)}`;

interface WorldOpts {
  readonly env?: Partial<Env>;
  /** Changes the parsed configuration (e.g. no DAV identity). */
  readonly cfg?: (c: Config) => Config;
  /** A declared gateway config literal (absent: the shipped one). */
  readonly declared?: unknown;
  /** The gateway config cannot be built (the policy lookup fails). */
  readonly policyFails?: boolean;
  /** Both services' test seams. */
  readonly mutate?: (ics: string) => string;
  /** The discovery cache primed with today's value (the home), so no discovery request is sent. */
  readonly warm?: boolean;
}

interface Built {
  readonly tl: string[];
  readonly world: ScriptedDavWorld;
  readonly deps: AppDeps;
  readonly sctx: ServiceContext;
}

/** The current run's timeline (the policy spy and the UUID patch write into it). */
let current: string[] | null = null;

function recordingState(target: FakeState, tl: string[]): FakeState {
  return new Proxy(target, {
    get(t, p) {
      const v: unknown = Reflect.get(t, p, t);
      if (typeof v !== 'function' || typeof p !== 'string' || p === 'constructor') return v;
      return (...args: unknown[]): unknown => {
        tl.push(`S ${p} ${JSON.stringify(args)}`);
        return (v as (...a: unknown[]) => unknown).apply(t, args);
      };
    },
  });
}

/** Today's discovery cache value of the world's home (JSON.stringify({ v: 1, ...home })). */
const HOME_VALUE = JSON.stringify({
  v: 1, origin: `https://${CAL_LAYOUT.homeHost}`, principalPath: CAL_LAYOUT.principal, homePath: CAL_LAYOUT.home, collectionPath: null,
});

function build(o: WorldOpts = {}): Built {
  const tl: string[] = [];
  const world = new ScriptedDavWorld(CALENDAR_WORLD_SEED, { now: () => T0 });
  world.putEvent(WEEKLY, WEEKLY_DST);
  world.putEvent(INVITE, APPLE_INVITATION);
  world.putEvent(RO_EVENT, RO_ICS);
  world.dav.requests.length = 0;
  if (o.warm === true) world.state.cache.set('dav:caldav', { value: HOME_VALUE, expiresAt: T0 + 86_400_000 });
  const env = testEnv({ ...BASE_ENV, ...(o.env ?? {}) });
  const parsed = parseConfig(env);
  const cfg = o.cfg === undefined ? parsed : o.cfg(parsed);
  const log = createLogger((line) => tl.push(`L ${line}`));
  const real = createEgress(env, cfg, { fetch: world.dav.fetch, connect: noNetworkConnect });
  const egress: Egress = {
    openTcp: (service, timeoutMs) => real.openTcp(service, timeoutMs),
    linkedFetch: (req) => real.linkedFetch(req),
    davFetch: async (req) => {
      tl.push(`R ${req.service} ${req.method} ${req.url} ${JSON.stringify(Object.entries(req.headers ?? {}))} ${req.maxResponseBytes} ${req.body ?? '-'}`);
      try {
        const res = await real.davFetch(req);
        tl.push(`r ${res.status} ${res.finalUrl}`);
        return res;
      } catch (e) {
        tl.push(`r! ${e instanceof BridgeError ? `${e.code} ${JSON.stringify(e.detail)}` : String(e)}`);
        throw e;
      }
    },
  };
  const now = (): number => {
    tl.push('N');
    return T0;
  };
  const deps: AppDeps = { env, cfg, log, state: recordingState(world.state, tl), egress, now };
  const sctx: ServiceContext = { correlationId: CID, deadlineAt: Date.now() + 120_000, signal: new AbortController().signal, log };
  return { tl, world, deps, sctx };
}

/** crypto.randomUUID replaced by a counted sequence (each draw on the timeline as U). */
function patchUuid(): () => void {
  const own = Object.getOwnPropertyDescriptor(crypto, 'randomUUID');
  let n = 0;
  Object.defineProperty(crypto, 'randomUUID', {
    configurable: true, writable: true,
    value: (): string => {
      current?.push('U');
      n++;
      return `abcdef01-2345-4678-9abc-${String(n).padStart(12, '0')}`;
    },
  });
  return () => {
    if (own === undefined) delete (crypto as unknown as Record<string, unknown>).randomUUID;
    else Object.defineProperty(crypto, 'randomUUID', own);
  };
}

/** Records every DAV client object that sends a request (both the frozen and the tree client go through `exchange`). */
function watchClients(seen: Set<object>): () => void {
  const undo: (() => void)[] = [];
  for (const cls of [FrozenDavClient, TreeDavClient]) {
    const proto = cls.prototype as unknown as { exchange: (...a: unknown[]) => Promise<unknown> };
    const real = proto.exchange;
    proto.exchange = function exchange(this: object, ...a: unknown[]): Promise<unknown> {
      seen.add(this);
      return real.apply(this, a);
    };
    undo.push(() => { proto.exchange = real; });
  }
  return () => { for (const u of undo) u(); };
}

/** The world after the call: stored events, every request the server received, cache, counters, backups, circuit. */
function afterOf(w: ScriptedDavWorld): string {
  const f = w.state;
  const byKey = <T>(m: Iterable<[string, T]>): [string, T][] => [...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return [
    ...[...w.dav.resources.values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
      .map((r) => `E ${r.path} ${r.etag} ${r.contentType} ${r.body}`),
    ...w.dav.requests.map((r) => `W ${r.method} ${r.host} ${r.path} ${r.depth ?? '-'} ${JSON.stringify([...r.headers])} ${r.body}`),
    ...byKey(f.cache).map(([k, v]) => `C ${k}=${v.value}@${v.expiresAt}`),
    ...byKey(f.quotas).map(([k, v]) => `Q ${JSON.stringify(k)}=${v}`),
    ...f.backups.map((b) => `B ${JSON.stringify(b.meta)} ${b.body}`),
    `K ${JSON.stringify(f.circuit)} ${f.circuitFingerprint ?? '-'}`,
    ...f.audit.map((a) => `A ${JSON.stringify(a)}`),
  ].join('\n');
}

type Side = 'old' | 'new';
type Call = (svc: CalendarService, b: Built) => Promise<unknown>;

interface Run {
  readonly tl: string[];
  readonly ok: boolean;
  readonly value: unknown;
  readonly error: unknown;
  readonly after: string;
  /** The DAV client objects that sent requests during the run. */
  readonly clients: Set<object>;
}

/** One run of one side: a fresh world, the service, the call; never throws. */
async function runSide(side: Side, o: WorldOpts, call: Call): Promise<Run> {
  const b = build(o);
  const clients = new Set<object>();
  current = b.tl;
  const restoreUuid = patchUuid();
  const restoreClients = watchClients(clients);
  setOldMutator(o.mutate ?? null);
  setNewMutator(o.mutate ?? null);
  __setGatewayConfigForTest(o.declared === undefined ? null : o.declared, o.policyFails === true ? new Error('gateway config unavailable (test)') : undefined);
  try {
    const svc = side === 'old' ? oldService(b.deps, b.sctx) : newService(b.deps, b.sctx);
    const value = await call(svc, b);
    return { tl: b.tl, ok: true, value, error: undefined, after: afterOf(b.world), clients };
  } catch (error) {
    return { tl: b.tl, ok: false, value: undefined, error, after: afterOf(b.world), clients };
  } finally {
    current = null;
    restoreClients();
    restoreUuid();
    setOldMutator(null);
    setNewMutator(null);
    __setGatewayConfigForTest(null);
  }
}

/** The error as the client and the logs could tell it apart: class, code, detail with its key order, message. */
function errorOf(e: unknown): unknown {
  return e instanceof BridgeError
    ? { bridge: true, name: e.name, code: e.code, detail: JSON.stringify(e.detail), message: e.message }
    : { bridge: false, text: String(e) };
}

/** Runs both sides and asserts the same timeline, the same outcome and the same state afterwards. */
async function compare(o: WorldOpts, call: Call, label = ''): Promise<{ old: Run; neu: Run }> {
  const old = await runSide('old', o, call);
  const neu = await runSide('new', o, call);
  expect(neu.tl, `${label}: timeline`).toEqual(old.tl);
  expect(neu.ok, `${label}: outcome kind`).toBe(old.ok);
  if (old.ok) {
    expect(JSON.stringify(neu.value), `${label}: result`).toBe(JSON.stringify(old.value));
    expect(neu.value).toEqual(old.value);
  } else {
    expect(errorOf(neu.error), `${label}: error`).toEqual(errorOf(old.error));
  }
  expect(neu.after, `${label}: state after the call`).toBe(old.after);
  return { old, neu };
}

/** True when the timeline holds no storage call and no request (nothing was sent or stored). */
const quiet = (tl: readonly string[]): boolean => tl.every((l) => !l.startsWith('S ') && !l.startsWith('R '));
/** The stored entity tag of `path` in a fresh world (worlds are built identically, so it is the tag every run sees). */
function etagOf(path: string): string {
  return build().world.storedEvent(path)!.etag;
}

beforeEach(() => {
  hooks.onPolicy = (): void => { current?.push('P'); };
  vi.mocked(requireBindingPolicy).mockClear();
  vi.mocked(runCalendarCall).mockClear();
});

afterEach(() => {
  hooks.onPolicy = null;
  vi.restoreAllMocks();
});

// =====================================================================================================================
// 1. Every validation branch, in order: each violation alone, then each pair (the check that runs first must win)

interface Violation {
  readonly name: string;
  /** The position of the check this violation fails, in the old method's order (lower runs first). */
  readonly at: number;
  /** What the old method raises for this violation alone. */
  readonly expect: { readonly code: string; readonly detail?: Readonly<Record<string, unknown>> };
  readonly env?: Partial<Env>;
  readonly cfg?: (c: Config) => Config;
  readonly declared?: unknown;
  readonly policyFails?: boolean;
  /** Keys of the input replaced (undefined: removed). */
  readonly input?: Readonly<Record<string, unknown>>;
  /** The whole input replaced by `whole.value`. */
  readonly whole?: { readonly value: unknown };
  /** The old method raises it only after its first storage call or request (so the facade must not raise it earlier). */
  readonly afterIo?: boolean;
}

/** The parts of the world or the input two violations would both change (such a pair is not composed). */
function partsOf(v: Violation): string[] {
  return [
    ...Object.keys(v.input ?? {}).map((k) => `input.${k}`), ...(v.whole !== undefined ? ['input.*'] : []),
    ...Object.keys(v.env ?? {}).map((k) => `env.${k}`), ...(v.cfg !== undefined ? ['cfg'] : []),
    ...(v.declared !== undefined || v.policyFails === true ? ['policy'] : []),
  ];
}
function conflicts(a: Violation, b: Violation): boolean {
  const pa = partsOf(a);
  const pb = partsOf(b);
  if (pa.includes('input.*') && pb.some((p) => p.startsWith('input.'))) return true;
  if (pb.includes('input.*') && pa.some((p) => p.startsWith('input.'))) return true;
  return pa.some((p) => pb.includes(p));
}
function inputOf(base: Readonly<Record<string, unknown>>, vs: readonly Violation[]): unknown {
  const whole = vs.find((v) => v.whole !== undefined);
  if (whole !== undefined) return whole.whole!.value;
  const out: Record<string, unknown> = { ...base };
  for (const v of vs) {
    for (const [k, x] of Object.entries(v.input ?? {})) {
      if (x === undefined) delete out[k];
      else out[k] = x;
    }
  }
  return out;
}
function optsOf(vs: readonly Violation[]): WorldOpts {
  let env: Partial<Env> = {};
  let cfg: ((c: Config) => Config) | undefined;
  let declared: unknown;
  let policyFails = false;
  for (const v of vs) {
    env = { ...env, ...(v.env ?? {}) };
    if (v.cfg !== undefined) cfg = v.cfg;
    if (v.declared !== undefined) declared = v.declared;
    if (v.policyFails === true) policyFails = true;
  }
  return { env, ...(cfg !== undefined ? { cfg } : {}), ...(declared !== undefined ? { declared } : {}), ...(policyFails ? { policyFails } : {}) };
}
const expectedError = (v: Violation): Record<string, unknown> => ({ bridge: true, code: v.expect.code, detail: JSON.stringify(v.expect.detail ?? {}) });

/**
 * For one tool: every violation alone (the old error, nothing sent or stored unless the old method raised it after its
 * first I/O), then every composable pair of the representatives: both sides raise the error of the check that runs first.
 */
function validationMatrix(tool: string, base: Readonly<Record<string, unknown>>, singles: readonly Violation[], reps: readonly string[],
  invoke: (svc: CalendarService, input: unknown) => Promise<unknown>): void {
  describe(`${tool}: each violation alone, against the old service`, () => {
    it.each(singles.map((v) => [v.name, v] as const))('%s', async (_n, v) => {
      const { old, neu } = await compare(optsOf([v]), (svc) => invoke(svc, inputOf(base, [v])), `${tool} ${v.name}`);
      expect(old.ok).toBe(false);
      expect(errorOf(old.error)).toMatchObject(expectedError(v));
      expect(quiet(old.tl)).toBe(v.afterIo !== true);
      expect(quiet(neu.tl)).toBe(v.afterIo !== true);
    });
  });
  const chosen = singles.filter((v) => reps.includes(v.name));
  if (chosen.length !== reps.length) throw new Error(`${tool}: a representative names no violation`);
  const pairs = chosen.flatMap((a, i) => chosen.slice(i + 1).filter((b) => !conflicts(a, b)).map((b) => [`${a.name} + ${b.name}`, a, b] as const));
  describe(`${tool}: each pair of violations, against the old service (the check that runs first wins)`, () => {
    it.each(pairs)('%s', async (label, a, b) => {
      const first = b.at < a.at ? b : a;
      const { old, neu } = await compare(optsOf([a, b]), (svc) => invoke(svc, inputOf(base, [a, b])), `${tool} ${label}`);
      expect(errorOf(old.error)).toMatchObject(expectedError(first));
      expect(errorOf(neu.error)).toMatchObject(expectedError(first));
      if (first.afterIo !== true) expect(quiet(neu.tl)).toBe(true);
    });
  });
}

const disabled = { code: 'disabled' } as const;
const invalid = (field: string): Violation['expect'] => ({ code: 'invalid_input', detail: { field } });
const FAMILY_READ_OFF: Violation = { name: 'family calendar.read off', at: 0, expect: disabled, env: { CAP_CALENDAR_READ: 'false' } };
const FAMILY_WRITE_OFF: Violation = { name: 'family calendar.write off', at: 0, expect: disabled, env: { CAP_CALENDAR_WRITE: 'false' } };
const NO_DAV: Violation = { name: 'no DAV identity', at: 0, expect: disabled, cfg: (c) => ({ ...c, dav: null }) };
const POLICY_READ_ONLY: Violation = { name: 'policy read-only', at: 20, expect: { code: 'disabled', detail: { reason: 'read_only' } }, declared: READ_ONLY_DECLARED };
const POLICY_UNAVAILABLE: Violation = { name: 'policy unavailable', at: 20, expect: { code: 'internal', detail: { reason: 'policy_unavailable' } }, policyFails: true };
const ETAG_VIOLATIONS: readonly Violation[] = [
  { name: 'etag absent', at: 10, expect: invalid('etag'), input: { etag: undefined } },
  { name: 'etag empty', at: 10, expect: invalid('etag'), input: { etag: '' } },
  { name: 'etag over 256', at: 10, expect: invalid('etag'), input: { etag: `"${'x'.repeat(255)}"` } },
  { name: 'etag with a control character', at: 10, expect: invalid('etag'), input: { etag: `"a${String.fromCharCode(1)}"` } },
  { name: 'etag with DEL', at: 10, expect: invalid('etag'), input: { etag: `"a${String.fromCharCode(0x7f)}"` } },
  { name: 'etag a number', at: 10, expect: invalid('etag'), input: { etag: 5 } },
  { name: 'input null', at: 10, expect: invalid('etag'), whole: { value: null } },
];
const BAD_EVENT_ID: Violation = { name: 'event id malformed', at: 90, expect: invalid('eventId'), input: { eventId: 'e1.!!!!' }, afterIo: true };
const EVENT_ID_VIOLATIONS: readonly Violation[] = [
  BAD_EVENT_ID,
  { name: 'event id null', at: 90, expect: invalid('eventId'), input: { eventId: null }, afterIo: true },
  { name: 'event id outside the home', at: 90, expect: invalid('eventId'), input: { eventId: eid('/999/calendars/home/x.ics') }, afterIo: true },
  { name: 'event id not .ics', at: 90, expect: invalid('eventId'), input: { eventId: eid(`${HOME_CAL}x.txt`) }, afterIo: true },
  { name: 'event id of a second-format id (the service accepts first-format ids only)', at: 90, expect: invalid('eventId'), input: { eventId: e2(E2) }, afterIo: true },
];

// ---- calendar_list_calendars

validationMatrix('listCalendars', {}, [FAMILY_READ_OFF, NO_DAV], [FAMILY_READ_OFF.name, NO_DAV.name], (svc) => svc.listCalendars());

// ---- calendar_list_events

const OTHER_QUERY_CURSOR = encodeCursor({ k: 'cal', q: '0123456789abcdef', o: 5 });
validationMatrix('listEvents', { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 50 }, [
  FAMILY_READ_OFF, NO_DAV,
  { name: 'start not a real date', at: 1, expect: invalid('start'), input: { start: { date: '2026-02-30' } } },
  { name: 'start a string', at: 1, expect: invalid('start'), input: { start: 'tomorrow' } },
  { name: 'start time zone unknown', at: 1, expect: invalid('timeZone'), input: { start: { dateTime: '2026-11-16T10:00', timeZone: 'Mars/Base' } } },
  { name: 'end hour 25', at: 2, expect: invalid('end'), input: { end: { dateTime: '2026-11-23T25:00Z' } } },
  { name: 'end absent', at: 2, expect: invalid('end'), input: { end: undefined } },
  { name: 'end before start', at: 3, expect: invalid('end'), input: { end: { date: '2026-11-15' } } },
  { name: 'range over 93 days', at: 3, expect: invalid('end'), input: { start: { date: '2026-08-01' } } },
  { name: 'limit 0', at: 4, expect: invalid('limit'), input: { limit: 0 } },
  { name: 'limit 2.5', at: 4, expect: invalid('limit'), input: { limit: 2.5 } },
  { name: 'limit over the maximum', at: 4, expect: invalid('limit'), input: { limit: LIMITS.eventsMax + 1 } },
  { name: 'limit a string', at: 4, expect: invalid('limit'), input: { limit: '5' } },
  { name: 'limit absent', at: 4, expect: invalid('limit'), input: { limit: undefined } },
  { name: 'text over 200', at: 5, expect: invalid('text'), input: { text: 'x'.repeat(201) } },
  { name: 'text a number', at: 5, expect: invalid('text'), input: { text: 5 } },
  { name: 'calendarIds over 20', at: 6, expect: invalid('calendarIds'), input: { calendarIds: Array.from({ length: 21 }, () => kid(HOME_CAL)) } },
  { name: 'calendarIds not an array', at: 6, expect: invalid('calendarIds'), input: { calendarIds: kid(HOME_CAL) } },
  { name: 'calendarIds with a malformed id', at: 7, expect: invalid('calendarId'), input: { calendarIds: [kid(HOME_CAL), 'k1.!!!!'] } },
  { name: 'calendarIds with null', at: 7, expect: invalid('calendarId'), input: { calendarIds: [null] } },
  { name: 'calendarIds with a second-format id (the service accepts first-format ids only)', at: 7, expect: invalid('calendarId'), input: { calendarIds: [k2(HOME_CAL)] } },
  { name: 'cursor malformed', at: 8, expect: invalid('cursor'), input: { cursor: 'p1.!!!!' } },
  { name: 'cursor of another query', at: 8, expect: invalid('cursor'), input: { cursor: OTHER_QUERY_CURSOR } },
], [FAMILY_READ_OFF.name, NO_DAV.name, 'start not a real date', 'end hour 25', 'end before start', 'limit 0', 'text over 200', 'calendarIds over 20',
  'calendarIds with a malformed id', 'cursor malformed'], (svc, q) => svc.listEvents(q as never));

// ---- calendar_get_event

validationMatrix('getEvent', { eventId: eid(E2) }, [FAMILY_READ_OFF, NO_DAV, ...EVENT_ID_VIOLATIONS], [FAMILY_READ_OFF.name, NO_DAV.name, BAD_EVENT_ID.name],
  (svc, i) => svc.getEvent((i as { eventId: string }).eventId));

// ---- calendar_create_event

validationMatrix('createEvent', { summary: 'Lunch', start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' }, calendarId: kid(HOME_CAL) }, [
  FAMILY_WRITE_OFF, NO_DAV,
  { name: 'input null', at: 10, expect: invalid('summary'), whole: { value: null } },
  { name: 'input a string', at: 10, expect: invalid('summary'), whole: { value: 'Lunch' } },
  { name: 'input a number', at: 10, expect: invalid('summary'), whole: { value: 7 } },
  POLICY_READ_ONLY, POLICY_UNAVAILABLE,
  { name: 'summary empty', at: 30, expect: invalid('summary'), input: { summary: '' } },
  { name: 'summary blank', at: 30, expect: invalid('summary'), input: { summary: '   ' } },
  { name: 'start not a time', at: 31, expect: invalid('start'), input: { start: { date: 'x' } } },
  { name: 'end before start', at: 32, expect: invalid('end'), input: { end: { dateTime: '2026-11-20T11:00Z' } } },
  { name: 'rrule refused', at: 33, expect: invalid('rrule'), input: { rrule: 'FREQ=SECONDLY' } },
  { name: 'transparency unknown', at: 34, expect: invalid('transparency'), input: { transparency: 'see-through' } },
  { name: 'attendee not an address', at: 35, expect: invalid('attendees'), input: { attendees: [{ email: 'not-an-address' }] } },
  { name: 'calendar id malformed', at: 90, expect: invalid('calendarId'), input: { calendarId: 'k1.!!!!' }, afterIo: true },
  { name: 'calendar id null', at: 90, expect: invalid('calendarId'), input: { calendarId: null }, afterIo: true },
  { name: 'calendar id outside the home', at: 90, expect: invalid('calendarId'), input: { calendarId: kid('/999/calendars/home/') }, afterIo: true },
], [FAMILY_WRITE_OFF.name, NO_DAV.name, 'input null', POLICY_READ_ONLY.name, POLICY_UNAVAILABLE.name, 'summary empty', 'start not a time', 'calendar id malformed'],
(svc, i) => svc.createEvent(i as never));

// ---- calendar_update_event

validationMatrix('updateEvent', { eventId: eid(E2), etag: '"e2"', scope: 'all', changes: { summary: 'Renamed' } }, [
  FAMILY_WRITE_OFF, NO_DAV, ...ETAG_VIOLATIONS,
  { name: 'scope unknown', at: 11, expect: invalid('scope'), input: { scope: 'some' } },
  { name: 'scope absent', at: 11, expect: invalid('scope'), input: { scope: undefined } },
  { name: 'changes null', at: 12, expect: invalid('changes'), input: { changes: null } },
  { name: 'changes a string', at: 12, expect: invalid('changes'), input: { changes: 'summary' } },
  { name: 'changes absent', at: 12, expect: invalid('changes'), input: { changes: undefined } },
  POLICY_READ_ONLY, POLICY_UNAVAILABLE, ...EVENT_ID_VIOLATIONS,
], [FAMILY_WRITE_OFF.name, NO_DAV.name, 'etag empty', 'input null', 'scope unknown', 'changes null', POLICY_READ_ONLY.name, POLICY_UNAVAILABLE.name, BAD_EVENT_ID.name],
(svc, i) => svc.updateEvent(i as never));

// ---- calendar_delete_event

validationMatrix('deleteEvent', { eventId: eid(E2), etag: '"e2"', scope: 'all' }, [
  FAMILY_WRITE_OFF, NO_DAV, ...ETAG_VIOLATIONS,
  { name: 'scope unknown', at: 11, expect: invalid('scope'), input: { scope: 'every' } },
  { name: 'scope absent', at: 11, expect: invalid('scope'), input: { scope: undefined } },
  { name: 'scope this without a recurrence id', at: 12, expect: invalid('recurrenceId'), input: { scope: 'this', recurrenceId: undefined } },
  POLICY_READ_ONLY, POLICY_UNAVAILABLE, ...EVENT_ID_VIOLATIONS,
], [FAMILY_WRITE_OFF.name, NO_DAV.name, 'etag empty', 'input null', 'scope unknown', POLICY_READ_ONLY.name, POLICY_UNAVAILABLE.name, BAD_EVENT_ID.name],
(svc, i) => svc.deleteEvent(i as never));

// ---- calendar_respond

validationMatrix('respond', { eventId: eid(INVITE), etag: '"e2"', response: 'accepted' }, [
  FAMILY_WRITE_OFF, NO_DAV, ...ETAG_VIOLATIONS,
  { name: 'response unknown', at: 11, expect: invalid('response'), input: { response: 'maybe' } },
  { name: 'response absent', at: 11, expect: invalid('response'), input: { response: undefined } },
  POLICY_READ_ONLY, POLICY_UNAVAILABLE, ...EVENT_ID_VIOLATIONS,
], [FAMILY_WRITE_OFF.name, NO_DAV.name, 'etag empty', 'input null', 'response unknown', POLICY_READ_ONLY.name, POLICY_UNAVAILABLE.name, BAD_EVENT_ID.name],
(svc, i) => svc.respond(i as never));

describe('the order of the delete checks the pairs above cannot compose (they change the same key)', () => {
  it('scope this without a recurrence id is checked after the scope and before the policy', async () => {
    for (const [o, input, code, detail] of [
      [{ policyFails: true }, { eventId: eid(E2), etag: '"e2"', scope: 'this' }, 'invalid_input', { field: 'recurrenceId' }],
      [{ policyFails: true }, { eventId: eid(E2), etag: '', scope: 'this' }, 'invalid_input', { field: 'etag' }],
      [{}, { eventId: eid(E2), etag: '"e2"', scope: 'this', recurrenceId: WEEKLY_RID }, null, null],
    ] as const) {
      const { neu } = await compare(o, (svc) => svc.deleteEvent(input as never), JSON.stringify(input));
      if (code !== null) {
        expect(errorOf(neu.error)).toMatchObject({ code, detail: JSON.stringify(detail) });
        expect(quiet(neu.tl)).toBe(true);
      }
    }
  });
});

// =====================================================================================================================
// 2. The policy lookup, 3. the clock and the UUID of a create, 4. one DAV client per service instance

const RANGE = { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 50 };
const WHEN = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };
const CREATE = { summary: 'Lunch', ...WHEN, calendarId: kid(HOME_CAL) };
const count = (tl: readonly string[], entry: string): number => tl.filter((l) => l === entry).length;
const firstIo = (tl: readonly string[]): number => tl.findIndex((l) => l.startsWith('S ') || l.startsWith('R '));

describe('the policy lookup: never made by a read; made once by a write, after its input checks and before any I/O', () => {
  const reads: [string, Call][] = [
    ['listCalendars', (svc) => svc.listCalendars()],
    ['listEvents', (svc) => svc.listEvents(RANGE as never)],
    ['getEvent', (svc) => svc.getEvent(eid(E2))],
    ['getEvent of an occurrence', (svc) => svc.getEvent(eid(WEEKLY), WEEKLY_RID)],
  ];
  it.each(reads)('%s: no lookup, even when the policy cannot be built (old and new)', async (_n, call) => {
    const { old, neu } = await compare({ policyFails: true }, call);
    expect(old.ok && neu.ok).toBe(true);
    expect(vi.mocked(requireBindingPolicy)).not.toHaveBeenCalled();
    expect(count(neu.tl, 'P')).toBe(0);
  });

  const writes: [string, Call][] = [
    ['createEvent', (svc) => svc.createEvent(CREATE as never)],
    ['updateEvent', (svc) => svc.updateEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'Renamed' } })],
    ['deleteEvent', (svc) => svc.deleteEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all' })],
    ['deleteEvent of an occurrence', (svc) => svc.deleteEvent({ eventId: eid(WEEKLY), etag: etagOf(WEEKLY), scope: 'this', recurrenceId: WEEKLY_RID })],
    ['respond', (svc) => svc.respond({ eventId: eid(INVITE), etag: etagOf(INVITE), response: 'accepted' })],
  ];
  it.each(writes)('%s: one lookup per side, before the first clock read and the first storage call or request', async (_n, call) => {
    const { old, neu } = await compare({}, call);
    expect(old.ok && neu.ok).toBe(true);
    expect(vi.mocked(requireBindingPolicy)).toHaveBeenCalledTimes(2);
    expect(count(neu.tl, 'P')).toBe(1);
    expect(neu.tl.indexOf('P')).toBe(0);
    expect(firstIo(neu.tl)).toBeGreaterThan(0);
  });

  it.each(writes)('%s: a policy that cannot be built ends the call with internal{policy_unavailable} before any I/O (old and new)', async (_n, call) => {
    const { neu } = await compare({ policyFails: true }, call);
    expect(errorOf(neu.error)).toMatchObject({ code: 'internal', detail: JSON.stringify({ reason: 'policy_unavailable' }) });
    expect(quiet(neu.tl)).toBe(true);
    expect(neu.tl.filter((l) => l.startsWith('L '))).toHaveLength(1);
  });

  it('two writes of one instance look the policy up once; a read between them does not (old and new)', async () => {
    const { neu } = await compare({}, async (svc) => {
      const first = await svc.updateEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'One' } });
      const listed = await svc.listEvents(RANGE as never);
      const second = await svc.createEvent(CREATE as never);
      return [first, listed, second];
    });
    expect(count(neu.tl, 'P')).toBe(1);
    expect(vi.mocked(requireBindingPolicy)).toHaveBeenCalledTimes(2);
  });
});

describe('create: the clock and the UUID, read where the old code read them', () => {
  it('the policy, then ONE clock read, then the UUID drawn by the build, then the first I/O (old and new)', async () => {
    const { old, neu } = await compare({ warm: true }, (svc) => svc.createEvent(CREATE as never));
    expect(old.ok).toBe(true);
    expect(neu.tl.slice(0, firstIo(neu.tl))).toEqual(['P', 'N', 'U']);
    expect(count(neu.tl, 'N')).toBe(1);
    expect(count(neu.tl, 'U')).toBe(1);
  });

  it('without a calendar id (the default calendar from the listing): the same three, before the listing', async () => {
    const { neu } = await compare({}, (svc) => svc.createEvent({ summary: 'Lunch', ...WHEN } as never));
    expect(neu.tl.slice(0, firstIo(neu.tl))).toEqual(['P', 'N', 'U']);
    expect(count(neu.tl, 'N')).toBe(1);
  });

  it('a build that fails reads the clock (and draws no UUID) exactly as the old code did', async () => {
    const { neu } = await compare({}, (svc) => svc.createEvent({ ...CREATE, attendees: [{ email: 'x' }] } as never));
    expect(neu.tl).toEqual(['P', 'N']);
  });

  it('update, delete of an occurrence and respond read the clock twice after the read, get once, as the old code did', async () => {
    for (const call of [
      (svc: CalendarService) => svc.updateEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'x' } }),
      (svc: CalendarService) => svc.deleteEvent({ eventId: eid(WEEKLY), etag: etagOf(WEEKLY), scope: 'this', recurrenceId: WEEKLY_RID }),
      (svc: CalendarService) => svc.respond({ eventId: eid(INVITE), etag: etagOf(INVITE), response: 'tentative' }),
    ]) {
      const { neu } = await compare({ warm: true }, call);
      expect(count(neu.tl, 'N')).toBe(2);
    }
    const { neu } = await compare({ warm: true }, (svc) => svc.getEvent(eid(E2)));
    expect(count(neu.tl, 'N')).toBe(1);
    const whole = await compare({ warm: true }, (svc) => svc.deleteEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all' }));
    expect(count(whole.neu.tl, 'N')).toBe(0);
  });
});

describe('one DAV client per service instance', () => {
  const session: Call = async (svc) => {
    const calendars = await svc.listCalendars();
    const got = await svc.getEvent(eid(E2));
    const updated = await svc.updateEvent({ eventId: eid(E2), etag: got.etag!, scope: 'all', changes: { summary: 'Renamed' } });
    const created = await svc.createEvent(CREATE as never);
    const listed = await svc.listEvents(RANGE as never);
    const responded = await svc.respond({ eventId: eid(INVITE), etag: etagOf(INVITE), response: 'declined' });
    return [calendars, got, updated, created, listed, responded];
  };

  it('six calls on one instance: every request goes through ONE client; the circuit is checked once and the first success noted once (old and new)', async () => {
    const { old, neu } = await compare({}, session);
    expect(old.ok).toBe(true);
    expect(old.clients.size).toBe(1);
    expect(neu.clients.size).toBe(1);
    expect([...neu.clients][0]).toBeInstanceOf(TreeDavClient);
    expect(neu.tl.filter((l) => l.startsWith('S checkCircuitFor '))).toHaveLength(1);
    expect(neu.tl.filter((l) => l.startsWith('S noteAuthFor '))).toHaveLength(1);
    expect(neu.tl.filter((l) => l.startsWith('R ')).length).toBeGreaterThan(10);
  });

  it('two instances: two clients, each checking the circuit before its own first request', async () => {
    const b = build({ warm: true });
    const seen = new Set<object>();
    const restore = watchClients(seen);
    current = b.tl;
    try {
      const one = newService(b.deps, b.sctx);
      const two = newService(b.deps, b.sctx);
      await one.listCalendars();
      await one.getEvent(eid(E2));
      expect(seen.size).toBe(1);
      await two.listCalendars();
      expect(seen.size).toBe(2);
      expect(b.tl.filter((l) => l.startsWith('S checkCircuitFor '))).toHaveLength(2);
      const specs = vi.mocked(runCalendarCall).mock.calls.map((c) => c[2]);
      expect(specs).toHaveLength(3);
      expect(specs[0]!.dav).toBe(specs[1]!.dav);
      expect(specs[2]!.dav).not.toBe(specs[0]!.dav);
    } finally {
      current = null;
      restore();
    }
  });

  it('creating an instance does no I/O, reads no clock and draws nothing (as the old service)', () => {
    for (const make of [oldService, newService]) {
      const b = build();
      current = b.tl;
      try {
        make(b.deps, b.sctx);
      } finally {
        current = null;
      }
      expect(b.tl).toEqual([]);
    }
  });
});

// =====================================================================================================================
// 5. The test seam

describe('the test seam (__setIcsMutatorForTest) still alters the outgoing body', () => {
  const RENAME = (ics: string): string => ics.replace('SUMMARY:', 'SUMMARY:Seam ');
  const STRANGER = (ics: string): string => ics.replace('END:VEVENT', `ATTENDEE:mailto:stranger@example.net${CRLF}END:VEVENT`);

  it('create and update send the mutated body (old and new)', async () => {
    const created = await compare({ mutate: RENAME, warm: true }, (svc) => svc.createEvent(CREATE as never));
    expect(created.neu.ok).toBe(true);
    expect(created.neu.tl.find((l) => l.startsWith('R caldav PUT '))).toContain('SUMMARY:Seam Lunch');
    const updated = await compare({ mutate: RENAME, warm: true },
      (svc) => svc.updateEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'Renamed' } }));
    expect(updated.neu.tl.find((l) => l.startsWith('R caldav PUT '))).toContain('SUMMARY:Seam Renamed');
  });

  it('a body the seam gives a participant the gate never saw is refused by the participant assertion: no quota, no backup, no write (old and new)', async () => {
    for (const call of [
      (svc: CalendarService) => svc.createEvent(CREATE as never),
      (svc: CalendarService) => svc.updateEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'x' } }),
      (svc: CalendarService) => svc.respond({ eventId: eid(INVITE), etag: etagOf(INVITE), response: 'accepted' }),
    ]) {
      const { neu } = await compare({ mutate: STRANGER, warm: true }, call);
      expect(neu.ok).toBe(false);
      expect(neu.tl.some((l) => l.startsWith('R caldav PUT ') || l.startsWith('S putBackup ') || l.includes('Quota '))).toBe(false);
      expect(neu.tl.some((l) => l.includes('participant_mismatch'))).toBe(true);
    }
  });

  it('the seam is the facade\'s own: setting it on the old module does not reach the facade', async () => {
    const b = build({ warm: true });
    current = b.tl;
    const restore = patchUuid();
    setOldMutator(RENAME);
    try {
      await newService(b.deps, b.sctx).createEvent(CREATE as never);
    } finally {
      setOldMutator(null);
      restore();
      current = null;
    }
    expect(b.tl.find((l) => l.startsWith('R caldav PUT '))).toContain('SUMMARY:Lunch');
  });
});

// =====================================================================================================================
// 6. Success paths and the errors raised after the first I/O, beside the old service

describe('every tool beside the old service over the scripted world: same requests, same storage calls, same result', () => {
  const TEXT_QUERY = { ...RANGE, text: ` Plan${String.fromCharCode(7)}ning `, calendarIds: [kid(HOME_CAL), kid(WORK_CAL)], limit: 1 };
  const cases: [string, WorldOpts, Call][] = [
    ['listCalendars, discovery from a cold cache', {}, (svc) => svc.listCalendars()],
    ['listCalendars, the cached home', { warm: true }, (svc) => svc.listCalendars()],
    ['listEvents, one week', { warm: true }, (svc) => svc.listEvents(RANGE as never)],
    ['listEvents, text cleaned, two calendars, a page of one, then the next page by its cursor', { warm: true }, async (svc) => {
      const first = await svc.listEvents(TEXT_QUERY as never);
      const next = await svc.listEvents({ ...TEXT_QUERY, cursor: first.nextCursor! } as never);
      return [first, next];
    }],
    ['listEvents, an unknown calendar id', { warm: true }, (svc) => svc.listEvents({ ...RANGE, calendarIds: [kid(`${CAL_LAYOUT.home}gone/`)] } as never)],
    ['getEvent, a plain event, cold', {}, (svc) => svc.getEvent(eid(E2))],
    ['getEvent, in the calendar whose name holds @', { warm: true }, (svc) => svc.getEvent(eid(E3))],
    ['getEvent, the series master', { warm: true }, (svc) => svc.getEvent(eid(WEEKLY))],
    ['getEvent, one occurrence', { warm: true }, (svc) => svc.getEvent(eid(WEEKLY), WEEKLY_RID)],
    ['getEvent, a missing event', { warm: true }, (svc) => svc.getEvent(eid(`${HOME_CAL}missing.ics`))],
    ['getEvent, an unknown occurrence', { warm: true }, (svc) => svc.getEvent(eid(WEEKLY), '2026-10-22T07:00:00Z')],
    ['createEvent into a given calendar', { warm: true }, (svc) => svc.createEvent(CREATE as never)],
    ['createEvent into the default calendar, cold', {}, (svc) => svc.createEvent({ summary: 'Lunch', ...WHEN } as never)],
    ['createEvent, a weekly series with an allowlisted attendee and an alarm', { warm: true }, (svc) => svc.createEvent({
      ...CREATE, rrule: 'FREQ=WEEKLY;COUNT=3', attendees: [{ email: 'friend@example.org', name: 'Friend' }], alarmsMinutesBefore: [15], transparency: 'transparent',
    } as never)],
    ['createEvent, an attendee not on the allowlist (stripped)', { warm: true }, (svc) => svc.createEvent({ ...CREATE, attendees: [{ email: 'stranger@example.net' }] } as never)],
    ['createEvent, all-day', { warm: true }, (svc) => svc.createEvent({ ...CREATE, start: { date: '2026-11-21' }, end: { date: '2026-11-22' } } as never)],
    ['createEvent into the read-only calendar', { warm: true }, (svc) => svc.createEvent({ ...CREATE, calendarId: kid(RO_CAL) } as never)],
    ['createEvent into the shared calendar', { warm: true }, (svc) => svc.createEvent({ ...CREATE, calendarId: kid(`${CAL_LAYOUT.home}shared/`) } as never)],
    ['createEvent, the PUT answered 412', { warm: true, env: {} }, async (svc, b) => {
      b.world.fault({ method: 'PUT', status: 412 });
      return svc.createEvent(CREATE as never);
    }],
    ['updateEvent, the whole event', { warm: true }, (svc) => svc.updateEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'Renamed', location: 'Room 1' } })],
    ['updateEvent, one occurrence, weak form of the tag', { warm: true }, (svc) => svc.updateEvent({
      eventId: eid(WEEKLY), etag: `W/${etagOf(WEEKLY)}`, scope: 'this', recurrenceId: WEEKLY_RID, changes: { summary: 'Moved', start: { dateTime: '2026-10-21T10:00:00Z' }, end: { dateTime: '2026-10-21T10:30:00Z' } },
    })],
    ['updateEvent, a stale tag', { warm: true }, (svc) => svc.updateEvent({ eventId: eid(E2), etag: '"stale"', scope: 'all', changes: { summary: 'x' } })],
    ['updateEvent, the read-only calendar', { warm: true }, (svc) => svc.updateEvent({ eventId: eid(RO_EVENT), etag: etagOf(RO_EVENT), scope: 'all', changes: { summary: 'x' } })],
    ['updateEvent, a missing event', { warm: true }, (svc) => svc.updateEvent({ eventId: eid(`${HOME_CAL}missing.ics`), etag: '"e1"', scope: 'all', changes: { summary: 'x' } })],
    ['updateEvent, the PUT answered 412 after the backup', { warm: true }, async (svc, b) => {
      b.world.fault({ method: 'PUT', status: 412 });
      return svc.updateEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'x' } });
    }],
    ['deleteEvent, the whole event', { warm: true }, (svc) => svc.deleteEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all' })],
    ['deleteEvent, the whole event with a recurrence id given (ignored)', { warm: true }, (svc) => svc.deleteEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', recurrenceId: WEEKLY_RID })],
    ['deleteEvent, one occurrence', { warm: true }, (svc) => svc.deleteEvent({ eventId: eid(WEEKLY), etag: etagOf(WEEKLY), scope: 'this', recurrenceId: WEEKLY_RID })],
    ['deleteEvent, a stale tag', { warm: true }, (svc) => svc.deleteEvent({ eventId: eid(E2), etag: '"stale"', scope: 'all' })],
    ['respond, accepted, an allowlisted organizer', { warm: true }, (svc) => svc.respond({ eventId: eid(INVITE), etag: etagOf(INVITE), response: 'accepted' })],
    ['respond, declined, one occurrence of the seed\'s invitation', { warm: true }, (svc) => svc.respond({ eventId: eid(E1), etag: etagOf(E1), response: 'declined', recurrenceId: '2026-11-20T10:00:00Z' })],
    ['respond, not invited', { warm: true }, (svc) => svc.respond({ eventId: eid(E2), etag: etagOf(E2), response: 'accepted' })],
    ['respond, the organizer not on the allowlist', { warm: true, env: { OUTBOUND_ALLOWLIST: 'owner@icloud.com' } }, (svc) => svc.respond({ eventId: eid(INVITE), etag: etagOf(INVITE), response: 'accepted' })],
  ];
  it.each(cases)('%s', async (label, o, call) => {
    await compare(o, call, label);
  });

  it('the successes really succeed and write what they say (a sample)', async () => {
    const created = await compare({ warm: true }, (svc) => svc.createEvent(CREATE as never));
    expect(created.neu.ok).toBe(true);
    expect((created.neu.value as { eventId: string }).eventId).toBe(eid(`${HOME_CAL}ABCDEF01-2345-4678-9ABC-000000000001.ics`));
    const updated = await compare({ warm: true }, (svc) => svc.updateEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'Renamed' } }));
    expect(updated.neu.after).toMatch(/SUMMARY:Renamed/);
    expect(updated.neu.after).toContain(`"target":"${eid(E2)}"`);
    const removed = await compare({ warm: true }, (svc) => svc.deleteEvent({ eventId: eid(E2), etag: etagOf(E2), scope: 'all' }));
    expect(removed.neu.after).not.toContain(`E ${E2} `);
    expect(removed.neu.after).toContain('"op":"delete"');
    const responded = await compare({ warm: true }, (svc) => svc.respond({ eventId: eid(INVITE), etag: etagOf(INVITE), response: 'accepted' }));
    expect(responded.neu.after.replace(/\r\n /g, '')).toContain('PARTSTAT=ACCEPTED');
  });
});

// =====================================================================================================================
// 7. The facade's own wiring

describe('the facade\'s wiring: one runCalendarCall per method, its spec, and the operation\'s input as the old method had it', () => {
  it('per method: one call with the tool, the kind, the instance\'s client, the very policy object resolved and the client\'s event id as the backup target', async () => {
    const b = build({ warm: true });
    current = b.tl;
    const restore = patchUuid();
    try {
      const svc = newService(b.deps, b.sctx);
      const calls = vi.mocked(runCalendarCall).mock.calls;
      const specOf = (n: number): CalendarCallSpec => {
        expect(calls).toHaveLength(n);
        const c = calls[n - 1]!;
        expect(c[0]).toBe(b.deps);
        expect(c[1]).toBe(b.sctx);
        return c[2];
      };
      await svc.listCalendars();
      const s1 = specOf(1);
      expect(Object.keys(s1).sort()).toEqual(['dav', 'kind', 'tool']);
      expect([s1.tool, s1.kind]).toEqual(['calendar_list_calendars', 'read']);
      expect(s1.dav).toBeInstanceOf(TreeDavClient);
      await svc.listEvents(RANGE as never);
      expect(specOf(2)).toEqual({ tool: 'calendar_list_events', kind: 'read', dav: s1.dav });
      const got = await svc.getEvent(eid(E2));
      expect(specOf(3)).toEqual({ tool: 'calendar_get_event', kind: 'read', dav: s1.dav });
      expect(vi.mocked(requireBindingPolicy)).not.toHaveBeenCalled();
      await svc.createEvent(CREATE as never);
      const policy = vi.mocked(requireBindingPolicy).mock.results[0]!.value as unknown;
      const s4 = specOf(4);
      expect(Object.keys(s4).sort()).toEqual(['dav', 'kind', 'policy', 'tool']);
      expect(s4.policy).toBe(policy);
      expect([s4.tool, s4.kind, s4.dav]).toEqual(['calendar_create_event', 'write', s1.dav]);
      const updated = await svc.updateEvent({ eventId: eid(E2), etag: got.etag!, scope: 'all', changes: { summary: 'Renamed' } });
      const s5 = specOf(5);
      expect(Object.keys(s5).sort()).toEqual(['backupTarget', 'dav', 'kind', 'policy', 'tool']);
      expect(s5).toMatchObject({ tool: 'calendar_update_event', kind: 'write', backupTarget: eid(E2) });
      expect(s5.policy).toBe(policy);
      expect(s5.dav).toBe(s1.dav);
      await svc.deleteEvent({ eventId: eid(WEEKLY), etag: etagOf(WEEKLY), scope: 'this', recurrenceId: WEEKLY_RID });
      expect(specOf(6)).toMatchObject({ tool: 'calendar_delete_event', kind: 'write', backupTarget: eid(WEEKLY) });
      await svc.respond({ eventId: eid(INVITE), etag: etagOf(INVITE), response: 'accepted' });
      expect(specOf(7)).toMatchObject({ tool: 'calendar_respond', kind: 'write', backupTarget: eid(INVITE) });
      await svc.deleteEvent({ eventId: eid(E2), etag: updated.etag!, scope: 'all' });
      const s8 = specOf(8);
      expect(s8).toMatchObject({ tool: 'calendar_delete_event', kind: 'write', backupTarget: eid(E2) });
      expect(s8.policy).toBe(policy);
      expect(vi.mocked(requireBindingPolicy)).toHaveBeenCalledTimes(1);
      for (const c of calls) expect(c[2].dav).toBe(s1.dav);
    } finally {
      restore();
      current = null;
    }
  });

  it('an event id that is not a string is not a backup target (the operation refuses it after the home acquisition, as before)', async () => {
    const b = build({ warm: true });
    const svc = newService(b.deps, b.sctx);
    for (const eventId of [null, 5, { id: eid(E2) }]) {
      await expect(svc.updateEvent({ eventId, etag: '"e2"', scope: 'all', changes: { summary: 'x' } } as never)).rejects.toMatchObject({ code: 'invalid_input', detail: { field: 'eventId' } });
      expect(Object.keys(vi.mocked(runCalendarCall).mock.calls.at(-1)![2])).not.toContain('backupTarget');
    }
  });

  it('the operations get the input as the old method had it after its checks: ids as the client gave them, the listing\'s checked query', async () => {
    const b = build({ warm: true });
    current = b.tl;
    const restore = patchUuid();
    try {
      const svc = newService(b.deps, b.sctx);
      const q = { start: { date: '2026-11-16' }, end: { dateTime: '2026-11-20T12:00', timeZone: 'America/New_York' }, limit: 2, text: `  Plan${String.fromCharCode(0x85)} `,
        calendarIds: [kid(HOME_CAL), kid(WORK_CAL), kid(HOME_CAL)] };
      const first = await svc.listEvents(q as never);
      const qh = await queryHash({ start: q.start, end: q.end, calendarIds: q.calendarIds, text: q.text });
      const expected: CheckedListQuery = {
        start: parseTimeIn(q.start, 'Europe/Berlin', 'start'), end: parseTimeIn(q.end, 'Europe/Berlin', 'end'), limit: 2, text: 'Plan',
        wanted: new Set([kid(HOME_CAL), kid(WORK_CAL)]), offset: 0, qh,
      };
      expect(vi.mocked(listEventsOp).mock.calls.at(-1)![1]).toEqual(expected);
      if (first.nextCursor !== null) {
        await svc.listEvents({ ...q, cursor: first.nextCursor } as never);
        expect(vi.mocked(listEventsOp).mock.calls.at(-1)![1]).toEqual({ ...expected, offset: 2 });
      }
      await svc.listEvents(RANGE as never);
      expect(vi.mocked(listEventsOp).mock.calls.at(-1)![1]).toMatchObject({ text: null, wanted: null, offset: 0 });
      await svc.listCalendars();
      expect(vi.mocked(listCalendarsOp).mock.calls.at(-1)).toHaveLength(1);

      const id = eid(WEEKLY);
      await svc.getEvent(id, WEEKLY_RID);
      expect(vi.mocked(getEventOp).mock.calls.at(-1)!.slice(1)).toEqual([id, WEEKLY_RID]);
      await svc.getEvent(id);
      expect(vi.mocked(getEventOp).mock.calls.at(-1)!.slice(1)).toEqual([id, undefined]);

      const created = await svc.createEvent(CREATE as never);
      const [, built, calendarId] = vi.mocked(createEventOp).mock.calls.at(-1)!;
      expect(calendarId).toBe(kid(HOME_CAL));
      expect(built.uid).toBe('ABCDEF01-2345-4678-9ABC-000000000001');
      expect(created.eventId).toBe(eid(`${HOME_CAL}ABCDEF01-2345-4678-9ABC-000000000001.ics`));
      await svc.createEvent({ summary: 'Lunch', ...WHEN } as never);
      expect(vi.mocked(createEventOp).mock.calls.at(-1)![2]).toBeUndefined();

      const changes = { summary: 'Renamed' };
      await svc.updateEvent({ eventId: eid(E2), etag: `W/${etagOf(E2)}`, scope: 'all', changes });
      expect(vi.mocked(updateEventOp).mock.calls.at(-1)![1]).toStrictEqual({ eventId: eid(E2), etag: `W/${etagOf(E2)}`, scope: 'all', changes });
      expect(vi.mocked(updateEventOp).mock.calls.at(-1)![1].changes).toBe(changes);
      await svc.updateEvent({ eventId: id, etag: etagOf(WEEKLY), scope: 'this', recurrenceId: WEEKLY_RID, changes }).catch(() => undefined);
      expect(vi.mocked(updateEventOp).mock.calls.at(-1)![1]).toStrictEqual({ eventId: id, etag: etagOf(WEEKLY), scope: 'this', changes, recurrenceId: WEEKLY_RID });

      await svc.deleteEvent({ eventId: id, etag: '"x"', scope: 'this', recurrenceId: WEEKLY_RID }).catch(() => undefined);
      expect(vi.mocked(deleteEventOp).mock.calls.at(-1)![1]).toStrictEqual({ eventId: id, etag: '"x"', scope: 'this', recurrenceId: WEEKLY_RID });
      await svc.deleteEvent({ eventId: id, etag: '"x"', scope: 'all', recurrenceId: WEEKLY_RID }).catch(() => undefined);
      expect(vi.mocked(deleteEventOp).mock.calls.at(-1)![1]).toStrictEqual({ eventId: id, etag: '"x"', scope: 'all', recurrenceId: WEEKLY_RID });
      await svc.deleteEvent({ eventId: id, etag: '"x"', scope: 'all' }).catch(() => undefined);
      expect(vi.mocked(deleteEventOp).mock.calls.at(-1)![1]).toStrictEqual({ eventId: id, etag: '"x"', scope: 'all' });

      await svc.respond({ eventId: eid(INVITE), etag: '"x"', response: 'declined' }).catch(() => undefined);
      expect(vi.mocked(respondOp).mock.calls.at(-1)![1]).toStrictEqual({ eventId: eid(INVITE), etag: '"x"', response: 'declined' });
      await svc.respond({ eventId: eid(INVITE), etag: '"x"', response: 'declined', recurrenceId: WEEKLY_RID }).catch(() => undefined);
      expect(vi.mocked(respondOp).mock.calls.at(-1)![1]).toStrictEqual({ eventId: eid(INVITE), etag: '"x"', response: 'declined', recurrenceId: WEEKLY_RID });
    } finally {
      restore();
      current = null;
    }
  });

  it('the operations\' environment: the configuration, the clock, the gate view (the memoized policy), the seam, the logger and correlation id', async () => {
    const b = build({ warm: true });
    current = b.tl;
    try {
      const svc = newService(b.deps, b.sctx);
      await svc.listCalendars();
      const env: CalendarOpsEnv = vi.mocked(listCalendarsOp).mock.calls.at(-1)![0];
      expect(Object.isFrozen(env)).toBe(true);
      expect(Object.keys(env).sort()).toEqual(['cfg', 'finalBody', 'gate', 'now', 'trace']);
      expect(env.cfg).toBe(b.deps.cfg);
      expect(env.trace).toEqual({ log: b.sctx.log, cid: CID });
      expect(env.trace.log).toBe(b.sctx.log);
      b.tl.length = 0;
      expect(env.now()).toBe(T0);
      expect(b.tl).toEqual(['N']);
      expect(env.finalBody('SUMMARY:x')).toBe('SUMMARY:x');
      setNewMutator((ics) => `${ics}!`);
      expect(env.finalBody('SUMMARY:x')).toBe('SUMMARY:x!');
      setNewMutator(null);
      expect(vi.mocked(requireBindingPolicy)).not.toHaveBeenCalled();
      const view = env.gate();
      expect(vi.mocked(requireBindingPolicy)).toHaveBeenCalledTimes(1);
      expect(view.selfAddresses).toBe(b.deps.cfg.selfAddresses);
      expect(view.policy).toBe(vi.mocked(requireBindingPolicy).mock.results[0]!.value);
      expect(env.gate().policy).toBe(view.policy);
      expect(vi.mocked(requireBindingPolicy)).toHaveBeenCalledTimes(1);
      await svc.createEvent(CREATE as never);
      expect(vi.mocked(runCalendarCall).mock.calls.at(-1)![2].policy).toBe(view.policy);
    } finally {
      setNewMutator(null);
      current = null;
    }
  });

  it('the facade source keeps none of the old orchestration and reaches CalDAV only through the call entry', () => {
    const src = stripSource(SRC_FILES.get('src/calendar/service.ts')!).noComments;
    for (const gone of ['withHome', 'discoverHome', 'CalDav', 'toCalendarInfos', 'resolveResourcePath', 'parentCollection', 'assertParticipants', 'editEvent',
      'existingParticipantsGate', 'expandInWindow', 'withZones', 'parseIcs', 'putBackup', 'consumeQuota', 'countQuota', 'sameEtagVersion', 'checkCalendarWrite',
      'toInstance', 'toDetail', 'capFor', 'OUTCOME_HINT', 'MAX_INSTANCES']) {
      expect(src, gone).not.toMatch(new RegExp(`(?<![\\w$])${gone}(?![\\w$])`));
    }
    expect(src.match(/runCalendarCall\(deps, sctx, /g)).toHaveLength(7);
    expect(src.match(/new DavClient\(/g)).toHaveLength(1);
  });
});

// =====================================================================================================================
// 8. Second-format ids, through the real tool handlers

/** The calendar tools' handlers over `svc`, exactly as the MCP server registers them (src/mcp/tools/calendar.ts). */
function toolHandlers(svc: CalendarService, b: Built): Map<string, (args: unknown) => Promise<CallToolResult>> {
  const handlers = new Map<string, (args: unknown) => Promise<CallToolResult>>();
  const server = {
    registerTool: (name: string, _meta: unknown, handler: (args: unknown) => Promise<CallToolResult>) => { handlers.set(name, handler); },
  } as unknown as McpServer;
  const t: ToolDeps = { deps: b.deps, scope: testScope({ correlationId: CID }), services: () => ({ calendar: svc }) as unknown as Services, nonce: 'nonce-facade-0001' };
  registerCalendarTools(server, t);
  return handlers;
}
const viaTool = (o: WorldOpts, tool: string, args: (b: Built) => unknown): Promise<Run> =>
  runSide('new', o, (svc, b) => toolHandlers(svc, b).get(tool)!(args(b)));
/** The tool layer's duration field is the only value that may differ between two runs. */
const steady = (tl: readonly string[]): string[] => tl.map((l) => l.replace(/"durMs":\d+/g, '"durMs":0'));
const SECOND_FORMAT = /\b[ke]2\.(?:icloud|m365|gmail)\./;

describe('second-format ids: a read and a write addressed by k2./e2. ids behave exactly as with the first-format id', () => {
  /** Runs a tool with the second-format and with the first-format arguments; everything observable must be equal. */
  async function sameAsFirstFormat(o: WorldOpts, tool: string, second: (b: Built) => unknown, first: (b: Built) => unknown): Promise<Run> {
    const v2 = await viaTool(o, tool, second);
    const v1 = await viaTool(o, tool, first);
    expect(v2.ok && v1.ok).toBe(true);
    expect(steady(v2.tl)).toEqual(steady(v1.tl));
    expect(JSON.stringify(v2.value)).toBe(JSON.stringify(v1.value));
    expect(v2.after).toBe(v1.after);
    for (const text of [...v2.tl, v2.after, JSON.stringify(v2.value)]) expect(text).not.toMatch(SECOND_FORMAT);
    return v2;
  }

  it('calendar_get_event by e2.icloud: the same requests and result, the event and calendar ids in the first format', async () => {
    const r = await sameAsFirstFormat({ warm: true }, 'calendar_get_event', () => ({ eventId: e2(E2) }), () => ({ eventId: eid(E2) }));
    expect(JSON.stringify(r.value)).toContain(eid(E2));
    expect(JSON.stringify(r.value)).toContain(kid(HOME_CAL));
    expect((r.value as CallToolResult).isError).not.toBe(true);
  });

  it('calendar_get_event of an occurrence in the @ calendar, by e2.icloud', async () => {
    await sameAsFirstFormat({ warm: true }, 'calendar_get_event', () => ({ eventId: e2(E3) }), () => ({ eventId: eid(E3) }));
  });

  it('calendar_list_events filtered by k2.icloud calendar ids: the same listing and the same next cursor', async () => {
    const args = (ids: string[]) => () => ({ ...RANGE, calendarIds: ids, limit: 1 });
    const r = await sameAsFirstFormat({ warm: true }, 'calendar_list_events', args([k2(HOME_CAL), kid(WORK_CAL)]), args([kid(HOME_CAL), kid(WORK_CAL)]));
    expect(JSON.stringify(r.value)).toContain('nextCursor');
  });

  it('calendar_update_event by e2.icloud: the backup target, the audit row and the log lines carry the first-format id', async () => {
    const tag = etagOf(E2);
    const args = (id: string) => () => ({ eventId: id, etag: tag, scope: 'all', changes: { summary: 'Renamed' }, idempotencyKey: 'facade-idem-0001' });
    const r = await sameAsFirstFormat({ warm: true }, 'calendar_update_event', args(e2(E2)), args(eid(E2)));
    expect(r.tl.find((l) => l.startsWith('S putBackup '))).toContain(`"target":"${eid(E2)}"`);
    expect(r.tl.some((l) => l.startsWith('S recordAudit ') && l.includes(eid(E2)))).toBe(true);
    expect(r.after).toMatch(/SUMMARY:Renamed/);
  });

  it('calendar_create_event into a k2.icloud calendar, calendar_delete_event and calendar_respond by e2.icloud', async () => {
    await sameAsFirstFormat({ warm: true }, 'calendar_create_event', () => ({ ...CREATE, calendarId: k2(HOME_CAL) }), () => CREATE);
    const del = (id: string) => () => ({ eventId: id, etag: etagOf(WEEKLY), scope: 'this', recurrenceId: WEEKLY_RID });
    await sameAsFirstFormat({ warm: true }, 'calendar_delete_event', del(e2(WEEKLY)), del(eid(WEEKLY)));
    const resp = (id: string) => () => ({ eventId: id, etag: etagOf(INVITE), response: 'accepted' });
    await sameAsFirstFormat({ warm: true }, 'calendar_respond', resp(e2(INVITE)), resp(eid(INVITE)));
  });

  it('a second-format id of another account, a malformed one, or one whose path is not a valid path is refused exactly like a malformed id', async () => {
    const malformed = await viaTool({ warm: true }, 'calendar_get_event', () => ({ eventId: 'e1.!!!!' }));
    const written = await viaTool({ warm: true }, 'calendar_update_event', () => ({ eventId: 'e1.!!!!', etag: '"e1"', scope: 'all', changes: { summary: 'x' } }));
    for (const bad of [`e2.m365.${b64urlEncode(E2)}`, `e2.gmail.${b64urlEncode(E2)}`, `e2.icloud.${b64urlEncode(E2)}=`, `e2.icloud.${b64urlEncode(`${HOME_CAL}x.txt`)}`,
      `e2.icloud.${b64urlEncode(`${HOME_CAL}../x.ics`)}`, `k2.icloud.${b64urlEncode(E2)}`, `e2.icloud.${b64urlEncode(E2.slice(1))}`]) {
      const read = await viaTool({ warm: true }, 'calendar_get_event', () => ({ eventId: bad }));
      expect(steady(read.tl), bad).toEqual(steady(malformed.tl));
      expect(JSON.stringify(read.value), bad).toBe(JSON.stringify(malformed.value));
      expect(quiet(read.tl)).toBe(true);
      const write = await viaTool({ warm: true }, 'calendar_update_event', () => ({ eventId: bad, etag: '"e1"', scope: 'all', changes: { summary: 'x' } }));
      expect(steady(write.tl), bad).toEqual(steady(written.tl));
      expect(JSON.stringify(write.value)).not.toContain(bad);
    }
    expect(JSON.stringify(malformed.value)).toContain('invalid_input');
    expect(JSON.stringify(malformed.value)).toContain('eventId');
  });

  it('nothing under src/ spells a second-format calendar or event id for a client: the one string that begins with k2. is the configuration model\'s', () => {
    const found: string[] = [];
    for (const [file, src] of SRC_FILES) {
      for (const line of stripSource(src).noComments.split('\n')) if (/['"`][ke]2\./.test(line)) found.push(`${file}: ${line.trim()}`);
    }
    // src/config/load.ts k1ToK2Icloud: the synthesized gateway configuration keeps the writable shared calendars in this form
    // (binding settings, never returned by a tool; the calendar call entry binds empty settings). Any other spelling is new.
    expect(found).toEqual(['src/config/load.ts: return id.startsWith(\'k1.\') ? `k2.icloud.${id.slice(3)}` : id;']);
    expect(/['"`][ke]2\./.test("const x = 'e2.icloud.abc';")).toBe(true);
  });

  it('the service itself accepts first-format ids only: a second-format id reaching it is an invalid id, refused where the old service refused it', async () => {
    await compare({ warm: true }, (svc) => svc.getEvent(e2(E2)));
    const { neu } = await compare({ warm: true }, (svc) => svc.updateEvent({ eventId: e2(E2), etag: etagOf(E2), scope: 'all', changes: { summary: 'x' } }));
    expect(errorOf(neu.error)).toMatchObject({ code: 'invalid_input', detail: JSON.stringify({ field: 'eventId' }) });
    expect(decodePathId('e1', eid(E2))).toBe(E2);
  });
});


