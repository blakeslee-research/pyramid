// The calendar call entry (src/gateway/calendar-call.ts runCalendarCall, its call context and its test seam), and the
// generalization of the shared checked connector it uses (src/gateway/call-context.ts checkedMailConnector: the error
// vocabulary and the capability vocabulary of the category being checked).
//
// Every call runs over the REAL egress (src/core/egress.ts, the host pin included) and the scripted CalDAV server
// (test/fakes/fake-dav.ts) as its fetch, the REAL DAV client built exactly as the old calendar service builds its own,
// the REAL connector handles, route checker, call state and inspector, the REAL `icloud-calendar` connector (or a stub
// built with the real kit over the real declaration, installed through the entry's gated test seam), and FakeState.
// The operations are small ones written here. "The old service" is the frozen copy of the calendar service as it was
// before it became a facade (test/oracle/calendar-service-head.ts): the quota and backup branches, and three whole
// flows, are compared with it on identical worlds: the same storage calls with the same arguments, the same log lines
// field for field, the same errors, the same requests.
import { afterEach, describe, expect, it } from 'vitest';
import { CALENDAR_CAPABILITIES, CALENDAR_CONNECTOR_ERRORS, CalendarConnectorErrorDto, type CalendarConnector } from '../../../src/categories/calendar/dto';
import { CALENDAR_CONNECTOR_METHODS } from '../../../src/categories/calendar/module';
import { MAIL_CONNECTOR_METHODS } from '../../../src/categories/mail/module';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { getGatewayConfigFor } from '../../../src/config/load';
import { caldavConnector } from '../../../src/connectors/caldav/index';
import { caldav } from '../../../src/connectors/caldav/manifest';
import { icloudCalendarConnector } from '../../../src/connectors/icloud-calendar/index';
import { icloudCalendar } from '../../../src/connectors/icloud-calendar/manifest';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { encodePathId } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import { createLogger } from '../../../src/core/log';
import { secretFingerprint } from '../../../src/core/secrets';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import {
  __setCalendarConnectorsForTest, CALENDAR_CONNECTORS, type CalendarCallSpec, type CalendarOperation, runCalendarCall,
} from '../../../src/gateway/calendar-call';
import { checkedMailConnector, type CheckedMailConnectorInput } from '../../../src/gateway/call-context';
import type { AnyConnectorManifest, ConnectorHandles, ConnectorManifestDecl } from '../../../src/gateway/contract';
import { defineConnector, defineConnectorDecl } from '../../../src/gateway/kit';
import { CATEGORIES, CONNECTORS } from '../../../src/gateway/registry';
import { bindSettings, compileManifest } from '../../../src/gateway/routes';
import { createWriteGate } from '../../../src/gateway/session-scope';
import { DavClient } from '../../../src/protocols/dav/client';
import { APPLE_INVITATION, PLAIN } from '../../fixtures/ical/events';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { createCalendarService as frozenCalendarService } from '../../oracle/calendar-service-head';

// =====================================================================================================================
// The world

const CID = 'cid-test-0001';
const HOME = '/123/calendars/';
const CAL = `${HOME}home/`;
const EVENT = `${CAL}EV-1.ics`;
const EVENT_ID = encodePathId('e1', EVENT);
const CAL_ID = encodePathId('k1', CAL);
const WHEN = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };

interface World extends TestDeps {
  readonly dav: FakeDav;
  /** The DAV client, built exactly as the old service builds its per-instance client. */
  readonly client: DavClient;
  /** The stored entity tag of EVENT. */
  readonly etag: string;
}

interface WorldOptions {
  readonly env?: Partial<Env>;
  readonly state?: FakeState;
  readonly ics?: string;
  readonly budgetMs?: number;
  /** Prepares the server before the client exists. */
  readonly server?: (dav: FakeDav) => void;
}

/** The iCloud layout (principal, home, one event calendar `home` holding EVENT) behind the real egress. */
function world(o: WorldOptions = {}): World {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.addCalendar(CAL, { displayname: 'Home', order: 1 });
  const etag = dav.putResource(EVENT, o.ics ?? PLAIN);
  o.server?.(dav);
  const t = createTestDeps({
    dav, ...(o.env !== undefined ? { env: o.env } : {}), ...(o.state !== undefined ? { state: o.state } : {}),
    ...(o.budgetMs !== undefined ? { budgetMs: o.budgetMs } : {}),
  });
  const client = new DavClient({
    egress: t.deps.egress, service: 'caldav',
    circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.deps.env, 'APPLE_APP_PASSWORD')), log: t.sctx.log, sctx: t.sctx,
  });
  return { ...t, dav, client, etag };
}

const READ_TOOLS = ['calendar_list_calendars', 'calendar_list_events', 'calendar_get_event'] as const;
const WRITE_TOOLS = ['calendar_create_event', 'calendar_update_event', 'calendar_delete_event', 'calendar_respond'] as const;

/** A read call's spec. */
function readSpec(w: World, tool: (typeof READ_TOOLS)[number] = 'calendar_get_event'): CalendarCallSpec {
  return { tool, kind: 'read', dav: w.client };
}

/** A write call's spec: the policy the facade resolves (its writePolicy()), the client's e1 id as the backup target. */
function writeSpec(w: World, tool: (typeof WRITE_TOOLS)[number] = 'calendar_update_event', backupTarget: string = EVENT_ID): CalendarCallSpec {
  return { tool, kind: 'write', policy: requireBindingPolicy(w.deps, 'calendar'), dav: w.client, backupTarget };
}

/** What `p` rejected with (the test fails if it resolves). */
async function failure(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error('expected a rejection');
}

/** The parsed log lines (optionally of one event). */
function lines(w: TestDeps, event?: string): Record<string, string | number>[] {
  return w.records().filter((r) => event === undefined || r.event === event);
}

/** The storage calls of the given methods, in order (method and cloned arguments). */
function callsOf(w: TestDeps, ...methods: string[]): { method: string; args: unknown[] }[] {
  return w.state.calls.filter((c) => methods.includes(c.method)).map((c) => ({ method: c.method, args: c.args }));
}

/** An error as the client would compare it: its class, code, detail (with key order) and message. */
function shapeOf(e: unknown): unknown {
  if (e instanceof BridgeError) return { cls: 'BridgeError', code: e.code, detail: JSON.stringify(e.detail), message: e.message };
  if (e instanceof Error) return { cls: e.constructor.name, message: e.message };
  return { thrown: typeof e };
}

/** The wire requests the server received: method, URL, the DAV headers and the body. */
function wire(w: World): string[] {
  return w.dav.requests.map((r) => JSON.stringify([r.method, r.url.href, r.headers.get('depth'), r.headers.get('content-type'), r.headers.get('if-match'),
    r.headers.get('if-none-match'), r.body]));
}

/** A FakeState whose `hidden` method does not exist (a Durable Object of another deploy); every other member is the
 *  fake's own, bound to it. */
function stateWithout(hidden: string): FakeState {
  const fake = new FakeState();
  return new Proxy(fake, {
    get: (t, p) => {
      if (p === hidden) return undefined;
      const v: unknown = Reflect.get(t, p, t);
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(t) : v;
    },
  });
}

/** A FakeState whose `method` is `impl` over the fake (which records the call itself, or delegates to the fake's own
 *  method, which records it); every other member is the fake's own, bound to it. */
function stateWith(method: 'consumeQuota' | 'putBackup', impl: (fake: FakeState, ...args: unknown[]) => Promise<unknown>): FakeState {
  const fake = new FakeState();
  return new Proxy(fake, {
    get: (t, p) => {
      if (p === method) return (...args: unknown[]): Promise<unknown> => impl(t, ...args);
      const v: unknown = Reflect.get(t, p, t);
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(t) : v;
    },
  });
}

/** A manifest over the real `icloud-calendar` declaration whose connector is the real one with `over` replacing some
 *  methods (created over the same handles); `seen` receives the handles. */
function stubManifest(over: (h: ConnectorHandles<unknown>, real: CalendarConnector) => Partial<CalendarConnector>,
  seen?: (h: ConnectorHandles<unknown>) => void): AnyConnectorManifest {
  return defineConnector(icloudCalendar, {
    capabilities: async () => [...icloudCalendar.baseCapabilities],
    create: (h) => {
      seen?.(h);
      const real = icloudCalendarConnector.create(h as never) as CalendarConnector;
      return { ...real, ...over(h, real) } as CalendarConnector;
    },
  }) as unknown as AnyConnectorManifest;
}

function useManifest(m: unknown): void {
  __setCalendarConnectorsForTest({ 'icloud-calendar': m as AnyConnectorManifest });
}

afterEach(() => {
  __setCalendarConnectorsForTest(null);
});

/** The steps of a write that starts from the event: its collection, the probe, the snapshot GET, the text read. */
async function readEvent(ctx: Parameters<CalendarOperation<unknown>>[0], conn: Parameters<CalendarOperation<unknown>>[1]): Promise<{ etag: string; text: string }> {
  const calendar = await conn.containerOf(EVENT);
  await conn.probeCalendar(calendar);
  await conn.snapshot(EVENT);
  const snap = ctx.snapshotOf();
  const text = ctx.snapshotText();
  if (snap === null || snap.etag === null || text === null) throw new Error('no snapshot');
  return { etag: snap.etag, text };
}

// =====================================================================================================================
// The spec and the wiring

describe('the spec and the wiring are refused before any I/O', () => {
  function operation(): { readonly fn: CalendarOperation<string>; ran(): boolean } {
    let ran = false;
    return { fn: async () => { ran = true; return 'ran'; }, ran: () => ran };
  }
  function nothingHappened(w: World): void {
    expect(w.dav.requests).toEqual([]);
    expect(w.egressCalls).toEqual([]);
    expect(w.state.calls).toEqual([]);
  }

  it('a malformed spec is the bare internal error with no log line: an unknown tool, a tool with the other kind, no kind, no client, a client without send, a non-string backup target, no operation, an accessor (never run)', async () => {
    const w = world();
    const o = operation();
    let getterRan = false;
    const accessor = Object.defineProperty({ kind: 'read', dav: w.client }, 'tool', {
      get: () => { getterRan = true; return 'calendar_get_event'; }, enumerable: true,
    });
    const cases: [string, unknown, unknown][] = [
      ['an unknown tool', { tool: 'mail_get', kind: 'read', dav: w.client }, o.fn],
      ['a read tool as a write', { ...writeSpec(w), tool: 'calendar_list_events' }, o.fn],
      ['a write tool as a read', { tool: 'calendar_update_event', kind: 'read', dav: w.client }, o.fn],
      ['no kind', { tool: 'calendar_get_event', dav: w.client }, o.fn],
      ['no client', { tool: 'calendar_get_event', kind: 'read' }, o.fn],
      ['a client without send', { tool: 'calendar_get_event', kind: 'read', dav: {} }, o.fn],
      ['a backup target that is not a string', { ...writeSpec(w), backupTarget: 7 }, o.fn],
      ['no operation', readSpec(w), 'not a function'],
      ['no spec', null, o.fn],
      ['the tool behind an accessor', accessor, o.fn],
    ];
    for (const [label, spec, fn] of cases) {
      const e = await failure(runCalendarCall(w.deps, w.sctx, spec as CalendarCallSpec, fn as CalendarOperation<string>));
      expect(shapeOf(e), label).toEqual(shapeOf(new BridgeError('internal')));
    }
    expect(o.ran()).toBe(false);
    expect(getterRan).toBe(false);
    expect(w.logs).toEqual([]);
    nothingHappened(w);
  });

  it('a write call without a policy is internal{policy_unavailable}: the operation never runs; nothing is sent, stored or logged', async () => {
    const w = world();
    for (const tool of WRITE_TOOLS) {
      const o = operation();
      const { policy: _policy, ...noPolicy } = writeSpec(w, tool);
      expect(shapeOf(await failure(runCalendarCall(w.deps, w.sctx, noPolicy, o.fn))), tool).toEqual(shapeOf(new BridgeError('internal', { reason: 'policy_unavailable' })));
      expect(shapeOf(await failure(runCalendarCall(w.deps, w.sctx, { ...noPolicy, policy: null as never }, o.fn))), tool)
        .toEqual(shapeOf(new BridgeError('internal', { reason: 'policy_unavailable' })));
      expect(o.ran(), tool).toBe(false);
    }
    // A read call needs none and never reads one.
    for (const tool of READ_TOOLS) expect(await runCalendarCall(w.deps, w.sctx, readSpec(w, tool), async () => tool)).toBe(tool);
    expect(w.logs).toEqual([]);
    nothingHappened(w);
  });

  it('the account table maps the legacy account to icloud-calendar, as the synthesized gateway model binds it', () => {
    expect(Object.keys(CALENDAR_CONNECTORS)).toEqual([LEGACY_ACCOUNT]);
    expect(CALENDAR_CONNECTORS.icloud).toBe('icloud-calendar');
    expect(Object.isFrozen(CALENDAR_CONNECTORS)).toBe(true);
    const w = world();
    expect(getGatewayConfigFor(w.env, w.cfg).accounts.find((a) => a.id === LEGACY_ACCOUNT)?.services.calendar?.connector).toBe('icloud-calendar');
    // The registry holds both calendar connectors; only icloud-calendar is ever wired.
    expect(CONNECTORS['icloud-calendar']).toBe(icloudCalendarConnector);
    expect(CONNECTORS.caldav).toBe(caldavConnector);
    expect(CATEGORIES.calendar.connectorMethods).toBe(CALENDAR_CONNECTOR_METHODS);
  });

  it('each wiring failure writes ONE internal_error line with its closed reason and answers the bare internal error; the operation never runs, nothing is sent or stored', async () => {
    const hostname = world().cfg.hostname;
    /** The code the wiring must report for a declaration the checker cannot serve: compile's first problem, else the
     *  binding's (to the empty settings). */
    const compileProblem = (d: ConnectorManifestDecl): string => {
      const c = compileManifest(d, hostname);
      if (!c.ok) return c.problems[0]?.code ?? 'declaration_malformed';
      const b = bindSettings(c.manifest, {});
      return b.ok ? 'serves' : b.problems[0]?.code ?? 'checker_unknown';
    };
    const parts = { capabilities: async () => [], create: (h: ConnectorHandles<unknown>) => icloudCalendarConnector.create(h as never) };
    const notCompiling = defineConnectorDecl({ ...icloudCalendar, limits: { ...icloudCalendar.limits, concurrency: 0 } } as never) as ConnectorManifestDecl;
    const notBinding = defineConnectorDecl({ ...caldav, id: 'icloud-calendar' } as never) as ConnectorManifestDecl;
    const cases: [string, unknown, string, string | undefined][] = [
      ['no entry', undefined, 'connector_unavailable', undefined],
      ['a null entry', null, 'connector_unavailable', undefined],
      ['an entry that is not an object', 'icloud-calendar', 'connector_unavailable', undefined],
      ['create is not a function', { ...parts, decl: icloudCalendar, create: 'x' }, 'connector_malformed', undefined],
      ['no capabilities function', { decl: icloudCalendar, create: parts.create }, 'connector_malformed', undefined],
      ['the declaration behind an accessor', Object.defineProperty({ ...parts }, 'decl', { get: () => icloudCalendar, enumerable: true }), 'connector_malformed', undefined],
      ["another connector's manifest (the generic caldav)", caldavConnector, 'connector_mismatch', undefined],
      ['a mail declaration under the id', { ...parts, decl: defineConnectorDecl({ ...icloudMail, id: 'icloud-calendar' } as never) }, 'connector_mismatch', undefined],
      ['a declaration that does not compile', { ...parts, decl: notCompiling }, 'checker_unavailable', compileProblem(notCompiling)],
      ['a declaration that does not bind to the empty settings', { ...parts, decl: notBinding }, 'checker_unavailable', compileProblem(notBinding)],
      ['a base capability outside the calendar vocabulary', { ...parts, decl: defineConnectorDecl({ ...icloudCalendar, baseCapabilities: ['cal.respond', 'mail.draft'] } as never) },
        'capabilities_invalid', undefined],
    ];
    for (const [label, manifest, reason, code] of cases) {
      const w = world();
      useManifest(manifest);
      let ran = false;
      const e = await failure(runCalendarCall(w.deps, w.sctx, readSpec(w), async () => { ran = true; return 'ran'; }));
      expect(shapeOf(e), label).toEqual(shapeOf(new BridgeError('internal')));
      expect(ran, label).toBe(false);
      expect(lines(w), label).toEqual([{
        level: 'error', event: 'internal_error', cid: CID, tool: 'calendar_get_event', ...(code !== undefined ? { code } : {}), reason, connector: 'icloud-calendar',
      }]);
      expect(code, label).not.toBe('serves');
      nothingHappened(w);
    }
  });

  it('a connector whose create throws: the bare internal error and one connector_error line naming only closed tokens; nothing sent or stored; the handles are ended', async () => {
    let handles: ConnectorHandles<unknown> | null = null;
    for (const [thrown, errName] of [[new Error('zq-create-canary'), 'error'], [new BridgeError('not_found', { reason: 'zq_canary' }), 'bridge_error'], ['zq-canary', 'other']] as const) {
      const w = world();
      useManifest(defineConnector(icloudCalendar, {
        capabilities: async () => [],
        create: (h) => { handles = h; throw thrown; },
      }));
      let ran = false;
      const e = await failure(runCalendarCall(w.deps, w.sctx, readSpec(w), async () => { ran = true; return 'ran'; }));
      expect(shapeOf(e)).toEqual(shapeOf(new BridgeError('internal')));
      expect(ran).toBe(false);
      expect(lines(w)).toEqual([{ level: 'error', event: 'internal_error', cid: CID, method: 'create', tool: 'calendar_get_event', reason: 'connector_error', errName, connector: 'icloud-calendar' }]);
      expect(w.logs.join('\n')).not.toContain('canary');
      nothingHappened(w);
      expect(handles).not.toBeNull();
      expect((handles as unknown as ConnectorHandles<unknown>).signal.aborted).toBe(true);
    }
  });
});

// =====================================================================================================================
// End to end

/** A Depth-1 home listing whose first response has no href (the parser skips it) and whose second is the calendar. */
const LISTING_WITH_A_SKIPPED_ENTRY = '<?xml version="1.0" encoding="UTF-8"?>\n<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
  + '<d:response><d:href></d:href><d:propstat><d:prop><d:displayname>No href</d:displayname></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>'
  + `<d:response><d:href>${CAL}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Home</d:displayname>`
  + '<c:supported-calendar-component-set><c:comp name="VEVENT"/></c:supported-calendar-component-set></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>'
  + '</d:response></d:multistatus>';

describe('end to end over the real handles and the real icloud-calendar connector', () => {
  it("a read: the event's collection, the probe and the snapshot GET make exactly the old getEvent's requests, storage calls and log lines; the snapshot and its exact text are recorded", async () => {
    const old = world();
    const detail = await frozenCalendarService(old.deps, old.sctx).getEvent(EVENT_ID);
    const w = world();
    const got = await runCalendarCall(w.deps, w.sctx, readSpec(w, 'calendar_get_event'), async (ctx, conn) => {
      const calendar = await conn.containerOf(EVENT);
      const entry = await conn.probeCalendar(calendar);
      await conn.snapshot(EVENT);
      return { calendar, entry, snap: ctx.snapshotOf(), text: ctx.snapshotText() };
    });
    expect(old.dav.requests.map((r) => `${r.method} ${r.host}${r.path}`)).toEqual([
      'PROPFIND caldav.icloud.com/', 'PROPFIND caldav.icloud.com/123/principal/', `PROPFIND p42-caldav.icloud.com${CAL}`, `GET p42-caldav.icloud.com${EVENT}`,
    ]);
    expect(old.state.calls.map((c) => c.method)).toEqual(['cacheGet', 'checkCircuitFor', 'noteAuthFor', 'cachePut']);
    expect(wire(w)).toEqual(wire(old));
    expect(JSON.stringify(w.state.calls)).toBe(JSON.stringify(old.state.calls));
    expect(w.logs).toEqual(old.logs);
    expect(got.calendar).toBe(CAL);
    expect(got.entry).toMatchObject({ local: CAL, name: 'Home' });
    expect(got.snap).toMatchObject({ route: 'event-get', item: 'EV-1.ics', owner: 'home', host: 'p42-caldav.icloud.com', collection: '/123/calendars/home', path: EVENT, status: 200, etag: w.etag });
    expect(got.text).toBe(PLAIN);
    expect(detail.etag).toBe(w.etag);
  });

  it("a listing whose answer skips an entry: today's href_skipped line (no call id, no connector), and exactly the old listCalendars' requests, storage calls and log lines", async () => {
    const skipping = (dav: FakeDav): void => dav.fixture('PROPFIND', HOME, LISTING_WITH_A_SKIPPED_ENTRY, { depth: '1' });
    const old = world({ server: skipping });
    await frozenCalendarService(old.deps, old.sctx).listCalendars();
    const w = world({ server: skipping });
    const entries = await runCalendarCall(w.deps, w.sctx, readSpec(w, 'calendar_list_calendars'), async (_ctx, conn) => conn.listCalendars());
    expect(entries.map((e) => e.local)).toEqual([CAL]);
    expect(old.dav.requests.map((r) => `${r.method} ${r.path} ${r.depth ?? ''}`)).toEqual(['PROPFIND / 0', 'PROPFIND /123/principal/ 0', `PROPFIND ${HOME} 1`]);
    expect(old.state.calls.map((c) => c.method)).toEqual(['cacheGet', 'cacheGet', 'checkCircuitFor', 'noteAuthFor', 'cachePut']);
    expect(wire(w)).toEqual(wire(old));
    expect(JSON.stringify(w.state.calls)).toBe(JSON.stringify(old.state.calls));
    expect(w.logs).toEqual(old.logs);
    expect(w.logs).toEqual([JSON.stringify({ level: 'warn', event: 'upstream', reason: 'href_skipped', count: 1 })]);
  });

  it('a read call writes nothing: the charge, the decision and the backup of its context and the write methods of its connector are refused (internal{read_session}) before anything is sent or stored', async () => {
    const w = world();
    const got = await runCalendarCall(w.deps, w.sctx, readSpec(w), async (ctx, conn) => {
      const { etag } = await readEvent(ctx, conn);
      const stored = w.state.calls.length;
      const sent = w.dav.requests.length;
      const refusals = [
        await failure(ctx.quota('calendar-writes')),
        await failure(ctx.backup('update')),
        await failure((async () => { ctx.outbound({ kind: 'attendee', mode: 'write', allowed: [], notify: false }); })()),
        await failure(conn.putEvent!(EVENT, PLAIN, etag)),
        await failure(conn.deleteEvent!(EVENT, etag)),
        await failure(conn.createEvent!(CAL, 'A0A0A0A0-0000-4000-8000-000000000000', PLAIN)),
      ];
      return { refusals: refusals.map(shapeOf), stored: w.state.calls.length - stored, sent: w.dav.requests.length - sent };
    });
    for (const r of got.refusals) expect(r).toEqual(shapeOf(new BridgeError('internal', { reason: 'read_session' })));
    expect(got.stored).toBe(0);
    expect(got.sent).toBe(0);
    expect(w.logs).toEqual([]);
  });

  it("a write: the snapshot, the decision, the charge, the backup and the overwrite; the owner's own addresses reach the inspector, so a response changing only the owner's status is sent", async () => {
    const w = world({ ics: APPLE_INVITATION });
    const accepted = APPLE_INVITATION.replace('PARTSTAT=NEEDS-ACTION', 'PARTSTAT=ACCEPTED');
    expect(accepted).not.toBe(APPLE_INVITATION);
    const got = await runCalendarCall(w.deps, w.sctx, writeSpec(w, 'calendar_respond'), async (ctx, conn) => {
      const { etag, text } = await readEvent(ctx, conn);
      ctx.outbound({ kind: 'attendee', mode: 'respond', allowed: ['friend@example.org', 'owner@me.com'], notify: true });
      await ctx.quota('calendar-writes');
      const backupId = await ctx.backup('update');
      const put = await conn.putEvent!(EVENT, accepted, etag);
      return { text, backupId, put };
    });
    expect(got.text).toBe(APPLE_INVITATION);
    expect(got.backupId).toBe(1);
    expect(w.dav.getResource(EVENT)?.body).toBe(accepted);
    expect(got.put.etag).toBe(w.dav.getResource(EVENT)?.etag);
    expect(w.dav.requestsFor('PUT').map((r) => r.headers.get('if-match'))).toEqual([w.etag]);
    // Today's backup row (key order included) and today's charge.
    expect(callsOf(w, 'putBackup').map((c) => JSON.stringify(c.args))).toEqual([JSON.stringify([{ cid: CID, kind: 'event', target: EVENT_ID, op: 'update', body: APPLE_INVITATION }])]);
    expect(callsOf(w, 'countQuota', 'consumeQuota')).toEqual([{ method: 'countQuota', args: ['calendar-writes', 1] }]);
    expect(w.state.backups.map((b) => b.body)).toEqual([APPLE_INVITATION]);
    expect(lines(w)).toEqual([]);
  });

  it("a whole-event delete makes exactly the old deleteEvent's requests, storage calls (both charges, today's backup argument object) and log lines, but for its gate line, which the operation writes", async () => {
    const old = world();
    await frozenCalendarService(old.deps, old.sctx).deleteEvent({ eventId: EVENT_ID, etag: old.etag, scope: 'all' });
    const w = world();
    const id = await runCalendarCall(w.deps, w.sctx, writeSpec(w, 'calendar_delete_event'), async (ctx, conn) => {
      const { etag } = await readEvent(ctx, conn);
      ctx.outbound({ kind: 'attendee', mode: 'write', allowed: [], notify: false });
      await ctx.quota('deletes');
      await ctx.quota('calendar-writes');
      const backupId = await ctx.backup('delete');
      await conn.deleteEvent!(EVENT, etag);
      return backupId;
    });
    expect(id).toBe(1);
    expect(w.dav.getResource(EVENT)).toBeUndefined();
    expect(old.dav.getResource(EVENT)).toBeUndefined();
    expect(old.dav.requests.map((r) => `${r.method} ${r.path}`)).toEqual(['PROPFIND /', 'PROPFIND /123/principal/', `PROPFIND ${CAL}`, `GET ${EVENT}`, `DELETE ${EVENT}`]);
    expect(old.state.calls.map((c) => c.method)).toEqual(['cacheGet', 'checkCircuitFor', 'noteAuthFor', 'cachePut', 'countQuota', 'countQuota', 'putBackup']);
    expect(wire(w)).toEqual(wire(old));
    expect(JSON.stringify(w.state.calls)).toBe(JSON.stringify(old.state.calls));
    expect(w.logs).toEqual(old.logs.filter((l) => !l.includes('"event":"gate"')));
    expect(old.logs.filter((l) => l.includes('"event":"gate"'))).toHaveLength(1);
  });
});

// =====================================================================================================================
// The charge

type Prep = (s: FakeState) => void | Promise<void>;

/** A FakeState (or a stand-in made by `make`) prepared by `prep`, its recorded calls then cleared. */
async function preparedState(make: (() => FakeState) | undefined, prep: Prep | undefined): Promise<FakeState> {
  const s = (make ?? (() => new FakeState()))();
  if (prep !== undefined) await prep(s);
  s.calls.length = 0;
  return s;
}

interface Case {
  readonly label: string;
  readonly env?: Partial<Env>;
  readonly make?: () => FakeState;
  readonly prep?: Prep;
  readonly ics?: string;
}

/** The outcome of one side: the error (null when none) and the world. */
interface Side { readonly err: unknown; readonly w: World }

async function sideOf(c: Case, run: (w: World) => Promise<unknown>): Promise<Side> {
  const w = world({ ...(c.env !== undefined ? { env: c.env } : {}), ...(c.ics !== undefined ? { ics: c.ics } : {}), state: await preparedState(c.make, c.prep) });
  try {
    await run(w);
    return { err: null, w };
  } catch (e) {
    return { err: e, w };
  }
}

/** The two sides of a charge: the frozen service's write (whose charges are the old consume()) and the entry's. */
function expectSameCharges(label: string, old: Side, now: Side, oldWrites: number): void {
  expect(callsOf(now.w, 'countQuota', 'consumeQuota'), label).toEqual(callsOf(old.w, 'countQuota', 'consumeQuota'));
  expect(lines(now.w, 'quota'), label).toEqual(lines(old.w, 'quota'));
  expect(shapeOf(now.err), label).toEqual(shapeOf(old.err));
  // The entry itself wrote no other line; where the old service's charges passed it went on to write.
  expect(lines(now.w).filter((l) => l.event !== 'quota'), label).toEqual([]);
  expect(oldWrites, label).toBe(old.err === null ? 1 : 0);
}

/** Thrown values a failing countQuota may produce, each with the old line's errName (constructor name of an Error, else
 *  typeof: never a name a plain object or an impostor chose). */
class QuotaStoreError extends Error {}
const COUNT_FAILURES: readonly (readonly [string, () => unknown])[] = [
  ['an Error', () => new Error('zq')],
  ['a TypeError', () => new TypeError('zq')],
  ['a BridgeError', () => new BridgeError('internal', { reason: 'state_unavailable' })],
  ['an Error subclass', () => new QuotaStoreError('zq')],
  ['a string', () => 'zq'],
  ['a number', () => 42],
  ['null', () => null],
  ['undefined', () => undefined],
  ['a plain object', () => ({ code: 'internal' })],
  ['an object naming a constructor that is not an Error', () => ({ constructor: function Impostor(): void { /* never run */ } })],
  ['an object without a prototype', () => Object.create(null) as unknown],
];

describe("ctx.quota is the old service's consume(), branch by branch, beside the frozen service", () => {
  /** The old createEvent (one charge, calendar-writes) and the entry's ctx.quota('calendar-writes'), on identical worlds. */
  async function compareCreate(c: Case): Promise<{ old: Side; now: Side }> {
    const old = await sideOf(c, (w) => frozenCalendarService(w.deps, w.sctx).createEvent({ calendarId: CAL_ID, summary: 'Lunch', ...WHEN }));
    const now = await sideOf(c, (w) => runCalendarCall(w.deps, w.sctx, writeSpec(w, 'calendar_create_event'), async (ctx) => { await ctx.quota('calendar-writes'); return null; }));
    expectSameCharges(c.label, old, now, old.w.dav.requestsFor('PUT').length);
    return { old, now };
  }
  /** The old whole-event delete (two charges: deletes, then calendar-writes) and the entry's two charges. */
  async function compareDelete(c: Case): Promise<{ old: Side; now: Side }> {
    const old = await sideOf(c, (w) => frozenCalendarService(w.deps, w.sctx).deleteEvent({ eventId: EVENT_ID, etag: w.etag, scope: 'all' }));
    const now = await sideOf(c, (w) => runCalendarCall(w.deps, w.sctx, writeSpec(w, 'calendar_delete_event'), async (ctx) => {
      await ctx.quota('deletes');
      await ctx.quota('calendar-writes');
      return null;
    }));
    expectSameCharges(c.label, old, now, old.w.dav.requestsFor('DELETE').length);
    return { old, now };
  }

  it('no cap: the count succeeds (countQuota(key, 1) on the state itself, no line)', async () => {
    const { now } = await compareCreate({ label: 'counted' });
    expect(callsOf(now.w, 'countQuota', 'consumeQuota')).toEqual([{ method: 'countQuota', args: ['calendar-writes', 1] }]);
    expect(now.w.state.quotaUsed('calendar-writes', 'utc-day')).toBe(1);
  });

  it('no cap: a count that fails with any kind of value is only logged (the old warn line, its errName), and the call goes on', async () => {
    for (const [label, value] of COUNT_FAILURES) {
      const { now } = await compareCreate({ label, prep: (s) => s.failNext('countQuota', 1, value as () => Error) });
      expect(now.err, label).toBeNull();
      expect(lines(now.w, 'quota'), label).toHaveLength(1);
    }
    const { now } = await compareCreate({ label: 'a state without countQuota', make: () => stateWithout('countQuota') });
    expect(lines(now.w, 'quota')).toEqual([{ level: 'warn', event: 'quota', cid: CID, decision: 'count_failed', reason: 'calendar-writes', errName: 'TypeError' }]);
    // The errName is the old expression's, not the mail context's: a plain object is `object`, not `Object`.
    const plain = await compareCreate({ label: 'plain object', prep: (s) => s.failNext('countQuota', 1, (() => ({})) as () => Error) });
    expect(lines(plain.now.w, 'quota')[0]?.errName).toBe('object');
  });

  it('a cap: allowed (consumeQuota(key, 1, cap, utc-day) on the state itself, no line)', async () => {
    const { now } = await compareCreate({ label: 'allowed', env: { LIMIT_CALENDAR_WRITES_PER_DAY: '5' } });
    expect(callsOf(now.w, 'countQuota', 'consumeQuota')).toEqual([{ method: 'consumeQuota', args: ['calendar-writes', 1, 5, 'utc-day'] }]);
    expect(now.err).toBeNull();
  });

  it('a cap: refused (the old warn line with the count, then daily_cap_reached{limit}); a cap of 0 refuses the first', async () => {
    const reached = await compareCreate({
      label: 'reached', env: { LIMIT_CALENDAR_WRITES_PER_DAY: '1' }, prep: async (s) => { await s.consumeQuota('calendar-writes', 1, 1, 'utc-day'); },
    });
    expect(shapeOf(reached.now.err)).toEqual(shapeOf(new BridgeError('daily_cap_reached', { limit: 1 })));
    expect(lines(reached.now.w, 'quota')).toEqual([{ level: 'warn', event: 'quota', cid: CID, reason: 'calendar-writes', count: 1 }]);
    const zero = await compareCreate({ label: 'zero', env: { LIMIT_CALENDAR_WRITES_PER_DAY: '0' } });
    expect(shapeOf(zero.now.err)).toEqual(shapeOf(new BridgeError('daily_cap_reached', { limit: 0 })));
  });

  it('a cap: a typed error of consumeQuota passes as the very object it threw, with no line', async () => {
    const thrown: unknown[] = [];
    const typed = (): Error => {
      const e = new BridgeError('internal', { reason: 'state_method_missing' });
      thrown.push(e);
      return e;
    };
    const { old, now } = await compareCreate({ label: 'typed', env: { LIMIT_CALENDAR_WRITES_PER_DAY: '5' }, prep: (s) => s.failNext('consumeQuota', 1, typed) });
    expect(thrown).toHaveLength(2);
    expect(old.err).toBe(thrown[0]);
    expect(now.err).toBe(thrown[1]);
    expect(lines(now.w, 'quota')).toEqual([]);
  });

  it('a cap: anything else a consumeQuota throws, and a state without consumeQuota, is the bare internal error with no line', async () => {
    for (const [label, c] of [
      ['an Error', { prep: (s: FakeState) => s.failNext('consumeQuota', 1, () => new Error('zq')) }],
      ['a string', { prep: (s: FakeState) => s.failNext('consumeQuota', 1, (() => 'zq') as unknown as () => Error) }],
      ['a state without consumeQuota', { make: () => stateWithout('consumeQuota') }],
    ] as const) {
      const { now } = await compareCreate({ label, env: { LIMIT_CALENDAR_WRITES_PER_DAY: '5' }, ...c });
      expect(shapeOf(now.err), label).toEqual(shapeOf(new BridgeError('internal')));
      expect(lines(now.w, 'quota'), label).toEqual([]);
    }
  });

  it('a cap: an answer that is not a quota result fails exactly as the old code failed on it', async () => {
    const { now } = await compareCreate({
      label: 'null answer', env: { LIMIT_CALENDAR_WRITES_PER_DAY: '5' },
      make: () => stateWith('consumeQuota', async (fake, ...args) => { fake.calls.push({ method: 'consumeQuota', args }); return null; }),
    });
    expect(now.err).toBeInstanceOf(TypeError);
  });

  it('a whole-event delete charges twice, deletes then calendar-writes, each with its own cap, as the old service did', async () => {
    const both = await compareDelete({ label: 'two counts' });
    expect(callsOf(both.now.w, 'countQuota', 'consumeQuota')).toEqual([
      { method: 'countQuota', args: ['deletes', 1] }, { method: 'countQuota', args: ['calendar-writes', 1] },
    ]);
    const first = await compareDelete({
      label: 'deletes reached', env: { LIMIT_DELETES_PER_DAY: '1' }, prep: async (s) => { await s.consumeQuota('deletes', 1, 1, 'utc-day'); },
    });
    expect(callsOf(first.now.w, 'countQuota', 'consumeQuota')).toEqual([{ method: 'consumeQuota', args: ['deletes', 1, 1, 'utc-day'] }]);
    await compareDelete({
      label: 'calendar-writes reached', env: { LIMIT_DELETES_PER_DAY: '5', LIMIT_CALENDAR_WRITES_PER_DAY: '1' },
      prep: async (s) => { await s.consumeQuota('calendar-writes', 1, 1, 'utc-day'); },
    });
    await compareDelete({ label: 'deletes count fails', prep: (s) => s.failNext('countQuota', 1, () => new Error('zq')) });
  });
});

// =====================================================================================================================
// The backup

/** PLAIN with a description long enough to put the event over the backup limit. */
const OVER_THE_BACKUP_LIMIT = PLAIN.replace('SUMMARY:Gym', `SUMMARY:Gym\r\nDESCRIPTION:${'x'.repeat(LIMITS.maxBackupChars)}`);

describe("ctx.backup is the old service's backup(), beside the frozen service, behind two checks of its own", () => {
  /** The old whole-event delete (its backup('delete') of the GET's body) and the entry's backup('delete') after the same
   *  snapshot GET and the same two charges, on identical worlds. */
  async function compareBackup(c: Case): Promise<{ old: Side; now: Side; oldId: unknown; newId: unknown }> {
    let oldId: unknown = null;
    let newId: unknown = null;
    const old = await sideOf(c, async (w) => {
      oldId = (await frozenCalendarService(w.deps, w.sctx).deleteEvent({ eventId: EVENT_ID, etag: w.etag, scope: 'all' })).backupId;
    });
    const now = await sideOf(c, async (w) => {
      newId = await runCalendarCall(w.deps, w.sctx, writeSpec(w, 'calendar_delete_event'), async (ctx, conn) => {
        await readEvent(ctx, conn);
        await ctx.quota('deletes');
        await ctx.quota('calendar-writes');
        return ctx.backup('delete');
      });
    });
    const label = c.label;
    expect(callsOf(now.w, 'putBackup').map((x) => JSON.stringify(x.args)), label).toEqual(callsOf(old.w, 'putBackup').map((x) => JSON.stringify(x.args)));
    expect(lines(now.w, 'upstream'), label).toEqual(lines(old.w, 'upstream'));
    expect(lines(now.w, 'internal_error'), label).toEqual([]);
    expect(shapeOf(now.err), label).toEqual(shapeOf(old.err));
    expect(newId, label).toEqual(oldId);
    return { old, now, oldId, newId };
  }

  it("the write succeeds: today's argument object {cid, kind: 'event', target: the client's id, op, body: the snapshot's exact text}, the state's answer returned", async () => {
    const { now, newId } = await compareBackup({ label: 'stored' });
    expect(newId).toBe(1);
    expect(callsOf(now.w, 'putBackup').map((x) => JSON.stringify(x.args))).toEqual([JSON.stringify([{ cid: CID, kind: 'event', target: EVENT_ID, op: 'delete', body: PLAIN }])]);
    expect(now.w.state.backups.map((b) => b.body)).toEqual([PLAIN]);
  });

  it('the write fails (an Error, a typed error, a state without putBackup): the old error line, then internal{backup_failed}', async () => {
    for (const c of [
      { label: 'an Error', prep: (s: FakeState) => s.failNext('putBackup', 1, () => new Error('zq-disk')) },
      { label: 'a typed error', prep: (s: FakeState) => s.failNext('putBackup', 1, () => new BridgeError('internal', { reason: 'state_unavailable' })) },
      { label: 'a state without putBackup', make: () => stateWithout('putBackup') },
    ]) {
      const { now } = await compareBackup(c);
      expect(shapeOf(now.err), c.label).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_failed' })));
      expect(lines(now.w, 'upstream'), c.label).toEqual([{ level: 'error', event: 'upstream', cid: CID, reason: 'backup_failed' }]);
    }
  });

  it('a body over the backup limit: too_large{backup_too_large}, before any write', async () => {
    expect(OVER_THE_BACKUP_LIMIT.length).toBeGreaterThan(LIMITS.maxBackupChars);
    const { now } = await compareBackup({ label: 'too large', ics: OVER_THE_BACKUP_LIMIT });
    expect(shapeOf(now.err)).toEqual(shapeOf(new BridgeError('too_large', { reason: 'backup_too_large' })));
    expect(callsOf(now.w, 'putBackup')).toEqual([]);
  });

  /** One write call whose operation runs `steps` after (or without) the snapshot GET; `spec` adjusts the spec. */
  async function own(steps: (ctx: Parameters<CalendarOperation<unknown>>[0], conn: Parameters<CalendarOperation<unknown>>[1]) => Promise<unknown>,
    o: { readonly spec?: (s: CalendarCallSpec) => CalendarCallSpec; readonly world?: WorldOptions } = {}): Promise<{ w: World; err: unknown }> {
    const w = world(o.world ?? {});
    const base = writeSpec(w, 'calendar_update_event');
    try {
      await runCalendarCall(w.deps, w.sctx, o.spec?.(base) ?? base, steps);
      return { w, err: null };
    } catch (e) {
      return { w, err: e };
    }
  }

  it('no snapshot recorded in this call: internal{snapshot_missing}; nothing stored, nothing logged', async () => {
    const { w, err } = await own(async (ctx) => ctx.backup('update'));
    expect(shapeOf(err)).toEqual(shapeOf(new BridgeError('internal', { reason: 'snapshot_missing' })));
    expect(callsOf(w, 'putBackup')).toEqual([]);
    expect(w.logs).toEqual([]);
  });

  it('the target must decode to the snapshot path, raw and byte for byte: another event, another letter case, @ against %40, no target, an id that does not decode are each the bare internal error; nothing stored', async () => {
    const AT = `${CAL}a%40b.ics`;
    const cases: [string, (s: CalendarCallSpec) => CalendarCallSpec, string][] = [
      ['another event', (s) => ({ ...s, backupTarget: encodePathId('e1', `${CAL}OTHER.ics`) }), EVENT],
      ['another letter case', (s) => ({ ...s, backupTarget: encodePathId('e1', `${CAL}ev-1.ics`) }), EVENT],
      ['@ where the path has %40', (s) => ({ ...s, backupTarget: encodePathId('e1', `${CAL}a@b.ics`) }), AT],
      ['no target', ({ backupTarget: _t, ...s }) => s, EVENT],
      ['an id that does not decode', (s) => ({ ...s, backupTarget: 'e1.!!' }), EVENT],
      ['a calendar id', (s) => ({ ...s, backupTarget: CAL_ID }), EVENT],
    ];
    for (const [label, spec, path] of cases) {
      const { w, err } = await own(async (ctx, conn) => {
        await conn.containerOf(path);
        await conn.snapshot(path);
        expect(ctx.snapshotOf()?.path, label).toBe(path);
        return ctx.backup('update');
      }, { spec, world: { server: (dav) => { dav.putResource(AT, PLAIN); } } });
      expect(shapeOf(err), label).toEqual(shapeOf(new BridgeError('internal')));
      expect(callsOf(w, 'putBackup'), label).toEqual([]);
      expect(lines(w), label).toEqual([]);
    }
    // The same path, spelled as the server spelled it, is accepted.
    const { w, err } = await own(async (ctx, conn) => {
      await conn.snapshot(AT);
      return ctx.backup('update');
    }, { spec: (s) => ({ ...s, backupTarget: encodePathId('e1', AT) }), world: { server: (dav) => { dav.putResource(AT, PLAIN); } } });
    expect(err).toBeNull();
    expect(callsOf(w, 'putBackup')).toHaveLength(1);
  });
});

// =====================================================================================================================
// The order of the backup and the overwrite

/** Lets every pending microtask and timer of the current turn run. */
const settle = (): Promise<void> => new Promise((r) => { setTimeout(r, 0); });

/** A FakeState whose putBackup waits for `release()` before it stores. */
function delayedBackups(): { readonly state: FakeState; release(): void } {
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const state = stateWith('putBackup', async (fake, b) => {
    await gate;
    return fake.putBackup(b as Parameters<FakeState['putBackup']>[0]);
  });
  return { state, release: () => release() };
}

const NO_PARTICIPANTS = { kind: 'attendee', mode: 'write', allowed: [], notify: false } as const;

describe('the order: the text is read, the backup write is awaited, and only then is the snapshot marked', () => {
  it('an overwrite attempted while the backup write is pending is refused (internal{backup_missing}) and nothing is sent; once the write resolved the same overwrite is sent', async () => {
    const d = delayedBackups();
    const w = world({ state: d.state });
    const got = await runCalendarCall(w.deps, w.sctx, writeSpec(w), async (ctx, conn) => {
      const { etag, text } = await readEvent(ctx, conn);
      ctx.outbound(NO_PARTICIPANTS);
      const pending = ctx.backup('update');
      await settle();
      const early = await failure(conn.putEvent!(EVENT, text, etag));
      const sentEarly = w.dav.requestsFor('PUT').length;
      d.release();
      const id = await pending;
      const late = await conn.putEvent!(EVENT, text, etag);
      return { early, sentEarly, id, late };
    });
    expect(shapeOf(got.early)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_missing' })));
    expect(got.sentEarly).toBe(0);
    expect(got.id).toBe(1);
    expect(got.late.etag).toBe(w.dav.getResource(EVENT)?.etag);
    expect(w.dav.requestsFor('PUT')).toHaveLength(1);
  });

  it('a backup write that rejects leaves the snapshot unmarked: the overwrite is refused and nothing is sent', async () => {
    const s = new FakeState();
    s.failNext('putBackup', 1, () => new Error('zq-disk'));
    const w = world({ state: s });
    const got = await runCalendarCall(w.deps, w.sctx, writeSpec(w), async (ctx, conn) => {
      const { etag, text } = await readEvent(ctx, conn);
      ctx.outbound(NO_PARTICIPANTS);
      const backup = await failure(ctx.backup('update'));
      const put = await failure(conn.putEvent!(EVENT, text, etag));
      return { backup, put };
    });
    expect(shapeOf(got.backup)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_failed' })));
    expect(shapeOf(got.put)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_missing' })));
    expect(w.dav.requestsFor('PUT')).toEqual([]);
  });

  it('a snapshot recorded while the backup write is pending is never marked by that backup: the overwrite stays refused', async () => {
    const d = delayedBackups();
    const w = world({ state: d.state });
    const got = await runCalendarCall(w.deps, w.sctx, writeSpec(w), async (ctx, conn) => {
      const { etag, text } = await readEvent(ctx, conn);
      ctx.outbound(NO_PARTICIPANTS);
      const pending = ctx.backup('update');
      await settle();
      await conn.snapshot(EVENT);
      d.release();
      await pending;
      return failure(conn.putEvent!(EVENT, text, etag));
    });
    expect(shapeOf(got)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_missing' })));
    expect(w.dav.requestsFor('PUT')).toEqual([]);
  });

  it('a whole-event delete is refused the same way until its backup resolved', async () => {
    const d = delayedBackups();
    const w = world({ state: d.state });
    const got = await runCalendarCall(w.deps, w.sctx, writeSpec(w, 'calendar_delete_event'), async (ctx, conn) => {
      const { etag } = await readEvent(ctx, conn);
      ctx.outbound(NO_PARTICIPANTS);
      const pending = ctx.backup('delete');
      await settle();
      const early = await failure(conn.deleteEvent!(EVENT, etag));
      d.release();
      await pending;
      await conn.deleteEvent!(EVENT, etag);
      return early;
    });
    expect(shapeOf(got)).toEqual(shapeOf(new BridgeError('internal', { reason: 'backup_missing' })));
    expect(w.dav.requestsFor('DELETE')).toHaveLength(1);
    expect(w.dav.getResource(EVENT)).toBeUndefined();
  });
});

// =====================================================================================================================
// Errors

describe('errors: raised below the connector they pass by identity; raised by the connector they meet the closed calendar vocabulary', () => {
  /** Wraps the world's client so every value its `send` throws is kept. */
  function keepThrown(w: World): unknown[] {
    const thrown: unknown[] = [];
    const send = w.client.send.bind(w.client);
    Object.defineProperty(w.client, 'send', {
      value: async (...a: Parameters<DavClient['send']>) => {
        try {
          return await send(...a);
        } catch (e) {
          thrown.push(e);
          throw e;
        }
      },
    });
    return thrown;
  }

  it('an error the DAV client raises reaches the operation as the very object it threw, frozen when recorded, with no line of the entry (a 404 on the GET, a 412 on the overwrite)', async () => {
    const w = world({ server: (dav) => dav.inject({ method: 'GET', path: EVENT, status: 404 }) });
    const thrown = keepThrown(w);
    const got = await runCalendarCall(w.deps, w.sctx, readSpec(w), async (_ctx, conn) => failure(conn.snapshot(EVENT)));
    expect(thrown).toHaveLength(1);
    expect(got).toBe(thrown[0]);
    expect(shapeOf(got)).toEqual(shapeOf(new BridgeError('not_found')));
    expect(Object.isFrozen(got)).toBe(true);
    expect(lines(w, 'internal_error')).toEqual([]);

    const v = world({ server: (dav) => dav.inject({ method: 'PUT', path: EVENT, status: 412 }) });
    const thrownPut = keepThrown(v);
    const put = await runCalendarCall(v.deps, v.sctx, writeSpec(v), async (ctx, conn) => {
      const { etag, text } = await readEvent(ctx, conn);
      ctx.outbound(NO_PARTICIPANTS);
      await ctx.backup('update');
      return failure(conn.putEvent!(EVENT, text, etag));
    });
    expect(thrownPut).toHaveLength(1);
    expect(put).toBe(thrownPut[0]);
    expect(shapeOf(put)).toEqual(shapeOf(new BridgeError('conflict')));
    expect(lines(v, 'internal_error')).toEqual([]);
  });

  it("a refusal the handle raises reaches the operation by identity through the recorder (a deadline already passed: silent on the DAV endpoint, nothing sent; an overwrite before the backup)", async () => {
    const w = world();
    const late = { ...w.sctx, deadlineAt: Date.now() - 1 };
    const got = await runCalendarCall(w.deps, late, readSpec(w), async (_ctx, conn) => failure(conn.listCalendars()));
    expect(shapeOf(got)).toEqual(shapeOf(new BridgeError('upstream_unavailable', { reason: 'deadline' })));
    expect(Object.isFrozen(got)).toBe(true);
    expect(w.dav.requests).toEqual([]);
    expect(lines(w, 'internal_error')).toEqual([]);
    expect(lines(w, 'upstream')).toEqual([]);
  });

  /** Throws `thrown` from the connector's listCalendars, through the checked connector; answers what the operation got. */
  async function raisedByTheConnector(thrown: unknown, method: 'listCalendars' | 'containerOf' | 'probeCalendar' = 'listCalendars'): Promise<{ w: World; got: unknown }> {
    const w = world();
    const boom = async (): Promise<never> => { throw thrown; };
    useManifest(stubManifest(() => ({ listCalendars: boom, containerOf: boom, probeCalendar: boom })));
    const got = await runCalendarCall(w.deps, w.sctx, readSpec(w, 'calendar_list_calendars'), async (_ctx, conn) => failure(
      method === 'containerOf' ? conn.containerOf(EVENT) : method === 'probeCalendar' ? conn.probeCalendar(CAL) : conn.listCalendars()));
    return { w, got };
  }

  it('a connector error outside the closed calendar vocabulary is the bare internal error and one connector_error line of closed tokens', async () => {
    const cases: [string, unknown, string, string | undefined][] = [
      ['a mail reason', new BridgeError('upstream_unavailable', { reason: 'bye' }), 'bridge_error', 'upstream_unavailable'],
      ["a mail code's reason", new BridgeError('not_found', { reason: 'mailbox' }), 'bridge_error', 'not_found'],
      ['a reason only the core raises', new BridgeError('internal', { reason: 'route_refused' }), 'bridge_error', 'internal'],
      ['a hint', new BridgeError('upstream_unavailable', { reason: 'href_invalid', hint: 'zq-canary' }), 'bridge_error', 'upstream_unavailable'],
      ['a field of another category', new BridgeError('invalid_input', { field: 'folder' }), 'bridge_error', 'invalid_input'],
      ['a code outside the table', new BridgeError('conflict'), 'bridge_error', 'conflict'],
      ['a TypeError', new TypeError('zq-canary'), 'error', undefined],
      ['a string', 'zq-canary', 'other', undefined],
    ];
    for (const [label, thrown, errName, code] of cases) {
      const { w, got } = await raisedByTheConnector(thrown);
      expect(shapeOf(got), label).toEqual(shapeOf(new BridgeError('internal')));
      expect(got, label).not.toBe(thrown);
      expect(lines(w), label).toEqual([{
        level: 'error', event: 'internal_error', cid: CID, method: 'listCalendars', tool: 'calendar_list_calendars', ...(code !== undefined ? { code } : {}),
        reason: 'connector_error', errName, connector: 'icloud-calendar',
      }]);
      expect(w.logs.join('\n'), label).not.toContain('canary');
    }
  });

  it('a connector error inside the vocabulary passes, rebuilt as a NEW error with exactly its allowed detail keys, and no line (every row, reason and field of the table)', async () => {
    const table = CALENDAR_CONNECTOR_ERRORS as Readonly<Record<string, { keys: readonly string[]; reasons: readonly string[]; fields: readonly string[] }>>;
    // D6a: each field is thrown from the method whose errorFields entry lists it (icloud-calendar: containerOf names eventId,
    // probeCalendar names calendarId); every other error from listCalendars, which lists none.
    const methodOfField: Readonly<Record<string, 'containerOf' | 'probeCalendar'>> = { eventId: 'containerOf', calendarId: 'probeCalendar' };
    const variants: [BridgeError, 'listCalendars' | 'containerOf' | 'probeCalendar'][] = [];
    for (const [code, row] of Object.entries(table)) {
      variants.push([new BridgeError(code as 'internal'), 'listCalendars']);
      for (const reason of row.reasons) variants.push([new BridgeError(code as 'internal', { reason }), 'listCalendars']);
      for (const field of row.fields) variants.push([new BridgeError(code as 'internal', { field: field as 'id' }), methodOfField[field]!]);
    }
    expect(variants.length).toBeGreaterThan(10);
    expect(variants.filter(([, m]) => m !== 'listCalendars')).toHaveLength(2);
    for (const [thrown, method] of variants) {
      const label = `${thrown.code} ${JSON.stringify(thrown.detail)}`;
      const { w, got } = await raisedByTheConnector(thrown, method);
      expect(got, label).toBeInstanceOf(BridgeError);
      expect(got, label).not.toBe(thrown);
      expect(shapeOf(got), label).toEqual(shapeOf(thrown));
      expect(lines(w), label).toEqual([]);
    }
  });

  it('D6a: a field thrown from a method whose errorFields entry does not list it is the bare internal error and the one connector_error line', async () => {
    const thrown = new BridgeError('invalid_input', { field: 'calendarId' });   // icloud-calendar: containerOf lists only eventId
    const { w, got } = await raisedByTheConnector(thrown, 'containerOf');
    expect(shapeOf(got)).toEqual(shapeOf(new BridgeError('internal')));
    expect(got).not.toBe(thrown);
    expect(lines(w)).toEqual([{
      level: 'error', event: 'internal_error', cid: CID, method: 'containerOf', tool: 'calendar_list_calendars', code: 'invalid_input',
      reason: 'connector_error', errName: 'bridge_error', connector: 'icloud-calendar',
    }]);
  });
});

// =====================================================================================================================
// The end of the call

describe('the context, the checked connector, the handle instance and the recorder are ended in finally, on success and on every failure', () => {
  const outcomes: [string, CalendarOperation<unknown>, WorldOptions][] = [
    ['success', async (_ctx, conn) => conn.containerOf(EVENT), {}],
    ['the operation throws', async () => { throw new BridgeError('gate_refused', { reason: 'not_allowlisted' }); }, {}],
    ['an error raised below the connector', async (_ctx, conn) => conn.snapshot(EVENT), { server: (dav) => dav.inject({ method: 'GET', path: EVENT, status: 404 }) }],
    ['a refusal of the handle', async (ctx, conn) => {
      const { etag, text } = await readEvent(ctx, conn);
      ctx.outbound(NO_PARTICIPANTS);
      return conn.putEvent!(EVENT, text, etag);
    }, {}],
  ];

  it.each(outcomes)('%s: afterwards every handle, connector method and context member refuses (internal{session_closed}), nothing is sent, nothing is recorded', async (_label, fn, o) => {
    const w = world(o);
    let handles: ConnectorHandles<unknown> | null = null;
    type Kept = { readonly ctx: Parameters<CalendarOperation<unknown>>[0]; readonly conn: Parameters<CalendarOperation<unknown>>[1] };
    const keep: Kept[] = [];
    useManifest(stubManifest(() => ({}), (h) => { handles = h; }));
    await runCalendarCall(w.deps, w.sctx, writeSpec(w), async (ctx, conn) => {
      keep.push({ ctx, conn });
      return fn(ctx, conn);
    }).catch(() => undefined);
    const h = handles as unknown as ConnectorHandles<unknown>;
    expect(keep).toHaveLength(1);
    const k = keep[0] as Kept;
    const closed = shapeOf(new BridgeError('internal', { reason: 'session_closed' }));
    const sent = w.dav.requests.length;
    const stored = w.state.calls.length;
    const lateRequest = await failure(h.http({
      route: 'principal', method: 'PROPFIND', host: 'caldav.icloud.com', path: '/', headers: { depth: '0', 'content-type': 'application/xml; charset=utf-8' }, body: '<x/>',
    }));
    expect(shapeOf(lateRequest)).toEqual(closed);
    // The recorder was ended: the handle's late refusal was not recorded (a recorded error is frozen).
    expect(Object.isFrozen(lateRequest)).toBe(false);
    expect(h.signal.aborted).toBe(true);
    expect(shapeOf(await failure(h.cache.get('dav:caldav')))).toEqual(closed);
    expect(shapeOf(await failure(k.conn.listCalendars()))).toEqual(closed);
    expect(shapeOf(await failure(k.ctx.quota('calendar-writes')))).toEqual(closed);
    expect(shapeOf(await failure(k.ctx.backup('update')))).toEqual(closed);
    expect(shapeOf(await failure((async () => k.ctx.snapshotOf())()))).toEqual(closed);
    expect(shapeOf(await failure((async () => k.ctx.snapshotText())()))).toEqual(closed);
    expect(shapeOf(await failure((async () => { k.ctx.outbound(NO_PARTICIPANTS); })()))).toEqual(closed);
    expect(w.dav.requests.length).toBe(sent);
    expect(w.state.calls.length).toBe(stored);
  });
});

// =====================================================================================================================
// The operation

describe("the operation's own errors propagate unchanged, and the entry adds no I/O of its own", () => {
  it('a category error, an error with a hint and a non-error value thrown by the operation reach the caller as the very value', async () => {
    const values: unknown[] = [
      new BridgeError('gate_refused', { reason: 'not_allowlisted' }),
      new BridgeError('outcome_unknown', { hint: 'Fetch the event or list that time range before retrying.' }),
      new BridgeError('invalid_input', { field: 'calendarId' }),
      new TypeError('zq'),
      'zq',
    ];
    for (const v of values) {
      const w = world();
      expect(await failure(runCalendarCall(w.deps, w.sctx, writeSpec(w), async () => { throw v; }))).toBe(v);
      if (typeof v === 'object' && v !== null) expect(Object.isFrozen(v)).toBe(false);
      expect(w.logs).toEqual([]);
    }
  });

  it('no storage call, request or log line before the operation runs or after it returns (a read and a write call)', async () => {
    for (const make of [(w: World) => readSpec(w), (w: World) => writeSpec(w)]) {
      const w = world();
      const atEntry = await runCalendarCall(w.deps, w.sctx, make(w), async () => ({
        stored: w.state.calls.length, sent: w.dav.requests.length, logged: w.logs.length, egress: w.egressCalls.length,
      }));
      expect(atEntry).toEqual({ stored: 0, sent: 0, logged: 0, egress: 0 });
      expect(w.state.calls).toEqual([]);
      expect(w.dav.requests).toEqual([]);
      expect(w.logs).toEqual([]);
    }
  });

  it('the result is what the operation returned, and the seam restored to null serves the registry again', async () => {
    const w = world();
    const marker = { m: 1 };
    expect(await runCalendarCall(w.deps, w.sctx, readSpec(w), async () => marker)).toBe(marker);
    useManifest(undefined);
    expect(shapeOf(await failure(runCalendarCall(w.deps, w.sctx, readSpec(w), async () => marker)))).toEqual(shapeOf(new BridgeError('internal')));
    __setCalendarConnectorsForTest(null);
    expect(await runCalendarCall(w.deps, w.sctx, readSpec(w), async (_ctx, conn) => conn.containerOf(EVENT))).toBe(CAL);
  });
});

// =====================================================================================================================
// The shared checked connector, generalized

describe('checkedMailConnector checks against the vocabularies of the category being checked; without them it is exactly the mail one', () => {
  const calendarConnector: CalendarConnector = {
    listCalendars: async () => [],
    containerOf: async () => CAL,
    probeCalendar: async () => ({ local: CAL, name: 'Home', color: null, order: null, readOnly: false, sharedByProps: false }),
    queryEvents: async () => [],
    snapshot: async () => null,
  };
  const mailConnector = {
    listContainers: async () => [], resolveContainer: async () => { throw new Error('unused'); }, search: async () => ({ items: [], next: null }),
    fetchMessage: async () => { throw new Error('unused'); },
  };
  function build(o: Partial<CheckedMailConnectorInput> & Pick<CheckedMailConnectorInput, 'connector' | 'methods' | 'decl' | 'baseCapabilities'>) {
    const out: string[] = [];
    const checked = checkedMailConnector({
      kind: 'read', log: createLogger((l) => out.push(l)), correlationId: 'cid-checked', tool: 'calendar_list_calendars', coreError: () => undefined,
      writes: createWriteGate(), ...o,
    });
    return { ...checked, records: () => out.map((l) => JSON.parse(l) as Record<string, unknown>) };
  }
  const calendar = { connector: calendarConnector, methods: CALENDAR_CONNECTOR_METHODS, decl: icloudCalendar, baseCapabilities: icloudCalendar.baseCapabilities } as const;
  const mail = { connector: mailConnector, methods: MAIL_CONNECTOR_METHODS, decl: icloudMail, baseCapabilities: icloudMail.baseCapabilities } as const;

  it('the capability vocabulary: absent it is the mail list (calendar capabilities refused, mail ones accepted, as before); the calendar module list accepts the calendar declarations and refuses a mail capability; a malformed list is refused', () => {
    expect(() => build(calendar)).toThrow(BridgeError);
    expect(() => build(mail)).not.toThrow();
    expect(() => build({ ...mail, baseCapabilities: ['cal.respond'] })).toThrow(BridgeError);
    for (const decl of [icloudCalendar, caldav]) {
      expect(() => build({ ...calendar, decl, baseCapabilities: decl.baseCapabilities, capabilityVocabulary: CATEGORIES.calendar.capabilities })).not.toThrow();
    }
    expect(CATEGORIES.calendar.capabilities).toBe(CALENDAR_CAPABILITIES);
    expect(() => build({ ...calendar, capabilityVocabulary: CALENDAR_CAPABILITIES, baseCapabilities: ['cal.respond', 'mail.draft'] })).toThrow(BridgeError);
    expect(() => build({ ...mail, capabilityVocabulary: CALENDAR_CAPABILITIES })).toThrow(BridgeError);
    const sparse = ['cal.respond'];
    sparse.length = 2;
    for (const bad of [null, 'cal.respond', [1], { length: 1, 0: 'cal.respond' }, sparse, Array.from({ length: 65 }, (_v, i) => `cal.x${i}`)]) {
      expect(() => build({ ...calendar, capabilityVocabulary: bad as never }), JSON.stringify(bad)).toThrow(BridgeError);
    }
  });

  it("a method's `requires` capability is checked against the call's base capabilities (unsupported{capability_missing})", async () => {
    const c = build({ ...calendar, baseCapabilities: ['cal.respond'], capabilityVocabulary: CALENDAR_CAPABILITIES });
    const conn = c.conn as unknown as CalendarConnector;
    expect(shapeOf(await failure(conn.listCalendars()))).toEqual(shapeOf(new BridgeError('unsupported', { reason: 'capability_missing' })));
    expect(await conn.containerOf(EVENT)).toBe(CAL);
  });

  it('the error vocabulary: absent it is the mail one (a mail reason passes for mail, and for anything checked without one); the calendar dto refuses it with one line and passes its own', async () => {
    const bye = new BridgeError('upstream_unavailable', { reason: 'bye' });
    const m = build({ ...mail, connector: { ...mailConnector, search: async () => { throw bye; } } });
    const viaMail = await failure((m.conn as unknown as { search(...a: unknown[]): Promise<unknown> }).search({ container: { local: 'INBOX' }, includeSnippets: false }, { limit: 1, position: null }));
    expect(shapeOf(viaMail)).toEqual(shapeOf(bye));
    expect(viaMail).not.toBe(bye);
    const throwing = (e: unknown): CalendarConnector => ({ ...calendarConnector, containerOf: async () => { throw e; } });
    const noDto = build({ ...calendar, connector: throwing(bye), capabilityVocabulary: CALENDAR_CAPABILITIES });
    expect(shapeOf(await failure((noDto.conn as unknown as CalendarConnector).containerOf(EVENT)))).toEqual(shapeOf(bye));
    const withDto = build({ ...calendar, connector: throwing(bye), capabilityVocabulary: CALENDAR_CAPABILITIES, errorDto: CalendarConnectorErrorDto });
    expect(shapeOf(await failure((withDto.conn as unknown as CalendarConnector).containerOf(EVENT)))).toEqual(shapeOf(new BridgeError('internal')));
    expect(withDto.records()).toEqual([{
      level: 'error', event: 'internal_error', cid: 'cid-checked', method: 'containerOf', tool: 'calendar_list_calendars', code: 'upstream_unavailable',
      reason: 'connector_error', errName: 'bridge_error', connector: 'icloud-calendar',
    }]);
    const own = new BridgeError('upstream_unavailable', { reason: 'href_foreign' });
    const passes = build({ ...calendar, connector: throwing(own), capabilityVocabulary: CALENDAR_CAPABILITIES, errorDto: CalendarConnectorErrorDto });
    const got = await failure((passes.conn as unknown as CalendarConnector).containerOf(EVENT));
    expect(shapeOf(got)).toEqual(shapeOf(own));
    expect(got).not.toBe(own);
    expect(passes.records()).toEqual([]);
  });
});
