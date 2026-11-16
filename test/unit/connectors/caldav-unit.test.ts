// The CalDAV connectors (src/connectors/caldav/index.ts and the iCloud preset src/connectors/icloud-calendar/index.ts)
// against the FROZEN old CalDAV layer: test/oracle/calendar-caldav-head.ts (the CalDav class) over the frozen discovery
// (test/oracle/dav-discovery-head.ts) and the frozen DAV client (test/oracle/dav-client-head.ts), method by method, in
// the old service's flows (test/oracle/calendar-service-head.ts), over two identically seeded scripted worlds (FakeDav
// behind the real egress, FakeState).
//
// THE TWO SIDES. The old side is the frozen code exactly as the old calendar service called it. The new side is the
// connector over test handles that stand in for the core: every request is matched by the REAL route checker compiled
// from the connector's own declaration (src/gateway/routes.ts), and the match's URL, headers (today's spelling, in the
// DAV adapter's fixed order) and body are handed to the frozen DAV client's request routine, which is what the transport
// below the handle (DavClient.send) runs; the response comes back as the handle returns it (lowercase headers, the body
// as UTF-8 bytes, the final URL). A GET on the snapshot route is recorded as the core records it (the body text and the
// strong tag of the ETag header). The cache is the FakeState cache under the key the connector names; its failures reach
// the connector unswallowed, so the connector's own swallowing is what is tested. A `skip_malformed` event is recorded as
// emitted and rendered into the shared log as the core renders it (today's `href_skipped` line).
//
// WHAT IS COMPARED, per case: every egress request (method, URL, header JSON in order, body as wire bytes, response
// limit), every request the server saw, every state call with its arguments (cache and circuit), every log line, the
// server's store afterwards, and the result (mapped field by field: path → local) or the error (code and detail).
import { describe, expect, it } from 'vitest';
import type { DavHttpResponse, Egress } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { strongEtagOrNull } from '../../../src/core/etag';
import { decodePathId, encodePathId } from '../../../src/core/ids';
import { secretFingerprint } from '../../../src/core/secrets';
import type { CalendarConnector, CalendarEntryDto } from '../../../src/categories/calendar/dto';
import { caldavConnector, caldavImpl } from '../../../src/connectors/caldav/index';
import { caldav } from '../../../src/connectors/caldav/manifest';
import { icloudCalendarConnector } from '../../../src/connectors/icloud-calendar/index';
import { icloudCalendar } from '../../../src/connectors/icloud-calendar/manifest';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import type { AnyConnectorManifest, ConnectorHandles, ConnectorLogCode, HttpRequest, HttpResponse, SafeLogFields } from '../../../src/gateway/contract';
import { bindSettings, checkRequest, compileManifest } from '../../../src/gateway/routes';
import { resolveResourcePath } from '../../../src/protocols/dav/href';
import { escapeXml } from '../../../src/protocols/dav/xml';
import { CalDav, parentCollection as oldParentCollection, toCalendarInfos, type CalendarEntry } from '../../oracle/calendar-caldav-head';
import { DavClient } from '../../oracle/dav-client-head';
import { discoverHome, withHome, type DavHome } from '../../oracle/dav-discovery-head';
import { CALENDARS_PROPFIND } from '../../fixtures/dav/calendar/propfind';
import { PLAIN } from '../../fixtures/ical/events';
import { FakeDav, type FakeEtagStyle } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { connectorRulesAll, SAFE_PROTOCOLS } from '../../security/scan-lib';

const CALDAV_SOURCE: string = (import.meta.glob('/src/connectors/caldav/index.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/connectors/caldav/index.ts'] ?? '';
const ICLOUD_SOURCE: string = (import.meta.glob('/src/connectors/icloud-calendar/index.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/connectors/icloud-calendar/index.ts'] ?? '';
/** The generic connector as the registry holds any connector (its handles' settings are the binding's, unknown here). */
const GENERIC: AnyConnectorManifest = caldavConnector;

const NOW = Date.UTC(2026, 10, 16, 9, 0, 0);
const XML = 'application/xml; charset=utf-8';
const KEY = 'dav:caldav';
const HOME: DavHome = { origin: 'https://p42-caldav.icloud.com', principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null };
/** A home the cache may hold but the server no longer serves (another account number: the declared routes still match). */
const STALE: DavHome = { ...HOME, principalPath: '/999/principal/', homePath: '/999/calendars/' };
const cacheValue = (h: DavHome): string => JSON.stringify({ v: 1, ...h });
const CAL = '/123/calendars/home/';
const EV = '/123/calendars/home/a.ics';
const UID = '0F8FAD5B-D9CB-469F-A165-70867728950E';
const START = Date.UTC(2026, 10, 16);
const END = Date.UTC(2026, 10, 23);
/** The DAV adapter's header spelling and order (today's client's). */
const DAV_ORDER: readonly (readonly [string, string])[] = [['depth', 'Depth'], ['content-type', 'Content-Type'], ['if-match', 'If-Match'], ['if-none-match', 'If-None-Match'], ['prefer', 'Prefer']];
const bytesOf = (s: string | null | undefined): number[] | null => (typeof s === 'string' ? [...new TextEncoder().encode(s)] : null);

// ---------------------------------------------------------------------------------------------------------------------
// Worlds

interface Sent { readonly method: string; readonly url: string; readonly headers: string; readonly body: number[] | null; readonly maxResponseBytes: number }
interface World { readonly dav: FakeDav; readonly t: TestDeps; readonly client: DavClient; readonly sent: Sent[] }
interface Seed {
  readonly dav?: (dav: FakeDav) => void;
  readonly cache?: string;
  readonly fail?: readonly (readonly ['cacheGet' | 'cachePut' | 'cacheDelete', number])[];
  readonly etagStyle?: FakeEtagStyle;
  readonly omitPutEtag?: boolean;
}

/** The calendars and events every world starts with. */
function standard(dav: FakeDav): void {
  dav.addCalendar('/123/calendars/home/', { displayname: 'Home', color: '#1BADF8FF', order: 2 });
  dav.addCalendar('/123/calendars/work/', { displayname: 'Work', color: '#FF0000', order: 1 });
  dav.addCalendar('/123/calendars/shared/', { displayname: 'Shared', sharing: { shared: true } });
  dav.addCalendar('/123/calendars/ro/', { displayname: 'Read only', readOnly: true });
  dav.addCalendar('/123/calendars/todo/', { displayname: 'Reminders', components: ['VTODO'] });
  dav.addCalendar('/123/calendars/inbox/', { resourcetype: ['{urn:ietf:params:xml:ns:caldav}schedule-inbox'] });
  dav.addCalendar('/123/calendars/unnamed/', {});
  dav.addCollection('/123/calendars/plain/', { displayname: 'Not a calendar' });
  dav.putResource(EV, PLAIN);
  dav.putResource('/123/calendars/home/b.ics', PLAIN.replace('UID:PLAIN-2', 'UID:PLAIN-3'));
  dav.putResource('/123/calendars/work/w.ics', PLAIN.replace('SUMMARY:Gym', 'SUMMARY:Standup'));
  dav.putResource('/123/calendars/ro/r.ics', PLAIN);
}

async function world(seed: Seed): Promise<World> {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD, ...(seed.omitPutEtag === true ? { omitPutEtag: true } : {}), ...(seed.etagStyle !== undefined ? { etagStyle: seed.etagStyle } : {}) });
  standard(dav);
  seed.dav?.(dav);
  const state = new FakeState({ now: () => NOW });
  if (seed.cache !== undefined) await state.cachePut(KEY, seed.cache, 3600);
  state.calls.splice(0);
  for (const [m, n] of seed.fail ?? []) state.failNext(m, n);
  const t = createTestDeps({ dav, state, now: () => NOW });
  const sent: Sent[] = [];
  const egress: Egress = {
    ...t.egress,
    davFetch: (req) => {
      sent.push({ method: req.method, url: req.url, headers: JSON.stringify(req.headers), body: bytesOf(req.body), maxResponseBytes: req.maxResponseBytes });
      return t.egress.davFetch(req);
    },
  };
  const client = new DavClient({
    egress, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx,
  });
  return { dav, t, client, sent };
}

type Exchange = (method: string, url: string, headers: Record<string, string>, body: string | undefined, createOnly?: boolean) => Promise<DavHttpResponse>;
/** The frozen client's request routine, as DavClient.send runs it below the handles (createOnly for If-None-Match: *). */
function sendVia(c: DavClient, method: string, url: string, headers: Record<string, string>, body: string | undefined): Promise<DavHttpResponse> {
  return (c as unknown as { exchange: Exchange }).exchange(method, url, headers, body, headers['If-None-Match'] === '*');
}

interface Emitted { readonly code: string; readonly fields: unknown }
interface Snap { readonly text: string; readonly etag: string | null; readonly host: string; readonly path: string }
interface TestHandles {
  readonly h: ConnectorHandles<unknown>;
  readonly events: Emitted[]; readonly snapshots: Snap[]; readonly refusals: string[]; readonly cacheKeys: string[];
  readonly requests: { readonly route: string; readonly host: string | undefined; readonly path: string }[];
}

/** Test handles over a world: the real checker of `m`'s declaration, then the old transport (see the header). */
function testHandles(w: World, m: AnyConnectorManifest, settings: unknown): TestHandles {
  const compiled = compileManifest(m.decl, 'bridge.test');
  if (!compiled.ok) throw new Error(`the declaration does not compile: ${JSON.stringify(compiled.problems)}`);
  const parsed = m.decl.settings.safeParse(settings);
  if (!parsed.success) throw new Error('the settings do not parse');
  const bound = bindSettings(compiled.manifest, parsed.data);
  if (!bound.ok) throw new Error(`the settings do not bind: ${JSON.stringify(bound.problems)}`);
  const endpoint = m.decl.egress.http?.[0]?.name ?? '';
  const events: Emitted[] = [];
  const snapshots: Snap[] = [];
  const refusals: string[] = [];
  const cacheKeys: string[] = [];
  const requests: TestHandles['requests'] = [];
  const http = async (req: HttpRequest): Promise<HttpResponse> => {
    requests.push({ route: req.route, host: req.host, path: req.path });
    const r = checkRequest(bound.checker, endpoint, req);
    if (!r.ok) {
      refusals.push(`${r.route ?? '-'} ${r.rule}`);
      throw new BridgeError('internal', { reason: r.reason });
    }
    const headers: Record<string, string> = {};
    for (const [lower, spelled] of DAV_ORDER) {
      const v = r.headers[lower];
      if (v !== undefined) headers[spelled] = v;
    }
    const body = r.body === null ? undefined : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(r.body);
    const res = await sendVia(w.client, r.method, r.url, headers, body);
    const out: Record<string, string> = Object.create(null) as Record<string, string>;
    res.headers.forEach((value, name) => { if (name !== 'set-cookie' && name !== 'www-authenticate') out[name.toLowerCase()] = value; });
    if (r.snapshot !== null && res.status >= 200 && res.status <= 299) snapshots.push({ text: res.body, etag: strongEtagOrNull(res.headers.get('etag')), host: r.host, path: r.pathname });
    return { status: res.status, headers: out, body: new TextEncoder().encode(res.body), finalUrl: new URL(res.finalUrl).href };
  };
  const h = {
    account: { id: 'icloud' }, settings: Object.freeze(parsed.data), mode: { read: true, write: true },
    http,
    cache: {
      get: (key: string) => { cacheKeys.push(key); return w.t.state.cacheGet(key as typeof KEY); },
      put: (key: string, value: string, ttl: number) => { cacheKeys.push(key); return w.t.state.cachePut(key as typeof KEY, value, ttl); },
      delete: (key: string) => { cacheKeys.push(key); return w.t.state.cacheDelete(key as typeof KEY); },
    },
    log: {
      event: (code: ConnectorLogCode, f?: SafeLogFields): void => {
        events.push({ code, fields: f === undefined ? undefined : { ...f } });
        if (code === 'skip_malformed') w.t.log.warn('upstream', { reason: 'href_skipped', count: f?.count });
      },
    },
    now: () => NOW, deadlineAt: NOW + 120_000, signal: new AbortController().signal, budget: { expansionIterations: { left: 1000 } },
  } as unknown as ConnectorHandles<unknown>;
  return { h, events, snapshots, refusals, cacheKeys, requests };
}

type Settled = { readonly ok: unknown } | { readonly error: unknown };
async function settle(p: Promise<unknown>): Promise<Settled> {
  try {
    return { ok: await p };
  } catch (e) {
    return { error: e instanceof BridgeError ? { code: e.code, detail: { ...e.detail } } : `non-bridge: ${String(e)}` };
  }
}

function observed(w: World, result: Settled): unknown {
  return {
    result,
    sent: w.sent,
    seen: w.dav.requests.map((r) => [r.method, r.host, r.path, r.depth, [...r.headers], bytesOf(r.body)]),
    state: w.t.state.calls.map((c) => [c.method, c.args]),
    logs: [...w.t.logs],
    store: [...w.dav.resources.values()].map((r) => [r.path, bytesOf(r.body), r.etag, r.contentType]),
  };
}

interface OldSide { readonly w: World; readonly cal: CalDav }
interface NewSide { readonly w: World; readonly conn: CalendarConnector; readonly th: TestHandles }
interface Flow { readonly old: (s: OldSide) => Promise<unknown>; readonly neu: (s: NewSide) => Promise<unknown> }
interface Compared { readonly old: World; readonly neu: World; readonly result: Settled; readonly th: TestHandles }

/** Runs `flow` on both sides over twin worlds and asserts everything observable equal; returns both sides. */
async function compare(seed: Seed, flow: Flow, m: AnyConnectorManifest = icloudCalendarConnector, settings: unknown = {}): Promise<Compared> {
  const old = await world(seed);
  const result = await settle(flow.old({ w: old, cal: new CalDav(old.client, () => discoverHome(old.client, 'caldav', old.t.state)) }));
  const neu = await world(seed);
  const th = testHandles(neu, m, settings);
  const conn = m.create(th.h) as CalendarConnector;
  const got = await settle(flow.neu({ w: neu, conn, th }));
  expect(observed(neu, got)).toEqual(observed(old, result));
  expect(th.refusals, 'no request of the connector is refused by the checker').toEqual([]);
  for (const k of th.cacheKeys) expect(k).toBe(KEY);
  for (const r of th.requests) expect(r.host, `${r.route} names its host`).toEqual(expect.any(String));
  return { old, neu, result, th };
}

// The old results mapped onto the connector's shapes.
const entryDto = (e: CalendarEntry): CalendarEntryDto => ({ local: e.path, name: e.name, color: e.color, order: e.order, readOnly: e.readOnly, sharedByProps: e.sharedByProps });
const entryOf = (d: CalendarEntryDto): CalendarEntry => ({ path: d.local, name: d.name, color: d.color, order: d.order, readOnly: d.readOnly, sharedByProps: d.sharedByProps });
/** The old probe's answer from a probed entry: exactly the old probeCalendar's last two steps. */
const infoOf = (w: World, d: CalendarEntryDto, path: string): unknown => {
  const info = toCalendarInfos([{ ...entryOf(d), path }], w.t.cfg, true).find((c) => c.id === encodePathId('k1', path));
  if (info === undefined) throw new BridgeError('not_found');
  return info;
};
const last = (th: TestHandles): Snap => th.snapshots[th.snapshots.length - 1]!;
const methods = (w: World): string[] => w.t.state.calls.map((c) => c.method);
const cacheReads = (w: World): number => methods(w).filter((m) => m === 'cacheGet').length;
const wire = (w: World): string[] => w.dav.requests.map((r) => `${r.method} ${r.host}${r.path}`);
const skipLines = (w: World): string[] => w.t.logs.filter((l) => l.includes('href_skipped'));

// The flows (each the old service's sequence on the old side, the operation's on the new side).
const LIST: Flow = {
  old: async ({ w, cal }) => (await withHome(w.client, 'caldav', w.t.state, (h) => cal.listCalendarsAt(h))).map(entryDto),
  neu: async ({ conn }) => conn.listCalendars(),
};
function listEvents(start = START, end = END): Flow {
  return {
    old: async ({ w, cal }) => {
      const { home, entries } = await withHome(w.client, 'caldav', w.t.state, async (h) => ({ home: h, entries: await cal.listCalendarsAt(h) }));
      const out: unknown[] = [];
      for (const e of entries) {
        try {
          out.push({ cal: e.path, rs: (await cal.queryEvents(home, e.path, start, end)).map((r) => ({ local: r.path, etag: r.etag, ics: r.ics })) });
        } catch (err) {
          if (err instanceof BridgeError && err.code === 'not_found') { out.push({ cal: e.path, vanished: true }); continue; }
          throw err;
        }
      }
      return out;
    },
    neu: async ({ conn }) => {
      const entries = await conn.listCalendars();
      const out: unknown[] = [];
      for (const e of entries) {
        try {
          out.push({ cal: e.local, rs: await conn.queryEvents(e.local, start, end) });
        } catch (err) {
          if (err instanceof BridgeError && err.code === 'not_found') { out.push({ cal: e.local, vanished: true }); continue; }
          throw err;
        }
      }
      return out;
    },
  };
}
/** get_event: the home, the id (null: an id that does not decode), the probe of the parent, the GET. */
function getEvent(path: string | null): Flow {
  return {
    old: async ({ w, cal }) => {
      const home = await cal.getHome();
      const p = path ?? decodePathId('e1', 'e1.!');
      resolveResourcePath(home, p, 'event');
      const calendarPath = oldParentCollection(p);
      const info = await cal.probeCalendar(home, calendarPath, w.t.cfg);
      const cur = await cal.getEvent(home, p);
      return { calendarPath, info, cur };
    },
    neu: async ({ w, conn, th }) => {
      const calendarPath = await conn.containerOf(path ?? '');
      const info = infoOf(w, await conn.probeCalendar(calendarPath), calendarPath);
      expect(await conn.snapshot(path ?? '')).toBeNull();
      const s = last(th);
      return { calendarPath, info, cur: { ics: s.text, etag: s.etag } };
    },
  };
}
/** A probe of one collection after the home (create with a calendarId; the path given as decoded, or null). */
function probe(path: string | null): Flow {
  return {
    old: async ({ w, cal }) => {
      const home = await cal.getHome();
      const p = path ?? decodePathId('k1', 'k1.!');
      resolveResourcePath(home, p, 'calendar');
      return cal.probeCalendar(home, p, w.t.cfg);
    },
    neu: async ({ w, conn }) => infoOf(w, await conn.probeCalendar(path ?? ''), path ?? ''),
  };
}

const ms = (inner: string): string => `<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/">${inner}</d:multistatus>`;
const resp = (href: string, props: string, status = '200 OK'): string => `<d:response><d:href>${href}</d:href><d:propstat><d:prop>${props}</d:prop><d:status>HTTP/1.1 ${status}</d:status></d:propstat></d:response>`;
const calProps = (name: string): string => `<d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>${name}</d:displayname>`;
const answer = (method: string, path: string, body: string) => (dav: FakeDav): void => {
  dav.route(method, path, () => new Response(body, { status: 207, headers: { 'Content-Type': XML } }));
};
const both = (...fs: ((dav: FakeDav) => void)[]) => (dav: FakeDav): void => { for (const f of fs) f(dav); };

// =====================================================================================================================

describe('the connector source rules', () => {
  it('src/connectors/caldav/index.ts and src/connectors/icloud-calendar/index.ts have zero findings under C0 to C17', () => {
    expect(CALDAV_SOURCE.length).toBeGreaterThan(1000);
    expect(ICLOUD_SOURCE.length).toBeGreaterThan(300);
    expect(connectorRulesAll('src/connectors/caldav/index.ts', CALDAV_SOURCE)).toEqual([]);
    expect(connectorRulesAll('src/connectors/icloud-calendar/index.ts', ICLOUD_SOURCE)).toEqual([]);
  });

  it('the two protocol modules they import are connector-safe by computation (value imports stay in the safe base)', () => {
    expect(SAFE_PROTOCOLS.has('src/protocols/dav/caldav')).toBe(true);
    expect(SAFE_PROTOCOLS.has('src/protocols/dav/connector-io')).toBe(true);
  });
});

describe('the definitions: declarations by identity, the declared limits, capabilities and create without I/O', () => {
  it('each connector holds its own declaration, whose limits carry the per-call request ceiling 1000 (one source: the manifest)', () => {
    expect(caldavConnector.decl).toBe(caldav);
    expect(icloudCalendarConnector.decl).toBe(icloudCalendar);
    for (const d of [caldav, icloudCalendar]) expect(d.limits).toEqual({ concurrency: 1, requestMs: 20_000, maxResponseBytes: 8_388_608, requestsPerCall: 1000 });
  });

  it('capabilities are a copy of the base list, with no request; create does no I/O', async () => {
    const w = await world({});
    const th = testHandles(w, icloudCalendarConnector, {});
    const caps = await icloudCalendarConnector.capabilities(th.h);
    expect(caps).toEqual(icloudCalendar.baseCapabilities);
    expect(caps).not.toBe(icloudCalendar.baseCapabilities);
    const conn = icloudCalendarConnector.create(th.h) as CalendarConnector;
    expect(Object.keys(conn).sort()).toEqual(['containerOf', 'createEvent', 'deleteEvent', 'listCalendars', 'probeCalendar', 'putEvent', 'queryEvents', 'snapshot']);
    expect(Object.isFrozen(conn)).toBe(true);
    expect(await caldavImpl({ baseCapabilities: ['cal.respond'], davPreset: () => null }).capabilities(th.h)).toEqual(['cal.respond']);
    expect([w.sent, w.t.state.calls, th.requests, th.cacheKeys, th.events]).toEqual([[], [], [], [], []]);
  });
});

describe('listCalendars equals the old withHome(listCalendarsAt)', () => {
  it('cold, valid and stale caches: the same requests, cache calls and entries; at most 4 requests', async () => {
    let c = await compare({}, LIST);
    expect(wire(c.old)).toEqual(['PROPFIND caldav.icloud.com/', 'PROPFIND caldav.icloud.com/123/principal/', 'PROPFIND p42-caldav.icloud.com/123/calendars/']);
    expect(c.result).toEqual({ ok: [
      { local: '/123/calendars/home/', name: 'Home', color: '#1BADF8FF', order: 2, readOnly: false, sharedByProps: false },
      { local: '/123/calendars/ro/', name: 'Read only', color: null, order: null, readOnly: true, sharedByProps: false },
      { local: '/123/calendars/shared/', name: 'Shared', color: null, order: null, readOnly: false, sharedByProps: true },
      { local: '/123/calendars/unnamed/', name: 'unnamed', color: null, order: null, readOnly: false, sharedByProps: false },
      { local: '/123/calendars/work/', name: 'Work', color: '#FF0000', order: 1, readOnly: false, sharedByProps: false },
    ] });
    c = await compare({ cache: cacheValue(HOME) }, LIST);
    expect(wire(c.old)).toEqual(['PROPFIND p42-caldav.icloud.com/123/calendars/']);
    expect(methods(c.old).filter((x) => x.startsWith('cache'))).toEqual(['cacheGet', 'cacheGet']);
    c = await compare({ cache: cacheValue(STALE) }, LIST);
    expect(wire(c.old)).toEqual([
      'PROPFIND p42-caldav.icloud.com/999/calendars/', 'PROPFIND caldav.icloud.com/', 'PROPFIND caldav.icloud.com/123/principal/',
      'PROPFIND p42-caldav.icloud.com/123/calendars/',
    ]);
    expect(methods(c.old).filter((x) => x.startsWith('cache'))).toEqual(['cacheGet', 'cacheGet', 'cacheDelete', 'cacheGet', 'cachePut']);
    // A failed delete reuses the stale home without discovery: the listing fails again, as before.
    c = await compare({ cache: cacheValue(STALE), fail: [['cacheDelete', 1]] }, LIST);
    expect(c.result).toEqual({ error: { code: 'not_found', detail: {} } });
    expect(wire(c.old)).toEqual(['PROPFIND p42-caldav.icloud.com/999/calendars/', 'PROPFIND p42-caldav.icloud.com/999/calendars/']);
    // Every cache operation failing once costs only a rediscovery.
    await compare({ cache: cacheValue(HOME), fail: [['cacheGet', 2], ['cachePut', 1]] }, LIST);
  });

  it('iCloud\'s full listing: inbox, outbox, notifications, reminders and foreign or traversal hrefs dropped; sharing, colour, order', async () => {
    const c = await compare({ cache: cacheValue(HOME), dav: (d) => { d.fixture('PROPFIND', '/123/calendars/', CALENDARS_PROPFIND, { depth: '1' }); } }, LIST);
    expect((c.result as { ok: CalendarEntryDto[] }).ok.map((e) => e.name)).toEqual(expect.arrayContaining(['Home', 'Family', 'Holidays', 'Read only']));
  });

  it('a repeated path is dropped; the server\'s order is kept; skipped hrefs are one event and one line per answer', async () => {
    const body = ms(resp('/123/calendars/b/', calProps('B')) + resp('../evil/', calProps('X')) + resp('/123/calendars/a/', calProps('A'))
      + resp('/123/calendars/b/', calProps('B again')) + resp('', calProps('Y')) + resp('https://p42-caldav.icloud.com/123/calendars/c/', calProps('C'))
      + resp('https://p9-caldav.icloud.com/123/calendars/d/', calProps('D')) + resp('/123/calendars/x', calProps('no slash')));
    const c = await compare({ cache: cacheValue(HOME), dav: answer('PROPFIND', '/123/calendars/', body) }, LIST);
    expect((c.result as { ok: CalendarEntryDto[] }).ok.map((e) => [e.local, e.name])).toEqual([
      ['/123/calendars/b/', 'B'], ['/123/calendars/a/', 'A'], ['/123/calendars/c/', 'C'],
    ]);
    expect(c.th.events).toEqual([{ code: 'skip_malformed', fields: { route: 'home-list', count: 2 } }]);
    expect(skipLines(c.old)).toEqual(['{"level":"warn","event":"upstream","reason":"href_skipped","count":2}']);
    // No skipped href: no event.
    expect((await compare({ cache: cacheValue(HOME) }, LIST)).th.events).toEqual([]);
  });

  it('a later listCalendars on the same instance reuses the home: no cache read, no discovery, no retry', async () => {
    const w = await world({ cache: cacheValue(HOME) });
    const th = testHandles(w, icloudCalendarConnector, {});
    const conn = icloudCalendarConnector.create(th.h) as CalendarConnector;
    await conn.containerOf(EV);
    await conn.listCalendars();
    expect(cacheReads(w)).toBe(1);
    expect(wire(w)).toEqual(['PROPFIND p42-caldav.icloud.com/123/calendars/']);
  });
});

describe('queryEvents equals the old queryEvents in the list_events flow (one listing, then one query per calendar)', () => {
  it('every event calendar is queried at the home the listing ended with: 4 + N requests at most', async () => {
    let c = await compare({}, listEvents());
    expect(wire(c.old).filter((x) => x.startsWith('REPORT'))).toEqual([
      'REPORT p42-caldav.icloud.com/123/calendars/home/', 'REPORT p42-caldav.icloud.com/123/calendars/ro/', 'REPORT p42-caldav.icloud.com/123/calendars/shared/',
      'REPORT p42-caldav.icloud.com/123/calendars/unnamed/', 'REPORT p42-caldav.icloud.com/123/calendars/work/',
    ]);
    c = await compare({ cache: cacheValue(STALE) }, listEvents());
    expect(c.old.dav.requests.length).toBe(4 + 5);
    expect(cacheReads(c.neu)).toBe(3);
  });

  it('only resources directly inside the queried calendar, with a valid .ics href and calendar data, in server order; repeats kept', async () => {
    const data = escapeXml(PLAIN);
    const body = ms(
      resp('/123/calendars/home/a.ics', `<d:getetag>"e1"</d:getetag><c:calendar-data>${data}</c:calendar-data>`)
      + resp('/123/calendars/home/note.txt', '<c:calendar-data>txt</c:calendar-data>')
      + resp('/123/calendars/home/sub/deep.ics', '<c:calendar-data>deep</c:calendar-data>')
      + resp('/123/calendars/work/w2.ics', '<c:calendar-data>sibling</c:calendar-data>')
      + resp('/123/calendars/home/nodata.ics', '<d:getetag>"e9"</d:getetag>')
      + resp('/123/calendars/home/gone.ics', '<c:calendar-data>x</c:calendar-data>', '404 Not Found')
      + resp('/123/calendars/home/weak.ics', '<d:getetag>W/"w1"</d:getetag><c:calendar-data>  untrimmed\n </c:calendar-data>')
      + resp('/123/calendars/home/blank-tag.ics', '<d:getetag>  </d:getetag><c:calendar-data></c:calendar-data>')
      + resp('/123/calendars/home/a.ics', '<c:calendar-data>repeat</c:calendar-data>')
      + resp('https://p42-caldav.icloud.com/123/calendars/home/abs.ics', '<c:calendar-data>absolute</c:calendar-data>')
      + resp('https://p9-caldav.icloud.com/123/calendars/home/foreign.ics', '<c:calendar-data>foreign</c:calendar-data>')
      + resp('/123/calendars/home/UPPER.ICS', '<c:calendar-data>upper</c:calendar-data>')
      + resp('../x.ics', '<c:calendar-data>skipped</c:calendar-data>')
      + resp('/123/calendars/home/', '<c:calendar-data>the collection</c:calendar-data>')
      + resp('/123/calendars/home/.ics', '<c:calendar-data>no name</c:calendar-data>'),
    );
    const c = await compare({ cache: cacheValue(HOME), dav: answer('REPORT', CAL, body) }, listEvents());
    const home = (c.result as { ok: { cal: string; rs: { local: string; etag: string | null; ics: string }[] }[] }).ok.find((x) => x.cal === CAL)!;
    expect(home.rs.map((r) => [r.local, r.etag, r.ics])).toEqual([
      [EV, '"e1"', PLAIN], ['/123/calendars/home/weak.ics', '"w1"', '  untrimmed\n '], ['/123/calendars/home/blank-tag.ics', null, ''],
      [EV, null, 'repeat'], ['/123/calendars/home/abs.ics', null, 'absolute'], ['/123/calendars/home/UPPER.ICS', null, 'upper'],
      // The old name rule measures '.ics' against the path after the HOME ('home/.ics'), so a bare '.ics' name is kept.
      ['/123/calendars/home/.ics', null, 'no name'],
    ]);
    expect(c.th.events).toEqual([{ code: 'skip_malformed', fields: { route: 'events-query', count: 1 } }]);
  });

  it('an href spelling the calendar differently (%40 against @) is dropped, as before; a vanished calendar is not_found', async () => {
    const body = ms(resp('/123/calendars/a@b/x.ics', '<c:calendar-data>spelled</c:calendar-data>') + resp('/123/calendars/a%40b/y.ics', '<c:calendar-data>same</c:calendar-data>'));
    const c = await compare({
      cache: cacheValue(HOME),
      dav: both((d) => { d.addCalendar('/123/calendars/a%40b/', { displayname: 'At' }); }, answer('REPORT', '/123/calendars/a%40b/', body),
        (d) => { d.inject({ method: 'REPORT', path: '/123/calendars/work/', status: 404 }); }),
    }, listEvents());
    const out = (c.result as { ok: { cal: string; rs?: { local: string }[]; vanished?: boolean }[] }).ok;
    expect(out.find((x) => x.cal === '/123/calendars/a%40b/')!.rs!.map((r) => r.local)).toEqual(['/123/calendars/a%40b/y.ics']);
    expect(out.find((x) => x.cal === '/123/calendars/work/')!.vanished).toBe(true);
  });

  it('a calendar path the home does not hold is invalid_input{calendarId} after the home, before any request', async () => {
    for (const bad of ['', '/999/calendars/x/', '/123/calendars/x', '/123/calendars/', 'relative/']) {
      const c = await compare({ cache: cacheValue(HOME) }, {
        old: async ({ cal }) => cal.queryEvents(await cal.getHome(), bad, START, END),
        neu: async ({ conn }) => conn.queryEvents(bad, START, END),
      });
      expect(c.result, bad).toEqual({ error: { code: 'invalid_input', detail: { field: 'calendarId' } } });
      expect([cacheReads(c.neu), c.neu.dav.requests.length], bad).toEqual([1, 0]);
    }
  });
});

describe('containerOf, probeCalendar and snapshot equal the old get_event steps', () => {
  it('cold and cached: the home once, the probe, the GET; at most 4 requests; the recorded body and strong tag are the old GET\'s', async () => {
    let c = await compare({}, getEvent(EV));
    expect(wire(c.old)).toEqual([
      'PROPFIND caldav.icloud.com/', 'PROPFIND caldav.icloud.com/123/principal/', 'PROPFIND p42-caldav.icloud.com/123/calendars/home/',
      'GET p42-caldav.icloud.com/123/calendars/home/a.ics',
    ]);
    expect(cacheReads(c.neu)).toBe(1);
    expect(last(c.th)).toEqual({ text: PLAIN, etag: '"e1"', host: 'p42-caldav.icloud.com', path: EV });
    c = await compare({ cache: cacheValue(HOME), etagStyle: 'weak-get' }, getEvent(EV));
    expect(c.old.dav.requests.length).toBe(2);
    expect(last(c.th).etag).toBe('"e1"');
    // An event the server does not have: not_found from the GET, as before.
    c = await compare({ cache: cacheValue(HOME) }, getEvent('/123/calendars/home/missing.ics'));
    expect(c.result).toEqual({ error: { code: 'not_found', detail: {} } });
  });

  it('an id that does not decode (\'\') or a path the home does not hold is invalid_input{eventId}, after the home and before any request', async () => {
    for (const bad of [null, '/999/calendars/home/a.ics', '/123/calendars/home/a.txt', '/123/calendars/a.ics', '/123/calendars/home/', '/123/calendars/home/../a.ics']) {
      for (const seed of [{ cache: cacheValue(HOME) }, {}] as const) {
        const c = await compare(seed, getEvent(bad));
        expect(c.result, String(bad)).toEqual({ error: { code: 'invalid_input', detail: { field: 'eventId' } } });
        expect(cacheReads(c.neu)).toBe(1);
        expect(c.neu.dav.requests.length).toBe('cache' in seed ? 0 : 2);
      }
    }
  });

  it('the probe: the matching href, else a lone response spelled differently; anything else not_found; skipped hrefs reported first', async () => {
    const at = '/123/calendars/a%40b/';
    const cases: readonly [string, (d: FakeDav) => void, string][] = [
      ['exact', (d) => { d.addCalendar(at, { displayname: 'At' }); }, 'ok'],
      ['lone, spelled with @', answer('PROPFIND', at, ms(resp('/123/calendars/a@b/', calProps('At')))), 'ok'],
      ['lone, absolute', answer('PROPFIND', at, ms(resp('https://p42-caldav.icloud.com/123/calendars/a@b/', calProps('At')))), 'ok'],
      ['two, the second matching', answer('PROPFIND', at, ms(resp('/123/calendars/other/', calProps('Other')) + resp(at, calProps('At')))), 'ok'],
      ['two, none matching', answer('PROPFIND', at, ms(resp('/123/calendars/x/', calProps('X')) + resp('/123/calendars/y/', calProps('Y')))), 'not_found'],
      ['lone, not a calendar', answer('PROPFIND', at, ms(resp(at, '<d:resourcetype><d:collection/></d:resourcetype>'))), 'not_found'],
      ['lone, foreign', answer('PROPFIND', at, ms(resp('https://p9-caldav.icloud.com/123/calendars/a@b/', calProps('At')))), 'not_found'],
      ['only skipped', answer('PROPFIND', at, ms(resp('../a/', calProps('At')))), 'not_found'],
      ['skipped, then lone', answer('PROPFIND', at, ms(resp('//x/', calProps('X')) + resp('/123/calendars/a@b/', calProps('At')))), 'ok'],
      ['empty', answer('PROPFIND', at, ms('')), 'not_found'],
    ];
    for (const [name, dav, expected] of cases) {
      const c = await compare({ cache: cacheValue(HOME), dav }, probe(at));
      expect('ok' in c.result ? 'ok' : (c.result as { error: { code: string } }).error.code, name).toBe(expected);
      if (name.includes('skipped')) expect(c.th.events, name).toEqual([{ code: 'skip_malformed', fields: { route: 'calendar-probe', count: 1 } }]);
      else expect(c.th.events, name).toEqual([]);
    }
    for (const notCalendar of ['/123/calendars/plain/', '/123/calendars/inbox/', '/123/calendars/todo/', '/123/calendars/none/']) {
      const c = await compare({ cache: cacheValue(HOME) }, probe(notCalendar));
      expect(c.result, notCalendar).toEqual({ error: { code: 'not_found', detail: {} } });
    }
    for (const bad of [null, '/123/calendars/home', '/999/calendars/x/', '/123/calendars/']) {
      const c = await compare({ cache: cacheValue(HOME) }, probe(bad));
      expect(c.result, String(bad)).toEqual({ error: { code: 'invalid_input', detail: { field: 'calendarId' } } });
      expect(c.neu.dav.requests.length).toBe(0);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The writes

const NEW_EV = `${CAL}${UID}.ics`;
const EDITED = PLAIN.replace('SUMMARY:Gym', 'SUMMARY:Gym moved');

/** create_event with a calendarId: the home, the probe, the create. */
function createWith(calPath: string | null, uid = UID, ics = PLAIN): Flow {
  return {
    old: async ({ w, cal }) => {
      const home = await cal.getHome();
      const p = calPath ?? decodePathId('k1', 'k1.!');
      resolveResourcePath(home, p, 'calendar');
      const info = await cal.probeCalendar(home, p, w.t.cfg);
      const res = await cal.createEvent(home, p, uid, ics);
      return { info, res: { local: res.path, etag: res.etag } };
    },
    neu: async ({ w, conn }) => {
      const p = calPath ?? '';
      const info = infoOf(w, await conn.probeCalendar(p), p);
      return { info, res: await conn.createEvent!(p, uid, ics) };
    },
  };
}
/** create_event without a calendarId: the listing (withHome), the default calendar, the probe at the listing's home, the create. */
function createDefault(uid = UID, ics = PLAIN): Flow {
  const pick = (w: World, entries: CalendarEntry[]): string => {
    const def = toCalendarInfos(entries, w.t.cfg).find((c) => c.isDefault);
    if (def === undefined) throw new BridgeError('invalid_input', { field: 'calendarId' });
    return decodePathId('k1', def.id);
  };
  return {
    old: async ({ w, cal }) => {
      const listed = await withHome(w.client, 'caldav', w.t.state, async (h) => ({ h, entries: await cal.listCalendarsAt(h) }));
      const p = pick(w, listed.entries);
      const info = await cal.probeCalendar(listed.h, p, w.t.cfg);
      const res = await cal.createEvent(listed.h, p, uid, ics);
      return { info, res: { local: res.path, etag: res.etag } };
    },
    neu: async ({ w, conn }) => {
      const p = pick(w, (await conn.listCalendars()).map(entryOf));
      const info = infoOf(w, await conn.probeCalendar(p), p);
      return { info, res: await conn.createEvent!(p, uid, ics) };
    },
  };
}
/** update / respond / delete one instance (old readForWrite + commitEdit's PUT), or delete all: the home, the id, the probe,
 *  the GET, then the write with the GET's tag (or `tag` given the GET's tag). */
function write(kind: 'put' | 'delete', path: string, tag: (got: string | null) => string = (g) => g ?? '', ics = EDITED): Flow {
  return {
    old: async ({ w, cal }) => {
      const home = await cal.getHome();
      resolveResourcePath(home, path, 'event');
      const info = await cal.probeCalendar(home, oldParentCollection(path), w.t.cfg);
      const cur = await cal.getEvent(home, path);
      const res = kind === 'put' ? await cal.putEvent(home, path, ics, tag(cur.etag)) : (await cal.deleteEvent(home, path, tag(cur.etag)), null);
      return { info, cur, res };
    },
    neu: async ({ w, conn, th }) => {
      const p = await conn.containerOf(path);
      const info = infoOf(w, await conn.probeCalendar(p), p);
      expect(await conn.snapshot(path)).toBeNull();
      const s = last(th);
      const res = kind === 'put' ? await conn.putEvent!(path, ics, tag(s.etag)) : await conn.deleteEvent!(path, tag(s.etag));
      return { info, cur: { ics: s.text, etag: s.etag }, res };
    },
  };
}
/** A write on its own, after nothing but the home (the refusals that send nothing). */
function bare(kind: 'put' | 'delete' | 'create', path: string, tagOrUid: string): Flow {
  return {
    old: async ({ cal }) => {
      const home = await cal.getHome();
      if (kind === 'put') return cal.putEvent(home, path, EDITED, tagOrUid);
      if (kind === 'delete') return (await cal.deleteEvent(home, path, tagOrUid), null);
      const r = await cal.createEvent(home, path, tagOrUid, PLAIN);
      return { local: r.path, etag: r.etag };
    },
    neu: async ({ conn }) => (kind === 'put' ? conn.putEvent!(path, EDITED, tagOrUid) : kind === 'delete' ? conn.deleteEvent!(path, tagOrUid)
      : conn.createEvent!(path, tagOrUid, PLAIN)),
  };
}

describe('createEvent equals the old createEvent (If-None-Match: *, then the ETag lookup only for an ABSENT header)', () => {
  it('with a calendarId: 5 requests at most (cold, no ETag on the PUT); the tag in strong form; the old body bytes on the wire', async () => {
    let c = await compare({ omitPutEtag: true }, createWith(CAL));
    expect(wire(c.old)).toEqual([
      'PROPFIND caldav.icloud.com/', 'PROPFIND caldav.icloud.com/123/principal/', `PROPFIND p42-caldav.icloud.com${CAL}`, `PUT p42-caldav.icloud.com${NEW_EV}`,
      `PROPFIND p42-caldav.icloud.com${NEW_EV}`,
    ]);
    expect(c.result).toMatchObject({ ok: { res: { local: NEW_EV, etag: '"e5"' } } });
    expect(c.old.sent.find((s) => s.method === 'PUT')!.headers).toBe('{"Content-Type":"text/calendar; charset=utf-8","If-None-Match":"*"}');
    c = await compare({ cache: cacheValue(HOME), etagStyle: 'weak-all' }, createWith(CAL));
    expect(c.result).toMatchObject({ ok: { res: { local: NEW_EV, etag: '"e5"' } } });
    expect(c.old.dav.requests.length).toBe(2);
    c = await compare({ cache: cacheValue(HOME), etagStyle: 'weak-all', omitPutEtag: true }, createWith(CAL));
    expect(c.result).toMatchObject({ ok: { res: { local: NEW_EV, etag: '"e5"' } } });
  });

  it('without a calendarId: the listing\'s home and default calendar; 7 requests at most (stale cache, no ETag on the PUT)', async () => {
    const c = await compare({ cache: cacheValue(STALE), omitPutEtag: true }, createDefault());
    expect(c.old.dav.requests.length).toBe(7);
    expect(cacheReads(c.neu)).toBe(3);
    expect(c.result).toMatchObject({ ok: { res: { local: `/123/calendars/work/${UID}.ics` } } });
  });

  it('the UID check (36 of A-F, 0-9, -) refuses before any request, after the home; an invalid calendar path is invalid_input{eventId}', async () => {
    for (const uid of ['', 'bad', UID.toLowerCase(), `${UID}0`, UID.slice(1), `${UID.slice(0, 35)}G`, `${UID.slice(0, 35)}\n`, `${UID}\n`]) {
      const c = await compare({ cache: cacheValue(HOME) }, bare('create', CAL, uid));
      expect(c.result, JSON.stringify(uid)).toEqual({ error: { code: 'internal', detail: {} } });
      expect([cacheReads(c.neu), c.neu.dav.requests.length]).toEqual([1, 0]);
    }
    for (const calPath of ['/999/calendars/x/', 'relative/', '/123/calendars/']) {
      const c = await compare({ cache: cacheValue(HOME) }, bare('create', calPath, UID));
      expect(c.result, calPath).toEqual({ error: { code: 'invalid_input', detail: { field: 'eventId' } } });
    }
  });

  it('never overwrites: an existing name is conflict (412); a read-only calendar is readonly_calendar (403); the transport\'s errors pass', async () => {
    let c = await compare({ cache: cacheValue(HOME), dav: (d) => { d.putResource(NEW_EV, PLAIN); } }, createWith(CAL));
    expect(c.result).toEqual({ error: { code: 'conflict', detail: {} } });
    c = await compare({ cache: cacheValue(HOME) }, createWith('/123/calendars/ro/'));
    expect(c.result).toEqual({ error: { code: 'readonly_calendar', detail: {} } });
    c = await compare({ cache: cacheValue(HOME), dav: (d) => { d.inject({ method: 'PUT', network: 'before' }); } }, createWith(CAL));
    expect(c.result).toEqual({ error: { code: 'outcome_unknown', detail: {} } });
    c = await compare({ cache: cacheValue(HOME), dav: (d) => { d.inject({ method: 'PUT', status: 413 }); } }, createWith(CAL));
    expect(c.result).toEqual({ error: { code: 'too_large', detail: {} } });
  });

  it('the ETag lookup tolerates every failure (null), takes the first tag of ANY response, and reports its skipped hrefs once', async () => {
    const lookupAt = { method: 'PROPFIND', path: NEW_EV } as const;
    const cases: readonly [string, (d: FakeDav) => void, string | null][] = [
      ['not found', (d) => { d.inject({ ...lookupAt, status: 404 }); }, null],
      ['server errors to the end (Retry-After: 0)', (d) => { d.inject({ ...lookupAt, status: 500, headers: { 'Retry-After': '0' }, times: 4 }); }, null],
      ['network to the end', (d) => { d.inject({ ...lookupAt, network: 'before', times: 4 }); }, null],
      ['not XML', answer('PROPFIND', NEW_EV, 'not xml'), null],
      ['not a multistatus', answer('PROPFIND', NEW_EV, '<d:error xmlns:d="DAV:"/>'), null],
      ['no getetag', answer('PROPFIND', NEW_EV, ms(resp(NEW_EV, '<d:displayname>x</d:displayname>'))), null],
      ['the tag of another href, after a response without one', answer('PROPFIND', NEW_EV, ms(resp(NEW_EV, '<d:getetag> </d:getetag>') + resp('/123/calendars/work/w.ics', '<d:getetag>W/"other"</d:getetag>'))), '"other"'],
      ['a skipped href, then the tag', answer('PROPFIND', NEW_EV, ms(resp('../x.ics', '<d:getetag>"s"</d:getetag>') + resp(NEW_EV, '<d:getetag>"t"</d:getetag>'))), '"t"'],
    ];
    for (const [name, dav, etag] of cases) {
      const c = await compare({ cache: cacheValue(HOME), omitPutEtag: true, dav }, createWith(CAL));
      expect(c.result, name).toMatchObject({ ok: { res: { local: NEW_EV, etag } } });
      expect(c.th.events, name).toEqual(name.startsWith('a skipped') ? [{ code: 'skip_malformed', fields: { route: 'event-etag', count: 1 } }] : []);
    }
  });

  it('an EMPTY ETag header is the empty string and no lookup; a lone surrogate in the body reaches the wire as the old transport sent it', async () => {
    let c = await compare({ cache: cacheValue(HOME), dav: (d) => { d.route('PUT', NEW_EV, () => new Response(null, { status: 201, headers: { ETag: '' } })); } }, createWith(CAL));
    expect(c.result).toMatchObject({ ok: { res: { local: NEW_EV, etag: '' } } });
    expect(wire(c.old).filter((x) => x.startsWith('PROPFIND'))).toEqual([`PROPFIND p42-caldav.icloud.com${CAL}`]);
    const lone = PLAIN.replace('SUMMARY:Gym', 'SUMMARY:Gym \ud800 time');
    c = await compare({ cache: cacheValue(HOME) }, createWith(CAL, UID, lone));
    expect(c.neu.sent.find((s) => s.method === 'PUT')!.body).toEqual([...new TextEncoder().encode(lone)]);
    expect(c.result).toMatchObject({ ok: { res: { local: NEW_EV } } });
  });
});

describe('putEvent and deleteEvent equal the old writes (the path first, then the tag; If-Match in strong form)', () => {
  it('update: 6 requests at most (cold, no ETag on the PUT); If-Match is the GET\'s tag in strong form; the new tag as for create', async () => {
    let c = await compare({ omitPutEtag: true }, write('put', EV));
    expect(wire(c.old)).toEqual([
      'PROPFIND caldav.icloud.com/', 'PROPFIND caldav.icloud.com/123/principal/', `PROPFIND p42-caldav.icloud.com${CAL}`, `GET p42-caldav.icloud.com${EV}`,
      `PUT p42-caldav.icloud.com${EV}`, `PROPFIND p42-caldav.icloud.com${EV}`,
    ]);
    expect(cacheReads(c.neu)).toBe(1);
    expect(c.old.sent.find((s) => s.method === 'PUT')!.headers).toBe('{"Content-Type":"text/calendar; charset=utf-8","If-Match":"\\"e1\\""}');
    c = await compare({ cache: cacheValue(HOME), etagStyle: 'weak-all' }, write('put', EV));
    expect(c.result).toMatchObject({ ok: { cur: { etag: '"e1"' }, res: { etag: '"e5"' } } });
    // A weak form of the client's tag is sent strong, as the old client did.
    c = await compare({ cache: cacheValue(HOME) }, write('put', EV, () => 'W/"e1"'));
    expect(c.result).toMatchObject({ ok: { res: { etag: '"e5"' } } });
    expect(c.neu.sent.find((s) => s.method === 'PUT')!.headers).toBe('{"Content-Type":"text/calendar; charset=utf-8","If-Match":"\\"e1\\""}');
  });

  it('a stale tag is conflict (412), never swallowed; a read-only calendar is readonly_calendar; network on a write is outcome_unknown', async () => {
    let c = await compare({ cache: cacheValue(HOME) }, write('put', EV, () => '"e999"'));
    expect(c.result).toEqual({ error: { code: 'conflict', detail: {} } });
    c = await compare({ cache: cacheValue(HOME) }, write('delete', EV, () => '"e999"'));
    expect(c.result).toEqual({ error: { code: 'conflict', detail: {} } });
    c = await compare({ cache: cacheValue(HOME) }, write('put', '/123/calendars/ro/r.ics'));
    expect(c.result).toEqual({ error: { code: 'readonly_calendar', detail: {} } });
    c = await compare({ cache: cacheValue(HOME), dav: (d) => { d.inject({ method: 'PUT', network: 'after' }); } }, write('put', EV));
    expect(c.result).toEqual({ error: { code: 'outcome_unknown', detail: {} } });
  });

  it('delete all: 5 requests at most (cold); If-Match is the GET\'s tag in strong form', async () => {
    const c = await compare({ etagStyle: 'weak-get' }, write('delete', EV));
    expect(c.old.dav.requests.length).toBe(5);
    expect(c.old.sent[c.old.sent.length - 1]).toMatchObject({ method: 'DELETE', headers: '{"If-Match":"\\"e1\\""}' });
    expect(c.result).toMatchObject({ ok: { res: null } });
    expect(c.old.dav.resources.has(EV)).toBe(false);
  });

  it('an empty tag (untrimmed) or `*` (trimmed) is refused before any request; an invalid path is refused first', async () => {
    for (const kind of ['put', 'delete'] as const) {
      for (const tag of ['', '*', ' * ', '\t*\n']) {
        const c = await compare({ cache: cacheValue(HOME) }, bare(kind, EV, tag));
        expect(c.result, `${kind} ${JSON.stringify(tag)}`).toEqual({ error: { code: 'internal', detail: {} } });
        expect([cacheReads(c.neu), c.neu.dav.requests.length, c.neu.t.state.calls.length]).toEqual([1, 0, 1]);
      }
      // A tag of spaces only is not empty untrimmed and not `*` trimmed: the old client sent it (and the server refused it with
      // 412). The connector forms the same header (the strong form of the tag, verbatim), and the route checker refuses that
      // value before the wire (rule header_value_whitespace). Unreachable: the tag is the snapshot GET's ETag header, which
      // the runtime has already trimmed, and the category refuses a missing one.
      const o = await world({ cache: cacheValue(HOME) });
      await expect(bare(kind, EV, '   ').old({ w: o, cal: new CalDav(o.client, () => discoverHome(o.client, 'caldav', o.t.state)) }))
        .rejects.toMatchObject({ code: 'conflict' });
      expect(o.sent.map((s) => s.headers)).toEqual([kind === 'put' ? '{"Content-Type":"text/calendar; charset=utf-8","If-Match":"   "}' : '{"If-Match":"   "}']);
      const w = await world({ cache: cacheValue(HOME) });
      const th = testHandles(w, icloudCalendarConnector, {});
      const conn = icloudCalendarConnector.create(th.h) as CalendarConnector;
      await expect(kind === 'put' ? conn.putEvent!(EV, EDITED, '   ') : conn.deleteEvent!(EV, '   ')).rejects.toMatchObject({ code: 'internal', detail: { reason: 'route_refused' } });
      expect(th.refusals).toEqual([`event-${kind} header_value_whitespace`]);
      expect(th.requests.map((r) => r.route)).toEqual([`event-${kind}`]);
      expect(w.sent).toEqual([]);
      for (const bad of ['', '/123/calendars/home/', '/999/calendars/home/a.ics']) {
        const c = await compare({ cache: cacheValue(HOME) }, bare(kind, bad, '*'));
        expect(c.result, `${kind} ${bad}`).toEqual({ error: { code: 'invalid_input', detail: { field: 'eventId' } } });
      }
    }
  });
});

describe('the skipped-entries event and the response text', () => {
  it('exactly one event per answer whose parse skipped hrefs, in order, with the answer\'s route; none otherwise', async () => {
    const skip = (path: string, body: string, depth: '0' | '1') => (d: FakeDav): void => { d.fixture('PROPFIND', path, body, { depth }); };
    const c = await compare({
      dav: both(
        skip('/', ms(resp('../a', '<d:displayname>a</d:displayname>') + resp('/', '<d:current-user-principal><d:href>/123/principal/</d:href></d:current-user-principal>')), '0'),
        skip('/123/principal/', ms(resp('', '<d:displayname>a</d:displayname>') + resp('//b/', '<d:displayname>b</d:displayname>')
          + resp('/123/principal/', '<c:calendar-home-set><d:href>https://p42-caldav.icloud.com/123/calendars/</d:href></c:calendar-home-set>')), '0'),
      ),
    }, getEvent(EV));
    expect(c.th.events).toEqual([
      { code: 'skip_malformed', fields: { route: 'principal', count: 1 } }, { code: 'skip_malformed', fields: { route: 'home-set', count: 2 } },
    ]);
    expect(skipLines(c.old)).toHaveLength(2);
    expect((await compare({}, getEvent(EV))).th.events).toEqual([]);
    expect((await compare({ omitPutEtag: true }, write('put', EV))).th.events).toEqual([]);
  });

  it('a body whose text begins with byte-order marks is parsed exactly as the old client parsed it (no second removal)', async () => {
    const listing = (marks: number) => (d: FakeDav): void => {
      d.route('PROPFIND', '/123/calendars/', () => new Response(`${String.fromCharCode(0xfeff).repeat(marks)}<?xml version="1.0" encoding="UTF-8"?>\n${ms(resp(CAL, calProps('Home')))}`,
        { status: 207, headers: { 'Content-Type': XML } }));
    };
    const outcomes: unknown[] = [];
    for (const marks of [0, 1, 2, 3]) outcomes.push((await compare({ cache: cacheValue(HOME), dav: listing(marks) }, LIST)).result);
    // The transport removes one mark; whatever the parser then makes of the rest, both sides make the same of it.
    expect(outcomes[0]).toMatchObject({ ok: [{ local: CAL }] });
    expect(outcomes[1]).toMatchObject({ ok: [{ local: CAL }] });
  });
});

describe('the generic CalDAV connector (bound to nothing live) over the binding\'s root setting', () => {
  const settings = { root: 'https://caldav.icloud.com/', extraHosts: ['p42-caldav.icloud.com'] };

  it('with iCloud as its root and the partition as an extra host, it makes the old requests and answers', async () => {
    await compare({}, getEvent(EV), GENERIC, settings);
    await compare({ cache: cacheValue(STALE), omitPutEtag: true }, createDefault(), GENERIC, settings);
    await compare({}, write('put', EV), GENERIC, { ...settings, root: 'https://caldav.icloud.com' });
  });

  it('its origin rule admits the root\'s host and the extra hosts only; a root that is not an https URL fails internal before any I/O', async () => {
    const w = await world({});
    const th = testHandles(w, GENERIC, { root: 'https://caldav.icloud.com/' });
    const conn = GENERIC.create(th.h) as CalendarConnector;
    await expect(conn.listCalendars()).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'discovery_invalid' } });
    expect(wire(w)).toEqual(['PROPFIND caldav.icloud.com/', 'PROPFIND caldav.icloud.com/123/principal/']);
    for (const root of ['caldav.icloud.com', 'https://caldav.icloud.com/a/../']) {
      const x = await world({});
      const tx = testHandles(x, GENERIC, { root });
      const cx = GENERIC.create(tx.h) as CalendarConnector;
      await expect(cx.listCalendars()).rejects.toMatchObject({ code: 'internal', detail: {} });
      await expect(cx.containerOf(EV)).rejects.toMatchObject({ code: 'internal', detail: {} });
      expect([x.sent, x.t.state.calls], root).toEqual([[], []]);
    }
  });
});
