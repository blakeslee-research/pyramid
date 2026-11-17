// The observe-mode decorator (src/gateway/checked-egress.ts) writes nothing for the calendar requests the new path sends
// (GATEWAY-CONTRACTS C§23.7; any such line is a defect). In production createServices (src/services/registry.ts) hands every
// service a view of `deps` whose egress is the decorator around the real egress (with sctx.log and the config's
// hostname); the calendar facade builds its DavClient on that egress, and from D4c-calendar the calendar call's handles
// send every request through that client (DavClient.send). So every CalDAV request still passes the decorator, AFTER the
// enforcing handle checked it against the same declaration. Over the fake iCloud server, with the real egress, the real
// decorator, the real DavClient and the real handles built as the calendar call entry builds them:
//  - every request a calendar call makes (discovery on the entry host, the home listing, the probe, the query, the
//    snapshot GET, the entity-tag lookup, create, overwrite and delete, a read and a write redirected to another
//    partition, a collection spelled with `%40`) reaches the decorator and produces no observation line;
//  - a request the handle refuses never reaches the decorator: nothing is observed, only the handle's refusal line;
//  - the decorator in this wiring is live (the silence above is not vacuous): a request no declared route accepts, handed
//    to that very decorator, is observed (route_unmatched);
//  - the one exception (C§23.7; settled under the step's no-change rule, no new owner decision): the three legacy
//    spellings R2, R4 and R5, which the calendar call's handles accept, are reported by the decorator, which never
//    passes the option, exactly as today (test/unit/gateway/route-corpus.test.ts section E pins those lines on today's
//    path).
import { describe, expect, it } from 'vitest';
import type { DavHttpRequest, Egress } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { secretFingerprint } from '../../../src/core/secrets';
import type { ConnectorHandles, HttpRequest } from '../../../src/gateway/contract';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { checkedEgress, OBSERVATION_CODES } from '../../../src/gateway/checked-egress';
import { type BasicTransport, createConnectorHandles } from '../../../src/gateway/handles';
import { type CallStateWriter, createCallState } from '../../../src/gateway/inspect';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { bindSettings, checkHost, checkRequest, compileManifest } from '../../../src/gateway/routes';
import { DavClient } from '../../../src/protocols/dav/client';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { FakeCache } from './canary-connector';

const P42 = 'p42-caldav.icloud.com';
const HOME = '/123/calendars/home/';
const E1 = `${HOME}E1.ics`;
const NEW = `${HOME}0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D.ics`;
const XML = 'application/xml; charset=utf-8';
const TYPE = 'text/calendar; charset=utf-8';
const ics = (uid: string): string => `BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//test//EN\r\nBEGIN:VEVENT\r\nUID:${uid}\r\nDTSTAMP:20261116T000000Z\r\n`
  + 'DTSTART:20261120T100000Z\r\nDTEND:20261120T110000Z\r\nSUMMARY:Test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n';

interface Bed {
  readonly t: TestDeps; readonly dav: FakeDav; readonly h: ConnectorHandles<unknown>; readonly state: CallStateWriter;
  /** Every request that reached the decorator ('<method> <url>'). */
  readonly reached: string[];
  /** The decorator itself. */
  readonly decorator: Egress;
}

/** The new calendar path: handles → DavClient.send → the decorator → the real egress → the fake iCloud server. */
function bed(setup?: (dav: FakeDav) => void): Bed {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  for (const c of [HOME, '/123/calendars/a%40b/']) dav.addCalendar(c, { displayname: 'Home' });
  dav.putResource(E1, ics('E1'));
  setup?.(dav);
  const t = createTestDeps({ dav });
  // A fresh checker source per bed, so this file's lines never use up the real source's per-isolate caps.
  const source = { decls: CONNECTOR_DECLS, compileManifest, bindSettings, checkRequest, checkHost };
  const decorator = checkedEgress(t.egress, { log: t.log, publicHostname: t.cfg.hostname, source });
  const reached: string[] = [];
  const spied: Egress = { ...decorator, davFetch: (req: DavHttpRequest) => { reached.push(`${req.method} ${req.url}`); return decorator.davFetch(req); } };
  const client = new DavClient({
    egress: spied, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')),
    log: t.log, sctx: t.sctx,
  });
  const decl = CONNECTOR_DECLS['icloud-calendar'];
  const compiled = compileManifest(decl, t.cfg.hostname);
  if (!compiled.ok) throw new Error('icloud-calendar does not compile');
  const bound = bindSettings(compiled.manifest, {});
  if (!bound.ok) throw new Error('icloud-calendar does not bind');
  const basic: BasicTransport = {
    service: 'caldav',
    davFetch: (req) => client.send(req.method, req.url, req.headers ?? {}, req.body, req.onRedirect !== undefined ? { onRedirect: req.onRedirect } : undefined),
  };
  const state = createCallState();
  const h = createConnectorHandles({
    decl, checker: bound.checker, account: { id: 'icloud', address: 'owner@icloud.com', selfAddresses: ['owner@icloud.com'], timeZone: 'UTC' },
    writable: true, callKind: 'write', settings: {}, transports: { basic }, cache: new FakeCache(), log: t.log, correlationId: t.sctx.correlationId,
    now: () => Date.now(), deadlineAt: t.sctx.deadlineAt, signal: t.sctx.signal, budget: { take: () => true, remaining: 1 }, call: state, davLegacy: true,
  }).handles;
  return { t, dav, h, state, reached, decorator };
}

/** The observation lines the decorator wrote (any of its closed codes). */
const observations = (t: TestDeps): Record<string, string | number>[] =>
  t.records().filter((r) => r.event === 'upstream' && (OBSERVATION_CODES as readonly unknown[]).includes(r.reason));

const propfind = (route: string, path: string, depth: '0' | '1', host?: string): HttpRequest =>
  ({ route, method: 'PROPFIND', path, ...(host !== undefined ? { host } : {}), headers: { depth, 'content-type': XML }, body: '<d:propfind xmlns:d="DAV:"/>' });

describe('the decorator stays silent for every request of the new calendar path', () => {
  it('discovery, listing, probe, query, snapshot, entity-tag lookup, create, overwrite and delete: every request reaches the decorator, no line', async () => {
    const b = bed();
    await b.h.http(propfind('principal', '/', '0'));
    await b.h.http(propfind('home-set', '/123/principal/', '0', P42));
    await b.h.http(propfind('home-list', '/123/calendars/', '1', P42));
    await b.h.http(propfind('calendar-probe', HOME, '0', P42));
    await b.h.http(propfind('calendar-probe', '/123/calendars/a%40b/', '0', P42));
    await b.h.http({
      route: 'events-query', method: 'REPORT', host: P42, path: HOME, headers: { depth: '1', 'content-type': XML },
      body: '<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop></c:calendar-query>',
    });
    await b.h.http({ route: 'event-get', method: 'GET', host: P42, path: E1 });
    await b.h.http(propfind('event-etag', E1, '0', P42));
    b.state.recordOutbound({ kind: 'attendee', mode: 'write', allowed: [], notify: false });
    await b.h.http({ route: 'event-create', method: 'PUT', host: P42, path: NEW, headers: { 'content-type': TYPE, 'if-none-match': '*' }, body: ics('NEW') });
    b.state.snapshotText();
    b.state.markBackedUp();
    const tag = b.state.snapshot()!.recorded.etag!;
    await b.h.http({ route: 'event-put', method: 'PUT', host: P42, path: E1, headers: { 'content-type': TYPE, 'if-match': tag }, body: ics('E1') });
    // A new reading (the PUT changed the tag), backed up, then the delete.
    await b.h.http({ route: 'event-get', method: 'GET', host: P42, path: E1 });
    b.state.snapshotText();
    b.state.markBackedUp();
    await b.h.http({ route: 'event-delete', method: 'DELETE', host: P42, path: E1, headers: { 'if-match': b.state.snapshot()!.recorded.etag! } });
    expect(b.reached.map((r) => r.split(' ')[0])).toEqual(['PROPFIND', 'PROPFIND', 'PROPFIND', 'PROPFIND', 'PROPFIND', 'REPORT', 'GET', 'PROPFIND', 'PUT', 'PUT', 'GET', 'DELETE']);
    expect(observations(b.t)).toEqual([]);
    // Pass-through: everything that reached the decorator reached the real egress, in the same order.
    expect(b.t.egressCalls.map((c) => c.detail)).toEqual(b.reached);
    expect(b.dav.getResource(E1)).toBeUndefined();
  });

  it('a read and a write redirected to another partition: followed, and still no line (the final host is a declared partition)', async () => {
    const b = bed();
    b.dav.redirect({ host: P42, path: E1, to: `https://p43-caldav.icloud.com${E1}`, status: 307, times: 1 });
    await b.h.http({ route: 'event-get', method: 'GET', host: P42, path: E1 });
    b.state.recordOutbound({ kind: 'attendee', mode: 'write', allowed: [], notify: false });
    b.state.snapshotText();
    b.state.markBackedUp();
    b.dav.redirect({ host: P42, path: E1, to: `https://p43-caldav.icloud.com${E1}`, status: 308, times: 1 });
    await b.h.http({ route: 'event-put', method: 'PUT', host: P42, path: E1, headers: { 'content-type': TYPE, 'if-match': b.state.snapshot()!.recorded.etag! }, body: ics('E1') });
    expect(b.dav.requests.map((r) => `${r.method} ${r.host}`)).toEqual(['GET p42-caldav.icloud.com', 'GET p43-caldav.icloud.com', 'PUT p42-caldav.icloud.com', 'PUT p43-caldav.icloud.com']);
    await new Promise((r) => setTimeout(r, 0));   // the decorator's response-side check runs after the call returned
    expect(observations(b.t)).toEqual([]);
  });
});

describe('a request the handle refuses never reaches the decorator', () => {
  it('an undeclared path, a foreign host, an unbound overwrite and a write redirected to another path: nothing observed, only the handle\'s lines', async () => {
    const b = bed();
    const refused: unknown[] = [];
    for (const req of [
      { route: 'event-get', method: 'GET', host: P42, path: '/123/notes/E1.ics' }, { route: 'event-get', method: 'GET', host: 'evil.example', path: E1 },
      { route: 'event-delete', method: 'DELETE', host: P42, path: E1, headers: { 'if-match': '"e1"' } },
    ] as HttpRequest[]) refused.push(await b.h.http(req).catch((e: unknown) => e));
    expect(refused.every((e) => e instanceof BridgeError)).toBe(true);
    expect(b.reached).toEqual([]);
    // The write redirected to another path: the first request reaches the decorator, the refused hop never does.
    await b.h.http({ route: 'event-get', method: 'GET', host: P42, path: E1 });
    b.state.recordOutbound({ kind: 'attendee', mode: 'write', allowed: [], notify: false });
    b.state.snapshotText();
    b.state.markBackedUp();
    b.dav.redirect({ host: P42, path: E1, to: `https://${P42}${HOME}OTHER.ics`, status: 307, times: 1 });
    expect(await b.h.http({ route: 'event-put', method: 'PUT', host: P42, path: E1, headers: { 'content-type': TYPE, 'if-match': b.state.snapshot()!.recorded.etag! }, body: ics('E1') })
      .catch((e: BridgeError) => e.detail.reason)).toBe('redirect_rejected');
    expect(b.dav.requests.filter((r) => r.path.endsWith('OTHER.ics'))).toEqual([]);
    expect(observations(b.t)).toEqual([]);
    expect(b.t.records().filter((r) => r.event === 'upstream').map((r) => [r.route, r.code, r.reason])).toEqual([
      ['event-get', 'route_refused', 'path_unmatched'], ['event-get', 'host_refused', 'host_not_declared'],
      ['event-delete', 'snapshot_missing', 'snapshot_missing'], ['event-put', 'upstream_unavailable', 'redirect_refused'],
    ]);
  });
});

describe('the decorator in this wiring is live (the silence above is not vacuous)', () => {
  it('a CalDAV request no declared route accepts, handed to that very decorator, is observed', async () => {
    const b = bed();
    await Promise.resolve(b.decorator.davFetch({ service: 'caldav', method: 'GET', url: `https://${P42}/123/notes/x.txt`, headers: {}, timeoutMs: 20_000, maxResponseBytes: 8_388_608 }))
      .catch(() => null);
    expect(observations(b.t).map((r) => [r.reason, r.connector, r.code])).toEqual([['route_unmatched', 'icloud-calendar', 'path_unmatched']]);
  });
});

describe('the legacy spellings (a non-canonical escape, an invalid or double percent-encoding, a non-ASCII If-Match) pass the handles and are reported by the decorator exactly as today', () => {
  it('R2, R4 and R5 pass the calendar call\'s handles and reach the server; the decorator, which never passes the option, writes today\'s line for each', async () => {
    const b = bed((dav) => {
      dav.putResource(`${HOME}%7Euser-1.ics`, ics('U'));
      dav.putResource(`${HOME}caf%E9.ics`, ics('C'));
      dav.putResource(`${HOME}abc%2540google.com.ics`, ics('G'));
      dav.route('PUT', `${HOME}latin.ics`, () => new Response(null, { status: 204 }));
    });
    for (const path of [`${HOME}%7Euser-1.ics`, `${HOME}caf%E9.ics`, `${HOME}abc%2540google.com.ics`]) {
      expect((await b.h.http({ route: 'event-get', method: 'GET', host: P42, path })).status, path).toBe(200);
    }
    // A snapshot whose entity tag the server sent with Latin-1 characters (recorded as the handle records one; a fake
    // response header cannot carry those bytes unchanged), then the overwrite that echoes it.
    b.state.recordSnapshot({
      route: 'event-get', item: 'latin.ics', owner: 'home', host: P42, collection: '/123/calendars/home', path: `${HOME}latin.ics`, container: null,
      status: 200, etag: '"café-1"', parsed: null,
    }, ics('L'));
    b.state.recordOutbound({ kind: 'attendee', mode: 'write', allowed: [], notify: false });
    b.state.snapshotText();
    b.state.markBackedUp();
    expect((await b.h.http({ route: 'event-put', method: 'PUT', host: P42, path: `${HOME}latin.ics`, headers: { 'content-type': TYPE, 'if-match': '"café-1"' }, body: ics('L') })).status).toBe(204);
    expect(observations(b.t).map((r) => [r.reason, r.route, r.code])).toEqual([
      ['route_unmatched', 'event-get', 'path_noncanonical_escape'], ['route_unmatched', 'event-get', 'path_percent_invalid'],
      ['route_unmatched', 'event-get', 'path_double_encoding'], ['route_unmatched', 'event-put', 'header_value_non_ascii'],
    ]);
  });
});
