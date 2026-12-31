// The connector handles' D4c-calendar additions (src/gateway/handles.ts, src/gateway/inspect.ts; GATEWAY-CONTRACTS
// C§23.5, C§23.7; SEC-86, SEC-108), through the REAL iCloud Calendar declaration, the REAL route checker and call state, and the real
// transport the calendar call uses: DavClient.send over the real egress over the fake iCloud server. Each block:
//  A. recording a snapshot (every field; the exact text; no tag; empty, BOM and invalid UTF-8 bodies; only 2xx on a
//     snapshot route; nothing without a writer);
//  B. binding on each of the four keys (item, owner, host, collection), then an overwrite's raw path (the path read,
//     byte for byte), in that order; only overwriting routes are held to the raw path, and no mail route is bound;
//  C. the backed-up mark (set only by the backup; inherited only by an identical reading; cleared otherwise; never by a
//     backup that started before another snapshot was recorded);
//  D. the entity-tag rule (weak and strong, quoted and unquoted, empty, `*` with and without spaces, Latin-1);
//  E. write redirects (the same partition, another partition, the same calendar under another spelling, another path,
//     another owner, another account's home, the contacts host, a foreign host; reads as before);
//  F. the three legacy spellings accepted with the option, and their guards, end to end;
//  G. the skipped-entries rendering and its caps, and mail's rendering unchanged;
//  H. the error-recording hook on the DAV path; I. the silent deadline; J. no refusal echoes a value; K. the option is
//     not reachable from the handles.
import { describe, expect, it } from 'vitest';
import type { ConnectorHandles, ConnectorManifestDecl, HttpRequest, RecordedSnapshot } from '../../../src/gateway/contract';
import { BridgeError } from '../../../src/core/errors';
import { secretFingerprint } from '../../../src/core/secrets';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import {
  type BasicTransport, type ConnectorInstance, type ConnectorInstanceInput, createConnectorHandles, MAX_LOG_EVENTS,
} from '../../../src/gateway/handles';
import { type CallStateWriter, createCallState } from '../../../src/gateway/inspect';
import { bindSettings, compileManifest } from '../../../src/gateway/routes';
import { caldav } from '../../../src/connectors/caldav/manifest';
import { icloudCalendar } from '../../../src/connectors/icloud-calendar/manifest';
import { icsParticipantsInspector } from '../../../src/categories/calendar/inspect';
import { DavClient } from '../../../src/protocols/dav/client';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { bearerResponse, fakeBearer } from '../../kit/fake-bearer';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { FakeCache, harness } from './canary-connector';

const P42 = 'p42-caldav.icloud.com';
const P43 = 'p43-caldav.icloud.com';
const HOME = '/123/calendars/home/';
const E1 = `${HOME}E1.ics`;
const E2 = `${HOME}E2.ics`;
const TYPE = 'text/calendar; charset=utf-8';
const XML = 'application/xml; charset=utf-8';
/** One character by its code point, so that this file stays ASCII (no raw invisible character can hide in it). */
const C = (cp: number): string => String.fromCodePoint(cp);
/** Never in any log line, error or snapshot field that is not the request's own value. */
const CANARY = 'zqcanaryq';

const ics = (uid: string, extra = ''): string => `BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//test//EN\r\nBEGIN:VEVENT\r\nUID:${uid}\r\n`
  + `DTSTAMP:20261116T000000Z\r\nDTSTART:20261120T100000Z\r\nDTEND:20261120T110000Z\r\nSUMMARY:Test\r\n${extra}END:VEVENT\r\nEND:VCALENDAR\r\n`;
const INVITE = ics('E1', 'ORGANIZER:mailto:boss@example.com\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:owner@icloud.com\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:co@example.com\r\n');
const PLAIN = ics('E2');
const EDITED = ics('E1', 'X-EDITED:1\r\n');

interface Bed {
  readonly dav: FakeDav; readonly t: TestDeps; readonly state: CallStateWriter; readonly h: ConnectorHandles<unknown>;
  readonly instance: ConnectorInstance<unknown>;
  /** Every error the handle handed its recording hook, in order. */
  readonly recorded: BridgeError[];
  /** The log lines, parsed. */
  lines(): Record<string, unknown>[];
}
interface BedOptions {
  readonly davLegacy?: boolean; readonly state?: CallStateWriter | null; readonly deadlineAt?: number; readonly signal?: AbortSignal;
  readonly setup?: (dav: FakeDav) => void;
  /** S5a: the generic caldav declaration (wide routes) bound to the same iCloud hosts, instead of the iCloud one. */
  readonly generic?: boolean;
}

/** Exactly how the calendar call entry builds a calendar call's handles (src/gateway/calendar-call.ts). */
function bed(o: BedOptions = {}): Bed {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  for (const c of [HOME, '/123/calendars/work/', '/123/calendars/a@b/', '/123/calendars/a%40b/']) dav.addCalendar(c);
  dav.putResource(E1, INVITE);
  dav.putResource(E2, PLAIN);
  o.setup?.(dav);
  const t = createTestDeps({ dav });
  const client = new DavClient({
    egress: t.egress, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')),
    log: t.log, sctx: t.sctx,
  });
  const decl: ConnectorManifestDecl = o.generic === true ? caldav : icloudCalendar;
  const compiled = compileManifest(decl, 'bridge.test');
  if (!compiled.ok) throw new Error(`${decl.id} does not compile: ${JSON.stringify(compiled.problems)}`);
  const bound = bindSettings(compiled.manifest, o.generic === true ? { root: 'https://caldav.icloud.com/', extraHosts: [P42, P43] } : {});
  if (!bound.ok) throw new Error(`${decl.id} does not bind`);
  const basic: BasicTransport = {
    service: 'caldav',
    davFetch: (req) => client.send(req.method, req.url, req.headers ?? {}, req.body, req.onRedirect !== undefined ? { onRedirect: req.onRedirect } : undefined),
  };
  const state = o.state === undefined ? createCallState() : o.state;
  const recorded: BridgeError[] = [];
  const instance = createConnectorHandles({
    decl, checker: bound.checker, account: { id: 'icloud', address: 'owner@icloud.com', selfAddresses: ['owner@icloud.com'], timeZone: 'UTC' },
    writable: true, callKind: 'write', settings: {}, transports: { basic }, cache: new FakeCache(), log: t.log, correlationId: t.sctx.correlationId,
    now: () => Date.now(), deadlineAt: o.deadlineAt ?? t.sctx.deadlineAt, signal: o.signal ?? t.sctx.signal, budget: { take: () => true, remaining: 1 },
    ...(state !== null ? { call: state } : {}), ...(o.davLegacy === false ? {} : { davLegacy: true }), recordError: (e) => { recorded.push(e); },
  });
  return {
    dav, t, state: state ?? createCallState(), h: instance.handles, instance, recorded,
    lines: () => t.logs.map((l) => JSON.parse(l) as Record<string, unknown>),
  };
}

const get = (path: string, host = P42): HttpRequest => ({ route: 'event-get', method: 'GET', host, path });
const put = (path: string, etag: string, host = P42, body = EDITED): HttpRequest =>
  ({ route: 'event-put', method: 'PUT', host, path, headers: { 'content-type': TYPE, 'if-match': etag }, body });
const del = (path: string, etag: string, host = P42): HttpRequest => ({ route: 'event-delete', method: 'DELETE', host, path, headers: { 'if-match': etag } });
const create = (path: string, host = P42): HttpRequest =>
  ({ route: 'event-create', method: 'PUT', host, path, headers: { 'content-type': TYPE, 'if-none-match': '*' }, body: ics('NEW') });

/** The category's part before a write: the gate decision, and the backup (read the text, then mark). */
function decided(b: Bed): void {
  b.state.recordOutbound({ kind: 'attendee', mode: 'write', allowed: ['boss@example.com', 'co@example.com'], notify: false });
}
function backedUp(b: Bed): void {
  b.state.snapshotText();
  b.state.markBackedUp();
}
async function refusal(p: Promise<unknown>): Promise<{ code: string; reason: string | undefined }> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return { code: e.code, reason: e.detail.reason };
    throw e;
  }
  throw new Error('expected a refusal, but the request succeeded');
}
const writes = (b: Bed): string[] => b.dav.requests.filter((r) => r.method === 'PUT' || r.method === 'DELETE').map((r) => `${r.method} ${r.host} ${r.path}`);
const ruleLines = (b: Bed): unknown[] => b.lines().filter((l) => l.event === 'upstream' && 'code' in l).map((l) => [l.route, l.code, l.reason]);

// =====================================================================================================================
describe('A. recording a snapshot', () => {
  it('a 2xx GET on event-get records every field, with the exact text the transport returned', async () => {
    const b = bed({ setup: (dav) => { dav.etagStyle = 'weak-get'; } });
    const res = await b.h.http(get(E1));
    expect(res.status).toBe(200);
    const s = b.state.snapshot()!;
    const bytes = new TextEncoder().encode(INVITE);
    expect(s).toEqual({
      backedUp: false,
      recorded: {
        route: 'event-get', item: 'E1.ics', owner: 'home', host: P42, collection: '/123/calendars/home', path: E1, container: null, status: 200,
        etag: '"e1"', parsed: icsParticipantsInspector.parse!(bytes),
      },
    });
    expect(s.recorded.parsed).not.toBeNull();
    expect(Object.isFrozen(s) && Object.isFrozen(s.recorded)).toBe(true);
    expect(b.state.snapshotText()).toBe(INVITE);
    // The connector gets the response as before: the weak tag in the headers, the bytes of the text.
    expect(res.headers.etag).toBe('W/"e1"');
    expect(new TextDecoder().decode(res.body)).toBe(INVITE);
  });

  it('the request\'s own host (the entry host when it named none), its raw path and its collection, never decoded', async () => {
    const b = bed({ setup: (dav) => dav.putResource('/123/calendars/a%40b/E3.ics', PLAIN) });
    await b.h.http(get('/123/calendars/a%40b/E3.ics'));
    expect(b.state.snapshot()!.recorded).toMatchObject({ item: 'E3.ics', owner: 'a@b', host: P42, collection: '/123/calendars/a%40b', path: '/123/calendars/a%40b/E3.ics' });
    const entry = bed();
    await entry.h.http({ route: 'event-get', method: 'GET', path: E1 });
    expect(entry.state.snapshot()!.recorded.host).toBe('caldav.icloud.com');
  });

  it('a GET without an ETag header is recorded with etag null; an empty body records the empty string, not null', async () => {
    const b = bed({ setup: (dav) => dav.route('GET', E1, () => new Response('', { status: 200 })) });
    await b.h.http(get(E1));
    expect(b.state.snapshot()!.recorded.etag).toBeNull();
    expect(b.state.snapshotText()).toBe('');
    expect(b.state.snapshot()!.recorded.parsed).toBeNull();
  });

  it('the text is the transport\'s string exactly: one byte-order mark already removed by the egress stays removed once, invalid UTF-8 stays U+FFFD, and nothing is measured again', async () => {
    const twoBoms = new Uint8Array([0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf, ...new TextEncoder().encode(PLAIN)]);
    const b = bed({ setup: (dav) => dav.route('GET', E1, () => new Response(twoBoms, { status: 200, headers: { ETag: '"e7"' } })) });
    await b.h.http(get(E1));
    expect(b.state.snapshotText()).toBe(`${C(0xfeff)}${PLAIN}`);
    const invalid = new Uint8Array(3_000).fill(0xff);
    const c = bed({ setup: (dav) => dav.route('GET', E1, () => new Response(invalid, { status: 200, headers: { ETag: '"e8"' } })) });
    const res = await c.h.http(get(E1));
    expect(c.state.snapshotText()).toBe(C(0xfffd).repeat(3_000));
    expect(res.body.byteLength).toBe(9_000);   // larger than the wire answer: decoded once, never refused for it
  });

  it('at the real route limit: 3 MiB of invalid bytes (within the 8 MiB the transport admits) decode to 9 MiB of UTF-8 and are still returned and recorded', async () => {
    const wire = new Uint8Array(3 * 1024 * 1024).fill(0xff);
    const b = bed({ setup: (dav) => dav.route('GET', E1, () => new Response(wire, { status: 200, headers: { ETag: '"e9"' } })) });
    const res = await b.h.http(get(E1));
    expect(res.body.byteLength).toBe(9 * 1024 * 1024);
    expect(b.state.snapshotText()!.length).toBe(3 * 1024 * 1024);
    expect(b.t.logs).toEqual([]);
  });

  it('nothing is recorded for a non-2xx answer, a read that is not a snapshot route, or without a writer (the mail calls\' state)', async () => {
    const missing = bed();
    expect(await refusal(missing.h.http(get(`${HOME}NOPE.ics`)))).toEqual({ code: 'not_found', reason: undefined });
    expect(missing.state.snapshot()).toBeNull();
    const etagRead = bed();
    await etagRead.h.http({ route: 'event-etag', method: 'PROPFIND', host: P42, path: E1, headers: { depth: '0', 'content-type': XML }, body: '<x/>' });
    expect(etagRead.state.snapshot()).toBeNull();
    const none = bed({ state: null });
    expect((await none.h.http(get(E1))).status).toBe(200);
  });

  it('a later reading replaces the snapshot; the last one counts', async () => {
    const b = bed();
    await b.h.http(get(E1));
    await b.h.http(get(E2));
    expect(b.state.snapshot()!.recorded.item).toBe('E2.ics');
    expect(b.state.snapshotText()).toBe(PLAIN);
  });
});

// =====================================================================================================================
describe('B. a snapshot-bound route is sent only when its item, owner, host and collection equal the snapshot\'s', () => {
  async function snapped(o: BedOptions = {}): Promise<Bed> {
    const b = bed(o);
    await b.h.http(get(E1));
    decided(b);
    backedUp(b);
    return b;
  }

  it('the same four keys: sent (PUT and DELETE)', async () => {
    const b = await snapped();
    expect((await b.h.http(put(E1, '"e1"'))).status).toBeLessThan(300);
    expect(writes(b)).toEqual([`PUT ${P42} ${E1}`]);
    const c = await snapped();
    expect((await c.h.http(del(E1, '"e1"'))).status).toBeLessThan(300);
    expect(writes(c)).toEqual([`DELETE ${P42} ${E1}`]);
  });

  it.each([
    ['another item', put(E2, '"e1"'), 'snapshot_item'],
    ['another owner', put('/123/calendars/work/E1.ics', '"e1"'), 'snapshot_owner'],
    ['another host (another partition)', put(E1, '"e1"', P43), 'snapshot_host'],
    ['the entry host instead of the partition', put(E1, '"e1"', 'caldav.icloud.com'), 'snapshot_host'],
    ['another spelling of the collection (the owner decodes the same)', put('/123/calendars/hom%65/E1.ics', '"e1"'), 'snapshot_collection'],
    ['a DELETE of another item', del(E2, '"e1"'), 'snapshot_item'],
    ['a DELETE on another host', del(E1, '"e1"', P43), 'snapshot_host'],
  ] as const)('%s → internal{snapshot_missing}, rule %s, nothing sent', async (_label, req, rule) => {
    const b = await snapped();
    expect(await refusal(b.h.http(req))).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect(writes(b)).toEqual([]);
    expect(ruleLines(b)).toEqual([[req.route, 'snapshot_missing', rule]]);
  });

  it('`%40` against `@`: the owner decodes the same, the raw collection does not, so the binding refuses', async () => {
    const b = bed({ setup: (dav) => dav.putResource('/123/calendars/a@b/E3.ics', PLAIN) });
    await b.h.http(get('/123/calendars/a@b/E3.ics'));
    decided(b);
    backedUp(b);
    expect(b.state.snapshot()!.recorded).toMatchObject({ owner: 'a@b', collection: '/123/calendars/a@b' });
    expect(await refusal(b.h.http(put('/123/calendars/a%40b/E3.ics', '"e3"')))).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect(ruleLines(b)).toEqual([['event-put', 'snapshot_missing', 'snapshot_collection']]);
    await b.h.http(put('/123/calendars/a@b/E3.ics', '"e3"'));
    expect(writes(b)).toEqual([`PUT ${P42} /123/calendars/a@b/E3.ics`]);
  });

  it('no snapshot at all → snapshot_missing; an unbound create is not bound', async () => {
    const b = bed();
    decided(b);
    expect(await refusal(b.h.http(put(E1, '"e1"')))).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect((await b.h.http(create(`${HOME}0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D.ics`))).status).toBe(201);
  });

  // An overwrite goes to the very path that was read: each spelling below names the same decoded item, owner and
  // collection as the path read, but not the same raw path, so on a server that keys resources by raw path it would be
  // another resource, never read or backed up.
  it.each([
    ['an escaped plus sign written plain', `${HOME}a%2Bb.ics`, 'a+b.ics', `${HOME}a+b.ics`, 'PUT'],
    ['an escaped letter written plain', `${HOME}x%41.ics`, 'xA.ics', `${HOME}xA.ics`, 'PUT'],
    ['an escaped at sign written plain', `${HOME}x%40y.ics`, 'x@y.ics', `${HOME}x@y.ics`, 'PUT'],
    ['an escaped colon written plain', `${HOME}a%3Ab.ics`, 'a:b.ics', `${HOME}a:b.ics`, 'PUT'],
    ['the same escape in upper-case hex, on a DELETE', `${HOME}a%2cb.ics`, 'a,b.ics', `${HOME}a%2Cb.ics`, 'DELETE'],
  ] as const)('the path read under another spelling (%s): internal{snapshot_missing}, rule snapshot_path, nothing sent; the path read itself is sent', async (_label, read, item, written, method) => {
    const b = bed({ setup: (dav) => dav.putResource(read, PLAIN) });
    await b.h.http(get(read));
    expect(b.state.snapshot()!.recorded).toMatchObject({ item, owner: 'home', host: P42, collection: '/123/calendars/home', path: read });
    decided(b);
    backedUp(b);
    const tag = b.state.snapshot()!.recorded.etag!;
    const write = (path: string): HttpRequest => (method === 'PUT' ? put(path, tag) : del(path, tag));
    expect(await refusal(b.h.http(write(written)))).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect(ruleLines(b)).toEqual([[method === 'PUT' ? 'event-put' : 'event-delete', 'snapshot_missing', 'snapshot_path']]);
    expect(writes(b)).toEqual([]);
    expect((await b.h.http(write(read))).status).toBeLessThan(300);
    expect(writes(b)).toEqual([`${method} ${P42} ${read}`]);
  });

  it('the raw path is the last binding key: a respelled write that also fails an earlier key keeps that key\'s rule; the tag rule and the backed-up mark come after it', async () => {
    const read = `${HOME}x%40y.ics`;
    const spelled = `${HOME}x@y.ics`;
    const lastRule = async (req: (tag: string) => HttpRequest, backup = true): Promise<unknown> => {
      const b = bed({ setup: (dav) => dav.putResource(read, PLAIN) });
      await b.h.http(get(read));
      decided(b);
      if (backup) backedUp(b);
      await refusal(b.h.http(req(b.state.snapshot()!.recorded.etag!)));
      expect(writes(b)).toEqual([]);
      return (ruleLines(b).at(-1) as unknown[])[2];
    };
    expect(await lastRule((t) => put(`${HOME}x@z.ics`, t))).toBe('snapshot_item');
    expect(await lastRule((t) => put('/123/calendars/work/x@y.ics', t))).toBe('snapshot_owner');
    expect(await lastRule((t) => put(spelled, t, P43))).toBe('snapshot_host');
    expect(await lastRule((t) => put('/123/calendars/hom%65/x@y.ics', t))).toBe('snapshot_collection');
    expect(await lastRule((t) => put(spelled, t))).toBe('snapshot_path');
    expect(await lastRule(() => put(spelled, '"another-version"'))).toBe('snapshot_path');
    expect(await lastRule((t) => put(spelled, t), false)).toBe('snapshot_path');
    expect(await lastRule(() => put(read, '"another-version"'))).toBe('snapshot_etag');
    expect(await lastRule((t) => put(read, t), false)).toBe('backup_missing');
  });

  it('only overwriting routes are held to the raw path: in the real declarations, the calendar and contacts put and delete; a create and every mail route are bound to no reading', async () => {
    const bound: string[] = [];
    for (const [id, decl] of Object.entries(CONNECTOR_DECLS) as [string, ConnectorManifestDecl][]) {
      for (const ep of decl.egress.http ?? []) {
        for (const r of ep.routes as readonly { readonly name: string; readonly requiresSnapshot?: boolean; readonly overwrites?: boolean }[]) {
          if (r.requiresSnapshot === true || r.overwrites === true) bound.push(`${id} ${r.name}${r.overwrites === true ? ' overwrites' : ''}`);
        }
      }
    }
    expect(bound.sort()).toEqual([
      'caldav event-delete overwrites', 'caldav event-put overwrites', 'carddav card-delete overwrites', 'carddav card-put overwrites',
      'icloud-calendar event-delete overwrites', 'icloud-calendar event-put overwrites', 'icloud-contacts card-delete overwrites',
      'icloud-contacts card-put overwrites',
    ]);
    // A mail request meets no binding at all: sent as before, with no line.
    const f = fakeBearer(CONNECTOR_DECLS['graph-mail'], [bearerResponse(200, { value: [] })]);
    expect((await f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$top=100' })).status).toBe(200);
    expect(f.lines).toEqual([]);
  });

  it('a snapshot-bound route that does not overwrite stays bound by the other keys alone (a sibling path of the item read is sent); an overwrite is held to the path read', async () => {
    const reading = (path: string): CallStateWriter => {
      const s = createCallState();
      s.recordSnapshot({
        route: 'item-get', item: 'a', owner: 'home', host: 'dav.example.com', collection: '/items/home', path, container: null, status: 200,
        etag: '"e1"', parsed: null,
      }, 'BEGIN:VCALENDAR');
      s.snapshotText();
      s.markBackedUp();
      return s;
    };
    const touch: HttpRequest = { route: 'item-touch', method: 'REPORT', path: '/items/home/a.meta', headers: { 'if-match': '"e1"' }, body: 'x' };
    const overwrite: HttpRequest = { route: 'item-put', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-match': '"e1"' }, body: 'B' };
    const sent = (t: ReturnType<typeof harness>): string[] => t.egress.dav.map((c) => `${c.req.method} ${c.req.url}`);
    // Read at a.ics: the touch of the sibling a.meta and the overwrite of a.ics itself are both sent.
    const t = harness({ call: reading('/items/home/a.ics') });
    await t.h.http(touch);
    await t.h.http(overwrite);
    expect(sent(t)).toEqual(['REPORT https://dav.example.com/items/home/a.meta', 'PUT https://dav.example.com/items/home/a.ics']);
    expect(t.lines).toEqual([]);
    // Read at a.meta: the touch is still sent; the overwrite of a.ics is refused.
    const u = harness({ call: reading('/items/home/a.meta') });
    await u.h.http(touch);
    expect(await refusal(u.h.http(overwrite))).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect(sent(u)).toEqual(['REPORT https://dav.example.com/items/home/a.meta']);
    expect(u.lines.map((l) => JSON.parse(l) as unknown)).toEqual([
      { level: 'warn', event: 'upstream', cid: 'cid-canary-0001', route: 'item-put', code: 'snapshot_missing', reason: 'snapshot_path' },
    ]);
  });
});

// =====================================================================================================================
describe('C. the backed-up mark', () => {
  it('recording never sets it: an overwrite after the GET alone is refused with backup_missing', async () => {
    const b = bed();
    await b.h.http(get(E1));
    decided(b);
    expect(b.state.snapshot()!.backedUp).toBe(false);
    expect(await refusal(b.h.http(put(E1, '"e1"')))).toEqual({ code: 'internal', reason: 'backup_missing' });
    expect(ruleLines(b)).toEqual([['event-put', 'backup_missing', 'backup_missing']]);
  });

  it('only the backup sets it: markBackedUp without the text read first marks nothing; read, then mark, marks', async () => {
    const b = bed();
    await b.h.http(get(E1));
    b.state.markBackedUp();
    expect(b.state.snapshot()!.backedUp).toBe(false);
    b.state.snapshotText();
    b.state.markBackedUp();
    expect(b.state.snapshot()!.backedUp).toBe(true);
  });

  it('a snapshot recorded while the backup write was pending is never marked by that backup', async () => {
    const b = bed();
    await b.h.http(get(E1));
    expect(b.state.snapshotText()).toBe(INVITE);      // the backup reads the body it stores ...
    await b.h.http(get(E2));                          // ... a stray reading lands before its write resolved ...
    b.state.markBackedUp();                           // ... and the mark it then sets applies to nothing
    expect(b.state.snapshot()!).toMatchObject({ backedUp: false, recorded: { item: 'E2.ics' } });
    decided(b);
    expect(await refusal(b.h.http(put(E2, '"e2"')))).toEqual({ code: 'internal', reason: 'backup_missing' });
  });

  it('inherited only by an identical reading (same item, owner, host, collection and entity tag)', async () => {
    const b = bed();
    await b.h.http(get(E1));
    backedUp(b);
    await b.h.http(get(E1));
    expect(b.state.snapshot()!.backedUp).toBe(true);
  });

  it.each([
    ['the event changed (another entity tag)', async (b: Bed) => { b.dav.putResource(E1, EDITED); await b.h.http(get(E1)); }],
    ['another item', async (b: Bed) => { await b.h.http(get(E2)); }],
    ['the same item read on another partition', async (b: Bed) => { await b.h.http(get(E1, P43)); }],
  ] as const)('cleared otherwise: %s', async (_label, again) => {
    const b = bed();
    await b.h.http(get(E1));
    backedUp(b);
    await again(b);
    expect(b.state.snapshot()!.backedUp).toBe(false);
  });

  it('two readings without an entity tag are never taken for the same version', async () => {
    const b = bed({ setup: (dav) => dav.route('GET', E1, () => new Response(INVITE, { status: 200 })) });
    await b.h.http(get(E1));
    backedUp(b);
    expect(b.state.snapshot()!.backedUp).toBe(true);
    await b.h.http(get(E1));
    expect(b.state.snapshot()!.backedUp).toBe(false);
  });
});

// =====================================================================================================================
describe('D. the entity-tag rule on conditional-match routes', () => {
  /** A bed whose snapshot of E1 carries `tag` (recorded as the handle would), backed up, with the gate decision. */
  function tagged(tag: string | null, davLegacy = true): Bed {
    const b = bed({ davLegacy });
    const s: RecordedSnapshot = {
      route: 'event-get', item: 'E1.ics', owner: 'home', host: P42, collection: '/123/calendars/home', path: E1, container: null, status: 200,
      etag: tag, parsed: null,
    };
    b.state.recordSnapshot(s, INVITE);
    decided(b);
    backedUp(b);
    return b;
  }
  const sentOrRule = async (b: Bed, req: HttpRequest): Promise<string> => {
    try {
      await b.h.http(req);
      return 'sent';
    } catch (e) {
      const lines = ruleLines(b);
      return lines.length > 0 ? String((lines.at(-1) as unknown[])[2]) : `transport:${(e as BridgeError).code}`;
    }
  };

  it.each([
    ['strong tag, strong If-Match', '"e1"', '"e1"', 'sent'],
    ['weak tag (iCloud GET), strong If-Match', 'W/"e1"', '"e1"', 'sent'],
    ['strong tag, weak If-Match: the same version (the server then decides)', '"e1"', 'W/"e1"', 'transport:conflict'],
    ['another version', '"e1"', '"e2"', 'snapshot_etag'],
    ['another version, weak', 'W/"e1"', 'W/"e2"', 'snapshot_etag'],
    ['an unquoted If-Match against a quoted tag', '"e1"', 'e1', 'snapshot_etag'],
    ['an unquoted tag the server sent, echoed', 'e1', 'e1', 'transport:conflict'],
    ['a bare `*`', '"e1"', '*', 'if_match_wildcard'],
    ['`W/*` is not a wildcard, and names no version', '"e1"', 'W/*', 'snapshot_etag'],
    ['a snapshot recorded without a tag', null, '"e1"', 'snapshot_etag'],
    ['the empty tag the server sent (the checker refuses an empty If-Match first)', '', '', 'header_value_empty'],
    ['`*` with surrounding spaces (the checker refuses edge whitespace first)', '"e1"', ' * ', 'header_value_whitespace'],
    ['`*` after a tab', '"e1"', '\t*', 'header_value_whitespace'],
  ] as const)('%s', async (_label, tag, ifMatch, outcome) => {
    expect(await sentOrRule(tagged(tag), put(E1, ifMatch))).toBe(outcome);
    expect(await sentOrRule(tagged(tag), del(E1, ifMatch))).toBe(outcome);
  });

  it('Latin-1 tags: with the option the tag the server sent is accepted when echoed (R5); without it the checker refuses it; never a C1 control', async () => {
    const latin = `"caf${C(0xe9)}-1"`;
    expect(await sentOrRule(tagged(latin), put(E1, latin))).toBe('transport:conflict');   // passed every rule; the fake's tag differs
    expect(await sentOrRule(tagged(latin), put(E1, `"caf${C(0xe9)}-2"`))).toBe('snapshot_etag');
    expect(await sentOrRule(tagged(latin, false), put(E1, latin))).toBe('header_value_non_ascii');
    expect(await sentOrRule(tagged('"a\u0085b"'), put(E1, '"a\u0085b"'))).toBe('header_value_control');
    expect(await sentOrRule(tagged(`"${C(0x20ac)}"`), put(E1, `"${C(0x20ac)}"`))).toBe('header_value_non_ascii');
  });

  it('a refused tag writes one line naming the rule, never the tag', async () => {
    const b = tagged('"e1"');
    await refusal(b.h.http(put(E1, `"${CANARY}"`)));
    expect(ruleLines(b)).toEqual([['event-put', 'snapshot_missing', 'snapshot_etag']]);
    expect(b.t.logs.join('\n')).not.toContain(CANARY);
    const w = tagged('"e1"');
    expect(await refusal(w.h.http(del(E1, '*')))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(ruleLines(w)).toEqual([['event-delete', 'route_refused', 'if_match_wildcard']]);
  });
});

// =====================================================================================================================
describe('E. write redirects: each hop re-checked by the route\'s host rules and the binding, never by host equality', () => {
  /** A bed with E1 read and backed up, then the given redirects set on the fake server (after the GET, so only the write
   *  meets them). */
  async function moved(redirects: readonly { readonly path: string; readonly to: string; readonly host?: string }[], o: BedOptions = {}): Promise<Bed> {
    const b = bed(o);
    await b.h.http(get(E1));
    for (const r of redirects) b.dav.redirect({ host: r.host ?? P42, path: r.path, to: r.to, status: 307, times: 1 });
    b.dav.requests.length = 0;
    decided(b);
    backedUp(b);
    return b;
  }
  const hosts = (b: Bed): string[] => b.dav.requests.map((r) => `${r.method} ${r.host} ${r.path}`);

  it('to the same URL on the same partition, and to the same path on another partition: followed, the write lands there', async () => {
    const same = await moved([{ path: E1, to: `https://${P42}${E1}` }]);
    await same.h.http(put(E1, '"e1"'));
    expect(hosts(same)).toEqual([`PUT ${P42} ${E1}`, `PUT ${P42} ${E1}`]);
    const other = await moved([{ path: E1, to: `https://${P43}${E1}` }]);
    const res = await other.h.http(put(E1, '"e1"'));
    expect(hosts(other)).toEqual([`PUT ${P42} ${E1}`, `PUT ${P43} ${E1}`]);
    expect(res.finalUrl).toBe(`https://${P43}${E1}`);
    expect(ruleLines(other)).toEqual([]);
    const gone = await moved([{ path: E1, to: `https://${P43}${E1}` }]);
    await gone.h.http(del(E1, '"e1"'));
    expect(hosts(gone)).toEqual([`DELETE ${P42} ${E1}`, `DELETE ${P43} ${E1}`]);
  });

  it.each([
    ['another item', `https://${P43}${E2}`],
    ['another owner', `https://${P43}/123/calendars/work/E1.ics`],
    ['another principal', `https://${P43}/456/calendars/home/E1.ics`],
    ['a query', `https://${P43}${E1}?x=1`],
    ['the contacts host', `https://p43-contacts.icloud.com${E1}`],
  ] as const)('to %s: redirect_rejected, one redirect_refused line, nothing sent there', async (_label, to) => {
    const b = await moved([{ path: E1, to }]);
    expect(await refusal(b.h.http(put(E1, '"e1"')))).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
    expect(hosts(b)).toEqual([`PUT ${P42} ${E1}`]);
    expect(ruleLines(b)).toEqual([['event-put', 'upstream_unavailable', 'redirect_refused']]);
    expect(b.dav.getResource(E1)!.body).toBe(INVITE);
  });

  it('to a foreign host: the egress pin refuses it before the hook (as today: no line), nothing sent there', async () => {
    const b = await moved([{ path: E1, to: 'https://evil.example/123/calendars/home/E1.ics' }]);
    expect(await refusal(b.h.http(put(E1, '"e1"')))).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
    expect(hosts(b)).toEqual([`PUT ${P42} ${E1}`]);
    expect(ruleLines(b)).toEqual([]);
  });

  it('an unbound create: another partition, same path followed; another path refused', async () => {
    const NEW = `${HOME}0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D.ics`;
    const ok = await moved([{ path: NEW, to: `https://${P43}${NEW}` }]);
    await ok.h.http(create(NEW));
    expect(hosts(ok)).toEqual([`PUT ${P42} ${NEW}`, `PUT ${P43} ${NEW}`]);
    const no = await moved([{ path: NEW, to: `https://${P43}${HOME}OTHER.ics` }]);
    expect(await refusal(no.h.http(create(NEW)))).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
    expect(hosts(no)).toEqual([`PUT ${P42} ${NEW}`]);
  });

  it('the same calendar under another spelling on a hop (`@` as `%40`, and back; on the same or another partition): followed, and the write completes there', async () => {
    const AT_CAL = '/123/calendars/team@example.com/';
    const PCT_CAL = '/123/calendars/team%40example.com/';
    for (const [read, hop, host] of [
      [`${AT_CAL}standup.ics`, `${PCT_CAL}standup.ics`, P42], [`${PCT_CAL}standup.ics`, `${AT_CAL}standup.ics`, P42],
      [`${AT_CAL}standup.ics`, `${PCT_CAL}standup.ics`, P43],
    ] as const) {
      const b = bed({
        setup: (dav) => {
          dav.addCalendar(read.slice(0, read.lastIndexOf('/') + 1));
          dav.putResource(read, PLAIN);
          dav.route('PUT', hop, () => new Response(null, { status: 204 }));
        },
      });
      await b.h.http(get(read));
      expect(b.state.snapshot()!.recorded).toMatchObject({ owner: 'team@example.com', collection: read.slice(0, read.lastIndexOf('/')) });
      b.dav.redirect({ host: P42, path: read, to: `https://${host}${hop}`, status: 307, times: 1 });
      b.dav.requests.length = 0;
      decided(b);
      backedUp(b);
      const res = await b.h.http(put(read, b.state.snapshot()!.recorded.etag!));
      expect(res.status, hop).toBe(204);
      expect(res.finalUrl).toBe(`https://${host}${hop}`);
      expect(hosts(b)).toEqual([`PUT ${P42} ${read}`, `PUT ${host} ${hop}`]);
      expect(ruleLines(b)).toEqual([]);
    }
  });

  it('another spelling of the collection with a legacy escape (`hom%65` is `home`): followed with the option; without it the checker refuses the hop', async () => {
    const respelled = '/123/calendars/hom%65/E1.ics';
    const b = await moved([{ path: E1, to: `https://${P43}${respelled}` }]);
    // The fake keys raw paths, so it answers 412 for the spelled one; what matters is that the hop was followed.
    await b.h.http(put(E1, '"e1"')).catch(() => undefined);
    expect(hosts(b)).toEqual([`PUT ${P42} ${E1}`, `PUT ${P43} ${respelled}`]);
    expect(ruleLines(b)).toEqual([]);
    const without = await moved([{ path: E1, to: `https://${P43}${respelled}` }], { davLegacy: false });
    expect(await refusal(without.h.http(put(E1, '"e1"')))).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
    expect(hosts(without)).toEqual([`PUT ${P42} ${E1}`]);
    expect(ruleLines(without)).toEqual([['event-put', 'upstream_unavailable', 'redirect_refused']]);
  });

  it('a hop is compared by the checker\'s decoded captures, the injective decoding of a byte that is not UTF-8 included: `caf%e9` is the calendar `caf%E9`, `caf%E8` is another', async () => {
    const CAF = '/123/calendars/caf%E9/';
    const run = async (to: string): Promise<Bed> => {
      const b = bed({ setup: (dav) => { dav.addCalendar(CAF); dav.putResource(`${CAF}E1.ics`, PLAIN); } });
      await b.h.http(get(`${CAF}E1.ics`));
      b.dav.redirect({ host: P42, path: `${CAF}E1.ics`, to, status: 307, times: 1 });
      b.dav.requests.length = 0;
      decided(b);
      backedUp(b);
      await b.h.http(put(`${CAF}E1.ics`, b.state.snapshot()!.recorded.etag!)).catch(() => undefined);
      return b;
    };
    const same = await run(`https://${P43}/123/calendars/caf%e9/E1.ics`);
    expect(hosts(same)).toEqual([`PUT ${P42} ${CAF}E1.ics`, `PUT ${P43} /123/calendars/caf%e9/E1.ics`]);
    expect(ruleLines(same)).toEqual([]);
    const other = await run(`https://${P43}/123/calendars/caf%E8/E1.ics`);
    expect(hosts(other)).toEqual([`PUT ${P42} ${CAF}E1.ics`]);
    expect(ruleLines(other)).toEqual([['event-put', 'upstream_unavailable', 'redirect_refused']]);
  });

  it('an unbound create: the same calendar under another spelling is followed too; another account\'s home is not', async () => {
    const UID = '0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D';
    const NEW = `/123/calendars/team@example.com/${UID}.ics`;
    const HOP = `/123/calendars/team%40example.com/${UID}.ics`;
    const b = bed({ setup: (dav) => { dav.addCalendar('/123/calendars/team@example.com/'); dav.route('PUT', HOP, () => new Response(null, { status: 201 })); } });
    b.dav.redirect({ host: P42, path: NEW, to: `https://${P43}${HOP}`, status: 307, times: 1 });
    decided(b);
    expect((await b.h.http(create(NEW))).status).toBe(201);
    expect(hosts(b)).toEqual([`PUT ${P42} ${NEW}`, `PUT ${P43} ${HOP}`]);
    expect(ruleLines(b)).toEqual([]);
    const away = bed({ setup: (dav) => dav.addCalendar('/123/calendars/team@example.com/') });
    away.dav.redirect({ host: P42, path: NEW, to: `https://${P43}/456/calendars/team@example.com/${UID}.ics`, status: 307, times: 1 });
    decided(away);
    expect(await refusal(away.h.http(create(NEW)))).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
    expect(hosts(away)).toEqual([`PUT ${P42} ${NEW}`]);
    expect(ruleLines(away)).toEqual([['event-create', 'upstream_unavailable', 'redirect_refused']]);
  });

  it('a legacy spelling of the same path on a hop (`E%31.ics` is `E1.ics`) is followed with the option and refused without it', async () => {
    const withOption = await moved([{ path: E1, to: `https://${P43}${HOME}E%31.ics` }]);
    // The fake keys raw paths, so it answers 412 for the spelled one; what matters is that the hop was followed.
    await withOption.h.http(put(E1, '"e1"')).catch(() => undefined);
    expect(hosts(withOption)).toEqual([`PUT ${P42} ${E1}`, `PUT ${P43} ${HOME}E%31.ics`]);
    expect(ruleLines(withOption)).toEqual([]);
    const without = await moved([{ path: E1, to: `https://${P43}${HOME}E%31.ics` }], { davLegacy: false });
    expect(await refusal(without.h.http(put(E1, '"e1"')))).toEqual({ code: 'upstream_unavailable', reason: 'redirect_rejected' });
    expect(hosts(without)).toEqual([`PUT ${P42} ${E1}`]);
  });

  it('reads follow redirects as before (no hook): a GET redirected to another path is followed, and the snapshot keeps the REQUEST\'s path', async () => {
    const b = bed({ setup: (dav) => dav.redirect({ host: P42, path: E1, to: `https://${P43}${E2}`, status: 302, times: 1 }) });
    const res = await b.h.http(get(E1));
    expect(res.finalUrl).toBe(`https://${P43}${E2}`);
    expect(b.state.snapshot()!.recorded).toMatchObject({ item: 'E1.ics', host: P42, path: E1 });
    expect(b.state.snapshotText()).toBe(PLAIN);
  });
});

// =====================================================================================================================
describe('F. the legacy spellings (R2, R4, R5) end to end, and their guards', () => {
  it('R2 (a non-UTF-8 escape, an escaped unreserved character) and R4 (an escaped percent sign): sent with the option, refused without', async () => {
    for (const [path, item] of [
      [`${HOME}caf%E9.ics`, 'caf\udce9.ics'], [`${HOME}%7Euser.ics`, '~user.ics'], [`${HOME}abc%2540google.com.ics`, 'abc%40google.com.ics'],
    ] as const) {
      const b = bed({ setup: (dav) => dav.putResource(path, PLAIN) });
      expect((await b.h.http(get(path))).status, path).toBe(200);
      expect(b.state.snapshot()!.recorded, path).toMatchObject({ item, path, collection: '/123/calendars/home' });
      const off = bed({ davLegacy: false, setup: (dav) => dav.putResource(path, PLAIN) });
      expect(await refusal(off.h.http(get(path))), path).toEqual({ code: 'internal', reason: 'route_refused' });
      expect(off.dav.requests, path).toEqual([]);
    }
  });

  it('a lone-surrogate item binds exactly: the same raw path is sent, a neighbouring byte is another item, and no line carries the value', async () => {
    const b = bed({ setup: (dav) => { dav.putResource(`${HOME}caf%E9.ics`, PLAIN); dav.putResource(`${HOME}caf%E8.ics`, PLAIN); } });
    await b.h.http(get(`${HOME}caf%E9.ics`));
    decided(b);
    backedUp(b);
    const tag = b.dav.getResource(`${HOME}caf%E9.ics`)!.etag;
    // Another byte is another item.
    expect(await refusal(b.h.http(put(`${HOME}caf%E8.ics`, tag)))).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect(ruleLines(b)).toEqual([['event-put', 'snapshot_missing', 'snapshot_item']]);
    await b.h.http(put(`${HOME}caf%E9.ics`, tag));
    expect(writes(b)).toEqual([`PUT ${P42} ${HOME}caf%E9.ics`]);
    // The same byte in lower-case hex decodes to the same item, but it is not the path that was read: an overwrite goes
    // to the raw path read, byte for byte, so it is refused (snapshot_path) and nothing more is sent.
    expect(await refusal(b.h.http(put(`${HOME}caf%e9.ics`, tag)))).toEqual({ code: 'internal', reason: 'snapshot_missing' });
    expect(ruleLines(b)).toEqual([['event-put', 'snapshot_missing', 'snapshot_item'], ['event-put', 'snapshot_missing', 'snapshot_path']]);
    expect(writes(b)).toEqual([`PUT ${P42} ${HOME}caf%E9.ics`]);
    expect(b.t.logs.join('\n')).not.toMatch(/[\ud800-\udfff]|caf/);
  });

  it('a Latin-1 calendar name whose stray byte stands right before its "/" (`caf%E9/`) is sent with the option and refused without', async () => {
    const path = '/123/calendars/caf%E9/E1.ics';
    const setup = (dav: FakeDav): void => { dav.addCalendar('/123/calendars/caf%E9/'); dav.putResource(path, PLAIN); };
    const b = bed({ setup });
    expect((await b.h.http(get(path))).status).toBe(200);
    expect(b.state.snapshot()!.recorded).toMatchObject({ item: 'E1.ics', owner: 'caf\udce9', path, collection: '/123/calendars/caf%E9' });
    expect(b.dav.requests.map((r) => `${r.method} ${r.path}`)).toContain(`GET ${path}`);
    const off = bed({ davLegacy: false, setup });
    expect(await refusal(off.h.http(get(path)))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(off.dav.requests).toEqual([]);
  });

  it.each([
    [`${HOME}a%252F.ics`, 'path_double_encoding'], [`${HOME}a%25%32%46.ics`, 'path_double_encoding'], [`${HOME}a%2525.ics`, 'path_double_encoding'],
    [`${HOME}a%250D.ics`, 'path_double_encoding'], [`${HOME}a%25C0%25AF.ics`, 'path_double_encoding'], [`${HOME}a%C0%AF.ics`, 'path_percent_invalid'],
    [`${HOME}a%E0%80%AE.ics`, 'path_percent_invalid'], [`${HOME}a%F8%80%80%80%AF.ics`, 'path_percent_invalid'], ['/123/calendars/..%E9/E1.ics', 'path_percent_invalid'],
    [`${HOME}a%2F.ics`, 'path_encoded_separator'], [`${HOME}a%2e.ics`, 'path_encoded_dot'],
    [`${HOME}a%5c.ics`, 'path_encoded_separator'], ['/123/%63alendars/home/E1.ics', 'path_unmatched'],
  ] as const)('a guard holds with the option: %s → %s, nothing sent', async (path, rule) => {
    const b = bed();
    expect(await refusal(b.h.http(get(path)))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(ruleLines(b)).toEqual([['event-get', 'route_refused', rule]]);
    expect(b.dav.requests).toEqual([]);
  });
});

// =====================================================================================================================
describe('G. the skipped-entries event', () => {
  const HREF_SKIPPED = (n: number): string => `{"level":"warn","event":"upstream","reason":"href_skipped","count":${n}}`;
  const homeList = (): HttpRequest => ({ route: 'home-list', method: 'PROPFIND', host: P42, path: '/123/calendars/', headers: { depth: '1', 'content-type': XML }, body: '<x/>' });
  const probe = (): HttpRequest => ({ route: 'calendar-probe', method: 'PROPFIND', host: P42, path: HOME, headers: { depth: '0', 'content-type': XML }, body: '<x/>' });

  it('with the option (the calendar call): rendered as today\'s DAV client line exactly, nothing else, after a response on that route', async () => {
    const b = bed();
    await b.h.http(homeList());
    b.t.logs.length = 0;
    b.h.log.event('skip_malformed', { route: 'home-list', count: 2 });
    expect(b.t.logs).toEqual([HREF_SKIPPED(2)]);
  });

  it('at most one per response the handle returned on that route; none before one; per route', async () => {
    const b = bed();
    b.h.log.event('skip_malformed', { route: 'home-list', count: 1 });          // no response yet
    await b.h.http(homeList());
    await b.h.http(probe());
    b.t.logs.length = 0;
    b.h.log.event('skip_malformed', { route: 'home-list', count: 1 });
    b.h.log.event('skip_malformed', { route: 'home-list', count: 3 });          // a second for the same response: dropped
    b.h.log.event('skip_malformed', { route: 'calendar-probe', count: 4 });     // its own response
    b.h.log.event('skip_malformed', { route: 'events-query', count: 5 });       // no response on that route
    await b.h.http(homeList());
    b.h.log.event('skip_malformed', { route: 'home-list', count: 6 });
    expect(b.t.logs).toEqual([HREF_SKIPPED(1), HREF_SKIPPED(4), HREF_SKIPPED(6)]);
  });

  it('outside the per-call cap on connector events: rendered after MAX_LOG_EVENTS other events, which stay capped', async () => {
    const b = bed();
    await b.h.http(homeList());
    b.t.logs.length = 0;
    for (let i = 0; i < MAX_LOG_EVENTS + 5; i++) b.h.log.event('page', { reason: 'truncated' });
    b.h.log.event('skip_malformed', { route: 'home-list', count: 7 });
    expect(b.t.logs).toHaveLength(MAX_LOG_EVENTS + 1);
    expect(b.t.logs.at(-1)).toBe(HREF_SKIPPED(7));
  });

  it('an event naming a calendar route in any other shape is dropped (never rendered the connector-event way): an extra field, a reason, count 0 or a fraction, a getter; and after the call ended', async () => {
    const b = bed();
    await b.h.http(homeList());
    b.t.logs.length = 0;
    let reads = 0;
    for (const f of [
      { route: 'home-list', count: 1, reason: 'malformed' }, { route: 'home-list' }, { route: 'home-list', count: 0 }, { route: 'home-list', count: 1.5 },
      { route: 'home-list', count: 1_000_001 }, { route: 'home-list', count: '1' }, { route: 'home-list', get count() { reads++; return 1; } },
      Object.assign(Object.create({ x: 1 }) as object, { route: 'home-list', count: 1 }), { route: 'home-list', count: 1, [Symbol('s')]: 1 },
    ]) b.h.log.event('skip_malformed', f as never);
    expect(b.t.logs).toEqual([]);
    expect(reads).toBe(0);
    b.instance.end();
    b.h.log.event('skip_malformed', { route: 'home-list', count: 1 });
    expect(b.t.logs).toEqual([]);
  });

  it('an event that names no calendar route keeps its connector-event rendering (and its rules: an undeclared route or a free value is dropped)', async () => {
    const b = bed();
    for (const f of [{ count: 1 }, { route: 'nope', count: 1 }, null, 'home-list', { reason: 'nope' }]) b.h.log.event('skip_malformed', f as never);
    expect(b.t.logs).toEqual([`{"level":"info","event":"upstream","cid":"${b.t.sctx.correlationId}","code":"skip_malformed","connector":"icloud-calendar","count":1}`]);
  });

  it('without the option (no call sets it but the calendar entry): the connector-event line, exactly as before', async () => {
    const b = bed({ davLegacy: false });
    await b.h.http(homeList());
    b.t.logs.length = 0;
    b.h.log.event('skip_malformed', { route: 'home-list', count: 2 });
    expect(b.t.logs).toEqual([`{"level":"info","event":"upstream","cid":"${b.t.sctx.correlationId}","route":"home-list","code":"skip_malformed","connector":"icloud-calendar","count":2}`]);
  });

  it('mail is unchanged: the Graph connector\'s own event (route and reason) renders byte for byte as before, and on the canary DAV declaration too', () => {
    const f = fakeBearer(CONNECTOR_DECLS['graph-mail'], []);
    f.handles.log.event('skip_malformed', { route: 'folders', reason: 'malformed' });
    expect(f.lines).toEqual([`{"level":"info","event":"upstream","cid":"${f.correlationId}","route":"folders","code":"skip_malformed","reason":"malformed","connector":"graph-mail"}`]);
    const t = harness();
    t.h.log.event('skip_malformed', { route: 'item-get', count: 2, reason: 'malformed' });
    expect(t.lines).toEqual(['{"level":"info","event":"upstream","cid":"cid-canary-0001","route":"item-get","code":"skip_malformed","reason":"malformed","connector":"canary-dav","count":2}']);
  });
});

// =====================================================================================================================
describe('H. the error-recording hook on the DAV path', () => {
  it('every refusal, the silent deadline and a write-redirect refusal are handed to the hook as the very object thrown; the transport\'s own errors are not', async () => {
    const b = bed();
    const caught: unknown[] = [];
    const keep = async (p: Promise<unknown>): Promise<void> => { await p.catch((e: unknown) => { caught.push(e); }); };
    await keep(b.h.http(get('/123/notes/E1.ics')));                       // route refused
    await keep(b.h.http(get(E1, 'evil.example')));                        // host refused
    await keep(b.h.http(put(E1, '"e1"')));                                // snapshot missing
    await keep(b.h.http(get(`${HOME}NOPE.ics`)));                         // the transport's own not_found
    expect(caught).toHaveLength(4);
    expect(b.recorded).toEqual([caught[0], caught[1], caught[2]]);
    expect(b.recorded[0]).toBe(caught[0]);
    expect((caught[3] as BridgeError).code).toBe('not_found');
    const late = bed({ deadlineAt: Date.now() - 1 });
    const e = await late.h.http(get(E1)).catch((x: unknown) => x);
    expect(late.recorded).toEqual([e]);
    expect(late.recorded[0]).toBe(e);
  });

  it('a thrown non-BridgeError becomes upstream_unavailable{network}, recorded (as on the bearer path); the thrown value is never handed on', async () => {
    const seen: unknown[] = [];
    const t = harness({
      modules: { createConnectorHandles: <S,>(i: ConnectorInstanceInput<S>) => createConnectorHandles<S>({ ...i, recordError: (x) => { seen.push(x); } }), compileManifest, bindSettings },
    });
    t.egress.davResponder = () => { throw new TypeError(CANARY); };
    const e = await t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0' }, body: '<x/>' }).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(BridgeError);
    expect((e as BridgeError).detail.reason).toBe('network');
    expect(seen).toHaveLength(1);
    expect(seen[0]).toBe(e);
    expect(JSON.stringify(e) + String((e as Error).message)).not.toContain(CANARY);
  });
});

// =====================================================================================================================
describe('I. the deadline refusal of a basic endpoint is silent (today\'s DAV client checked it without a line)', () => {
  it('a passed deadline and an aborted signal: upstream_unavailable{deadline}, no line, nothing sent, recorded', async () => {
    const late = bed({ deadlineAt: Date.now() - 1 });
    expect(await refusal(late.h.http(get(E1)))).toEqual({ code: 'upstream_unavailable', reason: 'deadline' });
    const ac = new AbortController();
    ac.abort();
    const aborted = bed({ signal: ac.signal });
    expect(await refusal(aborted.h.http(get(E1)))).toEqual({ code: 'upstream_unavailable', reason: 'deadline' });
    for (const b of [late, aborted]) {
      expect(b.t.logs).toEqual([]);
      expect(b.dav.requests).toEqual([]);
      expect(b.recorded).toHaveLength(1);
    }
  });

  it('waiting for a slot past the deadline is silent too; a bearer endpoint keeps its refusal line', async () => {
    const t = harness({ deadlineMs: 30 });
    const pending: (() => void)[] = [];
    const original = t.egress.davResponder;
    t.egress.davResponder = (r) => new Promise((resolve) => { pending.push(() => resolve(original(r))); });
    const busy = [0, 1].map(() => t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0' }, body: '<x/>' }));
    const waiting = t.h.http({ route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0' }, body: '<x/>' });
    expect(await refusal(waiting)).toEqual({ code: 'upstream_unavailable', reason: 'deadline' });
    expect(t.lines).toEqual([]);
    for (const p of pending) p();
    await Promise.all(busy);
    const f = fakeBearer(CONNECTOR_DECLS['graph-mail'], [], { deadlineMs: 10 });
    f.clock.advance(10);
    await f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' }).catch(() => undefined);
    expect(f.lines.map((l) => JSON.parse(l).reason)).toEqual(['deadline']);
  });
});

// =====================================================================================================================
describe('J. no refusal echoes a value', () => {
  it('canary values in paths, hosts, tags and bodies never reach a line or an error detail', async () => {
    const b = bed();
    await b.h.http(get(E1));
    decided(b);
    backedUp(b);
    const errors: unknown[] = [];
    for (const req of [
      get(`/123/calendars/home/${CANARY}%2F.ics`), get(E1, `${CANARY}.example`), put(`${HOME}${CANARY}.ics`, '"e1"'), put(E1, `"${CANARY}"`),
      put(E1, '*'), { ...put(E1, '"e1"'), body: `BEGIN:VCALENDAR\r\nATTENDEE:mailto:${CANARY}@evil.example\r\nEND:VCALENDAR\r\n` },
      { route: CANARY, method: 'GET', path: '/' } as HttpRequest, { ...get(E1), headers: { [`x-${CANARY}`]: CANARY } } as HttpRequest,
    ]) errors.push(await b.h.http(req).catch((e: unknown) => e));
    expect(errors.every((e) => e instanceof BridgeError)).toBe(true);
    const dump = `${b.t.logs.join('\n')}\n${errors.map((e) => `${(e as BridgeError).message} ${JSON.stringify((e as BridgeError).detail)}`).join('\n')}`;
    expect(dump).not.toContain(CANARY);
    expect(b.dav.requests.filter((r) => r.method !== 'GET')).toEqual([]);
  });
});

// =====================================================================================================================
describe('K. the legacy option is core-only: not reachable from the handles, and not settable through a request', () => {
  it('nothing reachable from the handles names it, and request fields that try to set it change nothing', async () => {
    const b = bed({ davLegacy: false });
    const names = new Set<string>();
    const walk = (v: unknown, depth: number): void => {
      if (depth > 4 || v === null || (typeof v !== 'object' && typeof v !== 'function')) return;
      for (const k of Reflect.ownKeys(v as object)) {
        names.add(String(k));
        const d = Object.getOwnPropertyDescriptor(v, k);
        if (d !== undefined && 'value' in d) walk(d.value, depth + 1);
      }
    };
    walk(b.h, 0);
    for (const n of names) expect(n.toLowerCase(), n).not.toMatch(/legacy|spelling|recordsnapshot|markbackedup/);
    const sneaky = { ...get(`${HOME}%7Euser.ics`), davLegacy: true, davLegacySpellings: true, options: { davLegacySpellings: true } } as HttpRequest;
    expect(await refusal(b.h.http(sneaky))).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(ruleLines(b)).toEqual([['event-get', 'route_refused', 'path_noncanonical_escape']]);
  });

  it('the option on a declaration without basic endpoints changes nothing (bearer routes ignore it; their events keep their rendering)', async () => {
    const f = fakeBearer(CONNECTOR_DECLS['graph-mail'], []);
    const g = createConnectorHandles({ ...f.input, davLegacy: true });
    await g.handles.http({ route: 'message-meta', method: 'GET', path: '/v1.0/me/messages/AAMk%7Eabc' }).catch(() => undefined);
    g.handles.log.event('skip_malformed', { route: 'folders', reason: 'malformed' });
    expect(f.lines.map((l) => JSON.parse(l))).toEqual([
      { level: 'warn', event: 'upstream', cid: f.correlationId, route: 'message-meta', code: 'route_refused', reason: 'path_noncanonical_escape' },
      { level: 'info', event: 'upstream', cid: f.correlationId, route: 'folders', code: 'skip_malformed', reason: 'malformed', connector: 'graph-mail' },
    ]);
  });
});

// =====================================================================================================================
// L. D4c-contacts: the CardDAV connector's two legacy events, rendered under the option as today's CardDAV lines
// (the old src/contacts/carddav.ts list() and etagAfterWrite()), each at most once per response the handle returned
// through a `carddav` transport, outside MAX_LOG_EVENTS; dropped without the option.
describe('L. the CardDAV legacy lines (card_href_skipped, etag_lookup_failed)', () => {
  const CARD_HOST = 'p42-contacts.icloud.com';
  const CARD_SKIPPED = (n: number): string => `{"level":"warn","event":"upstream","upstream":"carddav","reason":"card_href_skipped","count":${n}}`;
  const ETAG_FAILED = '{"level":"warn","event":"upstream","upstream":"carddav","reason":"etag_lookup_failed"}';

  /** Exactly how the contacts call entry builds a contacts call's handles (src/gateway/dav-call.ts). */
  function cardBed(o: { readonly davLegacy?: boolean; readonly service?: 'carddav' | 'caldav' } = {}): Bed {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    dav.putResource(`${dav.addressBookPath}A.vcf`, 'BEGIN:VCARD\r\nVERSION:3.0\r\nUID:A\r\nFN:A\r\nEND:VCARD\r\n', 'text/vcard; charset=utf-8');
    const t = createTestDeps({ dav });
    const decl = CONNECTOR_DECLS['icloud-contacts'] as ConnectorManifestDecl;
    const client = new DavClient({
      egress: t.egress, service: 'carddav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')),
      log: t.log, sctx: t.sctx,
    });
    const compiled = compileManifest(decl, 'bridge.test');
    if (!compiled.ok) throw new Error('icloud-contacts does not compile');
    const bound = bindSettings(compiled.manifest, {});
    if (!bound.ok) throw new Error('icloud-contacts does not bind');
    const basic: BasicTransport = {
      service: o.service ?? 'carddav',
      davFetch: (req) => client.send(req.method, req.url, req.headers ?? {}, req.body, req.onRedirect !== undefined ? { onRedirect: req.onRedirect } : undefined),
    };
    const state = createCallState();
    const recorded: BridgeError[] = [];
    const instance = createConnectorHandles({
      decl, checker: bound.checker, account: { id: 'icloud', address: null, selfAddresses: ['owner@icloud.com'], timeZone: 'UTC' },
      writable: false, callKind: 'read', settings: {}, transports: { basic }, cache: new FakeCache(), log: t.log, correlationId: t.sctx.correlationId,
      now: () => Date.now(), deadlineAt: t.sctx.deadlineAt, signal: t.sctx.signal, budget: { take: () => true, remaining: 1 },
      call: state, ...(o.davLegacy === false ? {} : { davLegacy: true }), recordError: (e) => { recorded.push(e); },
    });
    return { dav, t, state, h: instance.handles, instance, recorded, lines: () => t.logs.map((l) => JSON.parse(l) as Record<string, unknown>) };
  }
  const bookList = (b: Bed): HttpRequest => ({
    route: 'book-list', method: 'PROPFIND', host: CARD_HOST, path: b.dav.addressBookPath, headers: { depth: '1', 'content-type': XML }, body: '<x/>',
  });

  it("with the option (the contacts call): today's two CardDAV lines exactly, nothing else, after a response", async () => {
    const b = cardBed();
    await b.h.http(bookList(b));
    b.t.logs.length = 0;
    b.h.log.event('card_href_skipped', { count: 2 });
    b.h.log.event('etag_lookup_failed');
    expect(b.t.logs).toEqual([CARD_SKIPPED(2), ETAG_FAILED]);
  });

  it('each at most once per response the handle returned through the carddav transport, none before one; the two codes counted apart', async () => {
    const b = cardBed();
    b.h.log.event('card_href_skipped', { count: 1 });   // no response yet
    b.h.log.event('etag_lookup_failed');                // no response yet
    await b.h.http(bookList(b));
    b.t.logs.length = 0;
    b.h.log.event('card_href_skipped', { count: 3 });
    b.h.log.event('card_href_skipped', { count: 4 });   // a second for the same response: dropped
    b.h.log.event('etag_lookup_failed');
    b.h.log.event('etag_lookup_failed', {});            // a plain empty object is no fields; a second: dropped
    await b.h.http(bookList(b));
    b.h.log.event('etag_lookup_failed', {});
    b.h.log.event('card_href_skipped', { count: 5 });
    expect(b.t.logs).toEqual([CARD_SKIPPED(3), ETAG_FAILED, ETAG_FAILED, CARD_SKIPPED(5)]);
  });

  it('outside the per-call cap on connector events', async () => {
    const b = cardBed();
    await b.h.http(bookList(b));
    b.t.logs.length = 0;
    for (let i = 0; i < MAX_LOG_EVENTS + 5; i++) b.h.log.event('page', { reason: 'truncated' });
    b.h.log.event('card_href_skipped', { count: 7 });
    b.h.log.event('etag_lookup_failed');
    expect(b.t.logs).toHaveLength(MAX_LOG_EVENTS + 2);
    expect(b.t.logs.slice(-2)).toEqual([CARD_SKIPPED(7), ETAG_FAILED]);
  });

  it('any other shape is dropped (never rendered another way): a route beside the count, a reason, count 0, a fraction, a string, too large, a getter (never run), an inherited or symbol key, a field on etag_lookup_failed; and after the call ended', async () => {
    const b = cardBed();
    await b.h.http(bookList(b));
    b.t.logs.length = 0;
    let reads = 0;
    for (const f of [
      { route: 'book-list', count: 1 }, { count: 1, reason: 'malformed' }, {}, { count: 0 }, { count: 1.5 }, { count: '1' }, { count: 1_000_001 },
      { get count() { reads++; return 1; } }, Object.assign(Object.create({ x: 1 }) as object, { count: 1 }), { count: 1, [Symbol('s')]: 1 }, null, 'x',
    ]) b.h.log.event('card_href_skipped', f as never);
    for (const f of [{ count: 1 }, { reason: 'x' }, null, 'x', 0, Object.create({ x: 1 }) as object]) b.h.log.event('etag_lookup_failed', f as never);
    expect(b.t.logs).toEqual([]);
    expect(reads).toBe(0);
    b.instance.end();
    b.h.log.event('card_href_skipped', { count: 1 });
    b.h.log.event('etag_lookup_failed');
    expect(b.t.logs).toEqual([]);
  });

  it('without the option, or over a transport that is not carddav, neither is ever rendered (they are not connector-event codes)', async () => {
    for (const b of [cardBed({ davLegacy: false }), cardBed({ service: 'caldav' })]) {
      await b.h.http(bookList(b)).catch(() => undefined);
      b.t.logs.length = 0;
      b.h.log.event('card_href_skipped', { count: 2 });
      b.h.log.event('etag_lookup_failed');
      expect(b.t.logs).toEqual([]);
    }
  });

  it("the multistatus parser's own skip_malformed event on a card route is today's href_skipped line, beside the CardDAV one", async () => {
    const b = cardBed();
    await b.h.http(bookList(b));
    b.t.logs.length = 0;
    b.h.log.event('skip_malformed', { route: 'book-list', count: 1 });
    b.h.log.event('card_href_skipped', { count: 2 });
    expect(b.t.logs).toEqual(['{"level":"warn","event":"upstream","reason":"href_skipped","count":1}', CARD_SKIPPED(2)]);
  });
});

// =====================================================================================================================
describe('L. S5a, wide routes: the owner is bound from the end of the path, at any depth', () => {
  // Path shapes of three servers, each a calendar collection with an event in it.
  const SHAPES = ['/owner/work/', '/remote.php/dav/calendars/owner/work/', '/a/b/c/d/e/f/g/work/'];
  const seeded = (dav: FakeDav): void => {
    for (const c of SHAPES) {
      dav.addCalendar(c);
      dav.putResource(`${c}E9.ics`, PLAIN);
    }
    dav.addCalendar('/owner/other/');
    dav.putResource('/owner/other/E9.ics', PLAIN);
  };

  it('a snapshot records the collection that ends at the owner, and the overwrite of that event is sent', async () => {
    for (const c of SHAPES) {
      const b = bed({ generic: true, setup: seeded });
      await b.h.http(get(`${c}E9.ics`));
      expect(b.state.snapshot()!.recorded, c).toMatchObject({ item: 'E9.ics', owner: 'work', collection: c.slice(0, -1), path: `${c}E9.ics` });
      decided(b);
      backedUp(b);
      await b.h.http(put(`${c}E9.ics`, b.state.snapshot()!.recorded.etag!, P42, PLAIN));
      expect(writes(b), c).toEqual([`PUT ${P42} ${c}E9.ics`]);
    }
  });

  it('the same item and calendar name under another path is another collection: refused, nothing written', async () => {
    const b = bed({ generic: true, setup: (dav) => { seeded(dav); dav.addCalendar('/other/work/'); dav.putResource('/other/work/E9.ics', PLAIN); } });
    await b.h.http(get('/owner/work/E9.ics'));
    decided(b);
    backedUp(b);
    const etag = b.state.snapshot()!.recorded.etag!;
    expect((await refusal(b.h.http(put('/other/work/E9.ics', etag, P42, PLAIN)))).reason).toBe('snapshot_missing');
    expect((await refusal(b.h.http(put('/owner/other/E9.ics', etag, P42, PLAIN)))).reason).toBe('snapshot_missing');
    expect(writes(b)).toEqual([]);
  });

  it('the iCloud declaration still refuses these shapes (its routes are narrow)', async () => {
    const b = bed({ setup: seeded });
    expect((await refusal(b.h.http(get('/owner/work/E9.ics')))).reason).toBe('route_refused');
    expect(b.dav.requests).toEqual([]);
  });
});
