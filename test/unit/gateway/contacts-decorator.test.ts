// The observe-mode decorator (src/gateway/checked-egress.ts) writes nothing for the contacts requests the new path sends
// (GATEWAY-CONTRACTS C§23.7, C§24; any such line is a defect). The mirror of calendar-decorator.test.ts for CardDAV: in
// production every service's egress is the decorator around the real egress; the contacts facade builds its DavClient on
// that egress, and from D4c-contacts the contacts call's handles send every request through that client
// (DavClient.send). So every CardDAV request still passes the decorator, AFTER the enforcing handle checked it against
// the same declaration. Over the fake iCloud server, with the real egress, the real decorator, the real DavClient and the
// real handles built as the contacts call entry builds them (src/gateway/dav-call.ts):
//  - every request a contacts call makes (discovery on the entry host, the home listing, the book listing, a multiget,
//    the snapshot GET, the entity-tag lookup, create, overwrite and delete, a read and a write redirected to another
//    partition) reaches the decorator and produces no observation line;
//  - a request the handle refuses never reaches the decorator: nothing is observed, only the handle's refusal line;
//  - the decorator in this wiring is live: a request no declared route accepts, handed to it, is observed;
//  - the one exception: the three legacy spellings R2, R4 and R5, which the contacts call's handles accept, are reported
//    by the decorator, which never passes the option, exactly as today.
import { describe, expect, it } from 'vitest';
import { vcardContactInspector } from '../../../src/categories/contacts/inspect';
import type { DavHttpRequest, Egress } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { secretFingerprint } from '../../../src/core/secrets';
import type { ConnectorHandles, HttpRequest, Json } from '../../../src/gateway/contract';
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

const P42 = 'p42-contacts.icloud.com';
const XML = 'application/xml; charset=utf-8';
const TYPE = 'text/vcard; charset=utf-8';
const vcf = (uid: string, extra = ''): string => `BEGIN:VCARD\r\nVERSION:3.0\r\nUID:${uid}\r\nFN:Person ${uid}\r\nN:${uid};Person;;;\r\n`
  + `EMAIL;TYPE=INTERNET:${uid.toLowerCase()}@example.org\r\n${extra}END:VCARD\r\n`;

interface Bed {
  readonly t: TestDeps; readonly dav: FakeDav; readonly h: ConnectorHandles<unknown>; readonly state: CallStateWriter;
  /** The address book path. */
  readonly book: string;
  /** Every request that reached the decorator ('<method> <url>'). */
  readonly reached: string[];
  /** The decorator itself. */
  readonly decorator: Egress;
}

/** The new contacts path: handles → DavClient.send → the decorator → the real egress → the fake iCloud server. */
function bed(setup?: (dav: FakeDav, book: string) => void): Bed {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  const book = dav.addressBookPath;
  dav.putResource(`${book}C1.vcf`, vcf('C1'), TYPE);
  setup?.(dav, book);
  const t = createTestDeps({ dav });
  // A fresh checker source per bed, so this file's lines never use up the real source's per-isolate caps.
  const source = { decls: CONNECTOR_DECLS, compileManifest, bindSettings, checkRequest, checkHost };
  const decorator = checkedEgress(t.egress, { log: t.log, publicHostname: t.cfg.hostname, source });
  const reached: string[] = [];
  const spied: Egress = { ...decorator, davFetch: (req: DavHttpRequest) => { reached.push(`${req.method} ${req.url}`); return decorator.davFetch(req); } };
  const client = new DavClient({
    egress: spied, service: 'carddav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')),
    log: t.log, sctx: t.sctx,
  });
  const decl = CONNECTOR_DECLS['icloud-contacts'];
  const compiled = compileManifest(decl, t.cfg.hostname);
  if (!compiled.ok) throw new Error('icloud-contacts does not compile');
  const bound = bindSettings(compiled.manifest, {});
  if (!bound.ok) throw new Error('icloud-contacts does not bind');
  const basic: BasicTransport = {
    service: 'carddav',
    davFetch: (req) => client.send(req.method, req.url, req.headers ?? {}, req.body, req.onRedirect !== undefined ? { onRedirect: req.onRedirect } : undefined),
  };
  const state = createCallState();
  const h = createConnectorHandles({
    decl, checker: bound.checker, account: { id: 'icloud', address: null, selfAddresses: ['owner@icloud.com'], timeZone: 'UTC' },
    writable: true, callKind: 'write', settings: {}, transports: { basic }, cache: new FakeCache(), log: t.log, correlationId: t.sctx.correlationId,
    now: () => Date.now(), deadlineAt: t.sctx.deadlineAt, signal: t.sctx.signal, budget: { take: () => true, remaining: 1 }, call: state, davLegacy: true,
  }).handles;
  return { t, dav, h, state, book, reached, decorator };
}

/** The observation lines the decorator wrote (any of its closed codes). */
const observations = (t: TestDeps): Record<string, string | number>[] =>
  t.records().filter((r) => r.event === 'upstream' && (OBSERVATION_CODES as readonly unknown[]).includes(r.reason));

const propfind = (route: string, path: string, depth: '0' | '1', host?: string): HttpRequest =>
  ({ route, method: 'PROPFIND', path, ...(host !== undefined ? { host } : {}), headers: { depth, 'content-type': XML }, body: '<d:propfind xmlns:d="DAV:"/>' });

/** The snapshot's own text with one line added (an add-only edit the `vcard-contact` inspector admits). */
const edited = (text: string): string => text.replace('END:VCARD', 'NOTE:added\r\nEND:VCARD');

describe('the decorator stays silent for every request of the new contacts path', () => {
  it('discovery, home and book listings, multiget, snapshot, entity-tag lookup, create, overwrite and delete: every request reaches the decorator, no line', async () => {
    const b = bed();
    const card = `${b.book}C1.vcf`;
    const created = `${b.book}0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D.vcf`;
    await b.h.http(propfind('principal', '/', '0'));
    await b.h.http(propfind('home-set', '/123/principal/', '0', P42));
    await b.h.http(propfind('home-list', '/123/carddavhome/', '1', P42));
    await b.h.http(propfind('book-list', b.book, '1', P42));
    await b.h.http({
      route: 'multiget', method: 'REPORT', host: P42, path: b.book, headers: { depth: '1', 'content-type': XML },
      body: `<c:addressbook-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><c:address-data/></d:prop><d:href>${card}</d:href></c:addressbook-multiget>`,
    });
    await b.h.http({ route: 'card-get', method: 'GET', host: P42, path: card });
    await b.h.http(propfind('card-etag', card, '0', P42));
    await b.h.http({ route: 'card-create', method: 'PUT', host: P42, path: created, headers: { 'content-type': TYPE, 'if-none-match': '*' }, body: vcf('NEW') });
    const text = b.state.snapshotText()!;
    b.state.markBackedUp();
    await b.h.http({ route: 'card-put', method: 'PUT', host: P42, path: card, headers: { 'content-type': TYPE, 'if-match': b.state.snapshot()!.recorded.etag! }, body: edited(text) });
    // A new reading (the PUT changed the tag), backed up, then the delete.
    await b.h.http({ route: 'card-get', method: 'GET', host: P42, path: card });
    b.state.snapshotText();
    b.state.markBackedUp();
    await b.h.http({ route: 'card-delete', method: 'DELETE', host: P42, path: card, headers: { 'if-match': b.state.snapshot()!.recorded.etag! } });
    expect(b.reached.map((r) => r.split(' ')[0])).toEqual(['PROPFIND', 'PROPFIND', 'PROPFIND', 'PROPFIND', 'REPORT', 'GET', 'PROPFIND', 'PUT', 'PUT', 'GET', 'DELETE']);
    expect(observations(b.t)).toEqual([]);
    // Pass-through: everything that reached the decorator reached the real egress, in the same order.
    expect(b.t.egressCalls.map((c) => c.detail)).toEqual(b.reached);
    expect(b.dav.getResource(card)).toBeUndefined();
  });

  it('a read and a write redirected to another partition: followed, and still no line (the final host is a declared partition)', async () => {
    const b = bed();
    const card = `${b.book}C1.vcf`;
    b.dav.redirect({ host: P42, path: card, to: `https://p43-contacts.icloud.com${card}`, status: 307, times: 1 });
    await b.h.http({ route: 'card-get', method: 'GET', host: P42, path: card });
    const text = b.state.snapshotText()!;
    b.state.markBackedUp();
    b.dav.redirect({ host: P42, path: card, to: `https://p43-contacts.icloud.com${card}`, status: 308, times: 1 });
    await b.h.http({ route: 'card-put', method: 'PUT', host: P42, path: card, headers: { 'content-type': TYPE, 'if-match': b.state.snapshot()!.recorded.etag! }, body: edited(text) });
    expect(b.dav.requests.map((r) => `${r.method} ${r.host}`)).toEqual(['GET p42-contacts.icloud.com', 'GET p43-contacts.icloud.com', 'PUT p42-contacts.icloud.com', 'PUT p43-contacts.icloud.com']);
    await new Promise((r) => setTimeout(r, 0));   // the decorator's response-side check runs after the call returned
    expect(observations(b.t)).toEqual([]);
  });
});

describe('a request the handle refuses never reaches the decorator', () => {
  it("an undeclared path, a foreign host, an unbound overwrite and a write redirected to another path: nothing observed, only the handle's lines", async () => {
    const b = bed();
    const card = `${b.book}C1.vcf`;
    const refused: unknown[] = [];
    for (const req of [
      { route: 'card-get', method: 'GET', host: P42, path: '/123/notes/C1.vcf' }, { route: 'card-get', method: 'GET', host: 'evil.example', path: card },
      { route: 'card-delete', method: 'DELETE', host: P42, path: card, headers: { 'if-match': '"e1"' } },
    ] as HttpRequest[]) refused.push(await b.h.http(req).catch((e: unknown) => e));
    expect(refused.every((e) => e instanceof BridgeError)).toBe(true);
    expect(b.reached).toEqual([]);
    // The write redirected to another path: the first request reaches the decorator, the refused hop never does.
    await b.h.http({ route: 'card-get', method: 'GET', host: P42, path: card });
    const text = b.state.snapshotText()!;
    b.state.markBackedUp();
    b.dav.redirect({ host: P42, path: card, to: `https://${P42}${b.book}OTHER.vcf`, status: 307, times: 1 });
    expect(await b.h.http({ route: 'card-put', method: 'PUT', host: P42, path: card, headers: { 'content-type': TYPE, 'if-match': b.state.snapshot()!.recorded.etag! }, body: edited(text) })
      .catch((e: BridgeError) => e.detail.reason)).toBe('redirect_rejected');
    expect(b.dav.requests.filter((r) => r.path.endsWith('OTHER.vcf'))).toEqual([]);
    expect(observations(b.t)).toEqual([]);
    expect(b.t.records().filter((r) => r.event === 'upstream').map((r) => [r.route, r.code, r.reason])).toEqual([
      ['card-get', 'route_refused', 'path_unmatched'], ['card-get', 'host_refused', 'host_not_declared'],
      ['card-delete', 'snapshot_missing', 'snapshot_missing'], ['card-put', 'upstream_unavailable', 'redirect_refused'],
    ]);
  });
});

describe('the decorator in this wiring is live (the silence above is not vacuous)', () => {
  it('a CardDAV request no declared route accepts, handed to that very decorator, is observed', async () => {
    const b = bed();
    await Promise.resolve(b.decorator.davFetch({ service: 'carddav', method: 'GET', url: `https://${P42}/123/notes/x.txt`, headers: {}, timeoutMs: 20_000, maxResponseBytes: 8_388_608 }))
      .catch(() => null);
    expect(observations(b.t).map((r) => [r.reason, r.connector, r.code])).toEqual([['route_unmatched', 'icloud-contacts', 'path_unmatched']]);
  });
});

describe('the legacy spellings (a non-canonical escape, an invalid or double percent-encoding, a non-ASCII If-Match) pass the handles and are reported by the decorator exactly as today', () => {
  it("R2, R4 and R5 pass the contacts call's handles and reach the server; the decorator, which never passes the option, writes today's line for each", async () => {
    const b = bed((dav, book) => {
      dav.putResource(`${book}%7Euser-1.vcf`, vcf('U'), TYPE);
      dav.putResource(`${book}caf%E9.vcf`, vcf('C'), TYPE);
      dav.putResource(`${book}abc%2540google.com.vcf`, vcf('G'), TYPE);
      dav.route('PUT', `${book}latin.vcf`, () => new Response(null, { status: 204 }));
    });
    for (const path of [`${b.book}%7Euser-1.vcf`, `${b.book}caf%E9.vcf`, `${b.book}abc%2540google.com.vcf`]) {
      expect((await b.h.http({ route: 'card-get', method: 'GET', host: P42, path })).status, path).toBe(200);
    }
    // A snapshot whose entity tag the server sent with Latin-1 characters (recorded as the handle records one, its parsed
    // value the route's parser output; a fake response header cannot carry those bytes unchanged), then the overwrite.
    const latin = vcf('L');
    b.state.recordSnapshot({
      route: 'card-get', item: 'latin.vcf', owner: 'card', host: P42, collection: b.book.slice(0, -1), path: `${b.book}latin.vcf`, container: null,
      status: 200, etag: '"café-1"', parsed: vcardContactInspector.parse!(new TextEncoder().encode(latin)) as Json,
    }, latin);
    b.state.snapshotText();
    b.state.markBackedUp();
    expect((await b.h.http({ route: 'card-put', method: 'PUT', host: P42, path: `${b.book}latin.vcf`, headers: { 'content-type': TYPE, 'if-match': '"café-1"' }, body: edited(latin) })).status).toBe(204);
    expect(observations(b.t).map((r) => [r.reason, r.route, r.code])).toEqual([
      ['route_unmatched', 'card-get', 'path_noncanonical_escape'], ['route_unmatched', 'card-get', 'path_percent_invalid'],
      ['route_unmatched', 'card-get', 'path_double_encoding'], ['route_unmatched', 'card-put', 'header_value_non_ascii'],
    ]);
  });
});
