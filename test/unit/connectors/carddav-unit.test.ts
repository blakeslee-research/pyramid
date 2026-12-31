// The CardDAV connectors (src/connectors/carddav/index.ts and the iCloud preset src/connectors/icloud-contacts/index.ts)
// against the FROZEN old CardDAV layer: test/oracle/contacts-carddav-head.ts (the CardDav class) over the frozen discovery
// (test/oracle/dav-discovery-head.ts) and the frozen DAV client (test/oracle/dav-client-head.ts), method by method, in the
// old service's call sequences (test/oracle/contacts-service-head.ts), over two identically seeded scripted worlds (FakeDav
// behind the real egress, FakeState).
//
// THE TWO SIDES. The old side is the frozen code exactly as the old contacts service called it. The new side is the
// connector over test handles that stand in for the core: every request is matched by the REAL route checker compiled from
// the connector's own declaration (src/gateway/routes.ts), and the match's URL, headers (today's spelling, in the DAV
// adapter's fixed order) and body are handed to the frozen DAV client's request routine, which is what the transport below
// the handle (DavClient.send) runs. A GET on the snapshot route is recorded as the core records it. The cache is the
// FakeState cache under the key the connector names; its failures reach the connector unswallowed. A `skip_malformed`,
// `card_href_skipped` or `etag_lookup_failed` event is recorded as emitted and rendered into the shared log as the core
// renders it under the legacy DAV option (today's lines).
//
// WHAT IS COMPARED, per case: every egress request (method, URL, header JSON in order, body as wire bytes, response limit),
// every request the server saw, every state call with its arguments, every log line, the server's store afterwards, and the
// result or the error (code and detail).
import { describe, expect, it } from 'vitest';
import type { DavHttpResponse, Egress } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { strongEtagOrNull } from '../../../src/core/etag';
import { secretFingerprint } from '../../../src/core/secrets';
import type { ContactsConnector } from '../../../src/categories/contacts/dto';
import { carddavConnector, carddavImpl } from '../../../src/connectors/carddav/index';
import { carddav } from '../../../src/connectors/carddav/manifest';
import { icloudContactsConnector } from '../../../src/connectors/icloud-contacts/index';
import { icloudContacts } from '../../../src/connectors/icloud-contacts/manifest';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import type { AnyConnectorManifest, ConnectorHandles, ConnectorLogCode, HttpRequest, HttpResponse, SafeLogFields } from '../../../src/gateway/contract';
import { bindSettings, checkRequest, compileManifest } from '../../../src/gateway/routes';
import { CardDav, type MultigetBatch } from '../../oracle/contacts-carddav-head';
import { DavClient } from '../../oracle/dav-client-head';
import { discoverHome, withHome, type DavHome } from '../../oracle/dav-discovery-head';
import { FakeDav, type FakeEtagStyle } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { connectorRulesAll, SAFE_PROTOCOLS } from '../../security/scan-lib';

const CARDDAV_SOURCE: string = (import.meta.glob('/src/connectors/carddav/index.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/connectors/carddav/index.ts'] ?? '';
const ICLOUD_SOURCE: string = (import.meta.glob('/src/connectors/icloud-contacts/index.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/connectors/icloud-contacts/index.ts'] ?? '';
const GENERIC: AnyConnectorManifest = carddavConnector;

const NOW = Date.UTC(2026, 10, 16, 9, 0, 0);
const XML = 'application/xml; charset=utf-8';
const KEY = 'dav:carddav';
const HOME: DavHome = { origin: 'https://p42-contacts.icloud.com', principalPath: '/123/principal/', homePath: '/123/carddavhome/', collectionPath: '/123/carddavhome/card/' };
/** A home the cache may hold but the server no longer serves (another account number: the declared routes still match). */
const STALE: DavHome = { ...HOME, principalPath: '/999/principal/', homePath: '/999/carddavhome/', collectionPath: '/999/carddavhome/card/' };
const cacheValue = (h: DavHome): string => JSON.stringify({ v: 1, ...h });
const BOOK = '/123/carddavhome/card/';
const C1 = `${BOOK}C1.vcf`;
const C2 = `${BOOK}C2.vcf`;
const UID = '0F8FAD5B-D9CB-469F-A165-70867728950E';
const NEW_PATH = `${BOOK}${UID}.vcf`;
const CRLF = '\r\n';
const card = (uid: string, fn: string): string => ['BEGIN:VCARD', 'VERSION:3.0', `UID:${uid}`, `FN:${fn}`, `N:${fn};;;;`, 'END:VCARD', ''].join(CRLF);
const CARD1 = card('C1', 'Ada Lovelace');
const CARD2 = card('C2', 'Bob Plain');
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

/** The cards every world starts with. */
function standard(dav: FakeDav): void {
  dav.putResource(C1, CARD1);
  dav.putResource(C2, CARD2);
  dav.putResource(`${BOOK}C3.VCF`, card('C3', 'Cy Third'));
  dav.putResource(`${BOOK}notes.txt`, 'not a card', 'text/plain');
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
    egress, service: 'carddav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx,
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
        if (code === 'card_href_skipped') w.t.log.warn('upstream', { upstream: 'carddav', reason: 'card_href_skipped', count: f?.count });
        if (code === 'etag_lookup_failed') w.t.log.warn('upstream', { upstream: 'carddav', reason: 'etag_lookup_failed' });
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

interface OldSide { readonly w: World; readonly cd: CardDav }
interface NewSide { readonly w: World; readonly conn: ContactsConnector; readonly th: TestHandles }
interface Flow { readonly old: (s: OldSide) => Promise<unknown>; readonly neu: (s: NewSide) => Promise<unknown> }
interface Compared { readonly old: World; readonly neu: World; readonly result: Settled; readonly th: TestHandles }

/** Runs `flow` on both sides over twin worlds and asserts everything observable equal; returns both sides. */
async function compare(seed: Seed, flow: Flow, m: AnyConnectorManifest = icloudContactsConnector, settings: unknown = {}): Promise<Compared> {
  const old = await world(seed);
  const result = await settle(flow.old({ w: old, cd: new CardDav(old.client, () => discoverHome(old.client, 'carddav', old.t.state), old.t.log) }));
  const neu = await world(seed);
  const th = testHandles(neu, m, settings);
  const conn = m.create(th.h) as ContactsConnector;
  const got = await settle(flow.neu({ w: neu, conn, th }));
  expect(observed(neu, got)).toEqual(observed(old, result));
  expect(th.refusals, 'no request of the connector is refused by the checker').toEqual([]);
  for (const k of th.cacheKeys) expect(k).toBe(KEY);
  for (const r of th.requests) expect(r.host, `${r.route} names its host`).toEqual(expect.any(String));
  return { old, neu, result, th };
}

const last = (th: TestHandles): Snap => th.snapshots[th.snapshots.length - 1]!;
const methods = (w: World): string[] => w.t.state.calls.map((c) => c.method);
const cacheOps = (w: World): string[] => methods(w).filter((x) => x.startsWith('cache'));
const wire = (w: World): string[] => w.dav.requests.map((r) => `${r.method} ${r.host}${r.path}`);

// The flows (each the old service's sequence on the old side, the operation's on the new side).
const BOOK_FLOW: Flow = {
  old: async ({ cd }) => (await cd.home()).collectionPath,
  neu: async ({ conn }) => conn.book(),
};
/** The index sync's first steps: withHome around the listing. */
const LIST: Flow = {
  old: async ({ w, cd }) => {
    const { home, listed } = await withHome(w.client, 'carddav', w.t.state, async (h) => ({ home: h, listed: await cd.list(h) }));
    return { book: home.collectionPath, cards: listed };
  },
  neu: async ({ conn }) => conn.listCards(),
};
/** The sync: the listing, then one multiget of the listed paths at the home the listing ended with. */
const SYNC: Flow = {
  old: async ({ w, cd }) => {
    const { home, listed } = await withHome(w.client, 'carddav', w.t.state, async (h) => ({ home: h, listed: await cd.list(h) }));
    const got = { cards: [] as unknown[], missing: [] as string[] };
    await cd.multiget(listed.map((c) => c.path), async (b: MultigetBatch) => { got.cards.push(...b.cards); got.missing.push(...b.missing); }, home);
    return { listed, got };
  },
  neu: async ({ conn }) => {
    const listed = await conn.listCards();
    return { listed: listed.cards, got: await conn.multiget(listed.book, listed.cards.map((c) => c.path)) };
  },
};
const SNAP = (path: string): Flow => ({
  old: async ({ cd }) => { const home = await cd.home(); const r = await cd.get(home, path); return { body: r.body, etag: r.etag }; },
  neu: async ({ conn, th }) => { await conn.book(); expect(await conn.snapshot(path)).toBeNull(); return { body: last(th).text, etag: last(th).etag }; },
});
const CREATE = (text: string): Flow => ({
  old: async ({ cd }) => { const home = await cd.home(); const path = `${home.collectionPath}${UID}.vcf`; return { local: path, ...(await cd.create(home, path, text)) }; },
  neu: async ({ conn }) => conn.createCard!(await conn.book(), UID, text),
});
const PUT = (path: string, text: string, tag?: string): Flow => ({
  old: async ({ cd }) => { const home = await cd.home(); const cur = await cd.get(home, path); return cd.update(home, path, text, tag ?? cur.etag ?? ''); },
  neu: async ({ conn, th }) => { await conn.book(); await conn.snapshot(path); return conn.putCard!(path, text, tag ?? last(th).etag ?? ''); },
});
const DELETE = (path: string, tag?: string): Flow => ({
  old: async ({ cd }) => { const home = await cd.home(); const cur = await cd.get(home, path); await cd.remove(home, path, tag ?? cur.etag ?? ''); return null; },
  neu: async ({ conn, th }) => { await conn.book(); await conn.snapshot(path); return conn.deleteCard!(path, tag ?? last(th).etag ?? ''); },
});

const ms = (inner: string): string => `<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">${inner}</d:multistatus>`;
const entry = (href: string, etag: string | null, type: string | null = 'text/vcard; charset=utf-8'): string =>
  `<d:response><d:href>${href}</d:href><d:propstat><d:prop>${etag === null ? '' : `<d:getetag>${etag}</d:getetag>`}${type === null ? '' : `<d:getcontenttype>${type}</d:getcontenttype>`}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`;
const answer = (method: string, path: string, body: string, status = 207) => (dav: FakeDav): void => {
  dav.route(method, path, () => new Response(body, { status, headers: { 'Content-Type': XML } }));
};
const both = (...fs: ((dav: FakeDav) => void)[]) => (dav: FakeDav): void => { for (const f of fs) f(dav); };

// =====================================================================================================================

describe('the connector source rules', () => {
  it('src/connectors/carddav/index.ts and src/connectors/icloud-contacts/index.ts have zero findings under C0 to C17', () => {
    expect(CARDDAV_SOURCE.length).toBeGreaterThan(1000);
    expect(ICLOUD_SOURCE.length).toBeGreaterThan(300);
    expect(connectorRulesAll('src/connectors/carddav/index.ts', CARDDAV_SOURCE)).toEqual([]);
    expect(connectorRulesAll('src/connectors/icloud-contacts/index.ts', ICLOUD_SOURCE)).toEqual([]);
  });

  it('the protocol modules they import are connector-safe by computation (value imports stay in the safe base)', () => {
    for (const m of ['src/protocols/dav/carddav', 'src/protocols/dav/caldav', 'src/protocols/dav/connector-io']) expect(SAFE_PROTOCOLS.has(m), m).toBe(true);
  });
});

describe('the definitions: declarations by identity, the declared limits, capabilities and create without I/O', () => {
  it('each connector holds its own declaration, whose limits carry the per-call request ceiling 1000 (one source: the manifest)', () => {
    expect(carddavConnector.decl).toBe(carddav);
    expect(icloudContactsConnector.decl).toBe(icloudContacts);
    for (const d of [carddav, icloudContacts]) expect(d.limits).toEqual({ concurrency: 2, requestMs: 20_000, maxResponseBytes: 8_388_608, requestsPerCall: 1000 });
  });

  it('capabilities are a copy of the base list, with no request; create does no I/O', async () => {
    const w = await world({});
    const th = testHandles(w, icloudContactsConnector, {});
    const caps = await icloudContactsConnector.capabilities(th.h);
    expect(caps).toEqual(icloudContacts.baseCapabilities);
    expect(caps).not.toBe(icloudContacts.baseCapabilities);
    const conn = icloudContactsConnector.create(th.h) as ContactsConnector;
    expect(Object.keys(conn).sort()).toEqual(['book', 'createCard', 'deleteCard', 'listBooks', 'listCards', 'multiget', 'putCard', 'snapshot']);
    expect(Object.isFrozen(conn)).toBe(true);
    expect(await carddavImpl({ baseCapabilities: ['contacts.labels.free'], davPreset: () => null }).capabilities(th.h)).toEqual(['contacts.labels.free']);
    expect([w.sent, w.t.state.calls, th.requests, th.cacheKeys, th.events]).toEqual([[], [], [], [], []]);
  });

  it('a preset that cannot form a discovery preset fails the first method that needs the home with the bare internal error, before any request', async () => {
    const w = await world({});
    const th = testHandles(w, GENERIC, { root: 'https://contacts.icloud.com/' });
    const conn = carddavImpl({ baseCapabilities: [], davPreset: () => null }).create(th.h);
    expect(await settle(conn.book())).toEqual({ error: { code: 'internal', detail: {} } });
    expect(await settle(conn.listCards())).toEqual({ error: { code: 'internal', detail: {} } });
    expect([w.sent, th.requests]).toEqual([[], []]);
  });
});

describe('book() equals the old CardDav.home(): one cache read every call', () => {
  it('cold, cached, corrupted and failing caches: the same requests and cache calls', async () => {
    let c = await compare({}, BOOK_FLOW);
    expect(c.result).toEqual({ ok: BOOK });
    expect(wire(c.old)).toEqual(['PROPFIND contacts.icloud.com/', 'PROPFIND contacts.icloud.com/123/principal/', 'PROPFIND p42-contacts.icloud.com/123/carddavhome/']);
    expect(cacheOps(c.old)).toEqual(['cacheGet', 'cachePut']);
    c = await compare({ cache: cacheValue(HOME) }, BOOK_FLOW);
    expect([wire(c.old), cacheOps(c.old)]).toEqual([[], ['cacheGet']]);
    await compare({ cache: '{not json' }, BOOK_FLOW);
    await compare({ cache: cacheValue({ ...HOME, origin: 'https://evil.example' }) }, BOOK_FLOW);
    await compare({ fail: [['cacheGet', 1], ['cachePut', 1]] }, BOOK_FLOW);
  });

  it('the generic connector over its settings runs the same discovery', async () => {
    const c = await compare({}, BOOK_FLOW, GENERIC, { root: 'https://contacts.icloud.com/', extraHosts: ['p42-contacts.icloud.com'] });
    expect(c.result).toEqual({ ok: BOOK });
  });

  it('no address book in the home: not_found{addressbook_missing}, nothing cached, and the same for listCards', async () => {
    const none = answer('PROPFIND', '/123/carddavhome/', ms('<d:response><d:href>/123/carddavhome/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>'));
    for (const flow of [BOOK_FLOW, LIST]) {
      const c = await compare({ dav: none }, flow);
      expect(c.result).toEqual({ error: { code: 'not_found', detail: { reason: 'addressbook_missing' } } });
      expect(cacheOps(c.old)).not.toContain('cachePut');
    }
  });

  it('book() twice on one instance reads the cache twice; a request after it reuses the home', async () => {
    const w = await world({ cache: cacheValue(HOME) });
    const th = testHandles(w, icloudContactsConnector, {});
    const conn = icloudContactsConnector.create(th.h) as ContactsConnector;
    await conn.book();
    await conn.book();
    expect(cacheOps(w)).toEqual(['cacheGet', 'cacheGet']);
    await conn.snapshot(C1);
    await conn.multiget(BOOK, [C1]);
    await conn.createCard!(BOOK, UID, CARD1.replace('C1', 'N'));
    expect(cacheOps(w)).toEqual(['cacheGet', 'cacheGet']);
    expect(wire(w)).toEqual([`GET p42-contacts.icloud.com${C1}`, `REPORT p42-contacts.icloud.com${BOOK}`, `PUT p42-contacts.icloud.com${NEW_PATH}`]);
  });

  it('a request on a fresh instance reads the cache once; listCards twice, then its home is held', async () => {
    const w = await world({ cache: cacheValue(HOME) });
    const th = testHandles(w, icloudContactsConnector, {});
    const a = icloudContactsConnector.create(th.h) as ContactsConnector;
    await a.snapshot(C1);
    await a.snapshot(C2);
    expect(cacheOps(w)).toEqual(['cacheGet']);
    const b = icloudContactsConnector.create(th.h) as ContactsConnector;
    await b.listCards();
    await b.multiget(BOOK, [C1]);
    expect(cacheOps(w)).toEqual(['cacheGet', 'cacheGet', 'cacheGet']);
  });
});

describe('listCards equals the old withHome(list)', () => {
  it('cold, valid and stale caches: the same requests, cache calls and cards', async () => {
    let c = await compare({}, LIST);
    expect(wire(c.old)).toEqual([
      'PROPFIND contacts.icloud.com/', 'PROPFIND contacts.icloud.com/123/principal/', 'PROPFIND p42-contacts.icloud.com/123/carddavhome/', `PROPFIND p42-contacts.icloud.com${BOOK}`,
    ]);
    const ok = (c.result as { ok: { book: string; cards: { path: string }[] } }).ok;
    expect([ok.book, ok.cards.map((x) => x.path)]).toEqual([BOOK, [C1, C2, `${BOOK}C3.VCF`]]);
    c = await compare({ cache: cacheValue(HOME) }, LIST);
    expect(wire(c.old)).toEqual([`PROPFIND p42-contacts.icloud.com${BOOK}`]);
    expect(cacheOps(c.old)).toEqual(['cacheGet', 'cacheGet']);
    c = await compare({ cache: cacheValue(STALE) }, LIST);
    expect(wire(c.old)).toEqual([
      'PROPFIND p42-contacts.icloud.com/999/carddavhome/card/', 'PROPFIND contacts.icloud.com/', 'PROPFIND contacts.icloud.com/123/principal/',
      'PROPFIND p42-contacts.icloud.com/123/carddavhome/', `PROPFIND p42-contacts.icloud.com${BOOK}`,
    ]);
    expect(cacheOps(c.old)).toEqual(['cacheGet', 'cacheGet', 'cacheDelete', 'cacheGet', 'cachePut']);
    c = await compare({ cache: cacheValue(STALE), fail: [['cacheDelete', 1]] }, LIST);
    expect(c.result).toEqual({ error: { code: 'not_found', detail: {} } });
    expect(wire(c.old)).toEqual(['PROPFIND p42-contacts.icloud.com/999/carddavhome/card/', 'PROPFIND p42-contacts.icloud.com/999/carddavhome/card/']);
    await compare({ cache: cacheValue(HOME), fail: [['cacheGet', 2], ['cachePut', 1]] }, LIST);
    // A fresh home answering 404 is not retried.
    c = await compare({ dav: answer('PROPFIND', BOOK, '', 404) }, LIST);
    expect(c.result).toEqual({ error: { code: 'not_found', detail: {} } });
    expect(cacheOps(c.old)).not.toContain('cacheDelete');
  });

  it('the filter: .vcf in any case or typed text/vcard, the book itself, foreign, nested, repeated and invalid hrefs; one event and one line per kind', async () => {
    const body = ms([
      `<d:response><d:href>${BOOK}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`,
      entry(`${BOOK}b.vcf`, '"b"'), entry(`${BOOK}a.VCF`, 'W/"a"'), entry(`${BOOK}notes.txt`, '"n"', 'text/plain'), entry(`${BOOK}weird`, '"w"', 'text/vcard'),
      entry(`${BOOK}sub/x.vcf`, '"s"'), entry(`https://evil.example${BOOK}f.vcf`, '"f"'), entry(`${BOOK}b.vcf`, '"b2"'), entry(`${BOOK}noct.vcf`, null, null),
      entry('../evil.vcf', '"e"'), entry(`https://p42-contacts.icloud.com${BOOK}abs.vcf`, '"abs"'), entry(`${BOOK}up%2Fper.vcf`, '"u"'),
    ].join(''));
    const c = await compare({ cache: cacheValue(HOME), dav: answer('PROPFIND', BOOK, body) }, LIST);
    const ok = (c.result as { ok: { cards: { path: string; etag: string | null }[] } }).ok;
    expect(ok.cards).toEqual([
      { path: `${BOOK}b.vcf`, etag: '"b"' }, { path: `${BOOK}a.VCF`, etag: '"a"' }, { path: `${BOOK}noct.vcf`, etag: null }, { path: `${BOOK}abs.vcf`, etag: '"abs"' },
    ]);
    const kinds = c.th.events.map((e) => e.code);
    expect(kinds).toContain('card_href_skipped');
    expect(c.th.events.filter((e) => e.code === 'card_href_skipped')).toHaveLength(1);
    expect(c.neu.t.logs.filter((l) => l.includes('card_href_skipped'))).toEqual(['{"level":"warn","event":"upstream","upstream":"carddav","reason":"card_href_skipped","count":4}']);
    // No skipped href: no event.
    expect((await compare({ cache: cacheValue(HOME) }, LIST)).th.events).toEqual([]);
  });

  it('a card typed text/vcard that is not a .vcf resource is skipped, not kept (the old code\'s order of checks)', async () => {
    const body = ms(entry(`${BOOK}typed`, '"t"', 'text/vcard') + entry(`${BOOK}ok.vcf`, '"o"'));
    const c = await compare({ cache: cacheValue(HOME), dav: answer('PROPFIND', BOOK, body) }, LIST);
    expect((c.result as { ok: { cards: unknown[] } }).ok.cards).toEqual([{ path: `${BOOK}ok.vcf`, etag: '"o"' }]);
  });
});

describe('multiget equals the old multiget at the home the listing ended with', () => {
  it('the sync flow: the listing, then one REPORT; cards in the server\'s order with tags and data', async () => {
    const c = await compare({ cache: cacheValue(HOME) }, SYNC);
    const ok = (c.result as { ok: { got: { cards: { path: string; data: string }[]; missing: string[] } } }).ok;
    // FakeDav answers address-data for a lowercase .vcf path only: the upper-case C3.VCF carries none, so it is in neither list.
    expect(ok.got.cards.map((x) => [x.path, x.data])).toEqual([[C1, CARD1], [C2, CARD2]]);
    expect(wire(c.old)).toEqual([`PROPFIND p42-contacts.icloud.com${BOOK}`, `REPORT p42-contacts.icloud.com${BOOK}`]);
    expect(cacheOps(c.old)).toEqual(['cacheGet', 'cacheGet']);
  });

  it('wanted paths only, the first answer wins, 404 and the address-data\'s 404 are missing, no data is neither, padding kept', async () => {
    const c3 = `${BOOK}C3.VCF`;
    const r = (href: string, inner: string, status = '200 OK'): string => `<d:response><d:href>${href}</d:href><d:propstat><d:prop>${inner}</d:prop><d:status>HTTP/1.1 ${status}</d:status></d:propstat></d:response>`;
    const data = (t: string): string => `<d:getetag>"q"</d:getetag><card:address-data>${t}</card:address-data>`;
    const body = ms([
      r(C1, data('ONE')), r(C1, data('TWO')), r(`${BOOK}other.vcf`, data('X')), r(`https://evil.example${C2}`, data('EVIL')),
      `<d:response><d:href>${C2}</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>`,
      r(c3, '<d:getetag>"q3"</d:getetag>'), r(`${BOOK}C4.vcf`, '<card:address-data/>', '404 Not Found'), r(`${BOOK}C5.vcf`, data('\n  PAD  \n')), r(`${BOOK}C6.vcf`, data('')),
    ].join(''));
    const c = await compare({ cache: cacheValue(HOME), dav: answer('REPORT', BOOK, body) }, {
      old: async ({ w, cd }) => {
        const home = await withHome(w.client, 'carddav', w.t.state, async (h) => { await cd.list(h); return h; });
        const got = { cards: [] as unknown[], missing: [] as string[] };
        await cd.multiget([C1, C2, c3, `${BOOK}C4.vcf`, `${BOOK}C5.vcf`, `${BOOK}C6.vcf`], async (b: MultigetBatch) => { got.cards.push(...b.cards); got.missing.push(...b.missing); }, home);
        return got;
      },
      neu: async ({ conn }) => { const l = await conn.listCards(); return conn.multiget(l.book, [C1, C2, c3, `${BOOK}C4.vcf`, `${BOOK}C5.vcf`, `${BOOK}C6.vcf`]); },
    });
    const ok = (c.result as { ok: { cards: { path: string; data: string }[]; missing: string[] } }).ok;
    expect(ok.cards.map((x) => [x.path, x.data])).toEqual([[C1, 'ONE'], [`${BOOK}C5.vcf`, '\n  PAD  \n'], [`${BOOK}C6.vcf`, '']]);
    expect(ok.missing).toEqual([C2, `${BOOK}C4.vcf`]);
  });

  it('a 413 passes on by identity after one request; a book that is not the home\'s is invalid_input{id} before any request', async () => {
    // The old multiget splits a too_large batch and logs card_too_large at one path; the connector's multiget is ONE REPORT whose
    // too_large passes through by identity (the category splits), so it is checked on its own, not against the old loop.
    const w413 = await world({ cache: cacheValue(HOME), dav: (d) => d.inject({ method: 'REPORT', status: 413 }) });
    const conn413 = icloudContactsConnector.create(testHandles(w413, icloudContactsConnector, {}).h) as ContactsConnector;
    expect(await settle(conn413.multiget(BOOK, [C1]))).toEqual({ error: { code: 'too_large', detail: {} } });
    expect(wire(w413)).toEqual([`REPORT p42-contacts.icloud.com${BOOK}`]);
    const w = await world({ cache: cacheValue(HOME) });
    const conn = icloudContactsConnector.create(testHandles(w, icloudContactsConnector, {}).h) as ContactsConnector;
    expect(await settle(conn.multiget('/123/carddavhome/work/', [C1]))).toEqual({ error: { code: 'invalid_input', detail: { field: 'id' } } });
    expect(wire(w)).toEqual([]);
  });

  it('the skipped hrefs of a REPORT are one skip_malformed event, and the line is the old href_skipped line', async () => {
    const body = ms(`<d:response><d:href>${BOOK}bad 1.vcf</d:href><d:propstat><d:prop/><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`);
    const c = await compare({ cache: cacheValue(HOME), dav: answer('REPORT', BOOK, body) }, SYNC);
    expect(c.th.events).toContainEqual({ code: 'skip_malformed', fields: { route: 'multiget', count: 1 } });
  });
});

describe('snapshot, create, overwrite and delete equal the old get, create, update and remove', () => {
  it('snapshot: one GET, the body and the strong tag recorded; a missing card and an invalid path fail as before', async () => {
    const c = await compare({ cache: cacheValue(HOME) }, SNAP(C1));
    expect((c.result as { ok: { body: string } }).ok.body).toBe(CARD1);
    await compare({ cache: cacheValue(HOME), etagStyle: 'weak-get' }, SNAP(C1));
    expect((await compare({ cache: cacheValue(HOME) }, SNAP(`${BOOK}missing.vcf`))).result).toEqual({ error: { code: 'not_found', detail: {} } });
    for (const bad of ['', `${BOOK}x.txt`, '/123/carddavhome/x.vcf', `${BOOK}sub/x.vcf`]) {
      expect((await compare({ cache: cacheValue(HOME) }, SNAP(bad))).result, bad).toEqual({ error: { code: 'invalid_input', detail: { field: 'id' } } });
    }
  });

  it('create: PUT with If-None-Match, the tag from the header or one lookup; a failed lookup is null and one event; 412 is a conflict', async () => {
    let c = await compare({ cache: cacheValue(HOME) }, CREATE(card(UID, 'New Person')));
    expect(c.result).toEqual({ ok: { local: NEW_PATH, etag: expect.any(String) } });
    expect(wire(c.old)).toEqual([`PUT p42-contacts.icloud.com${NEW_PATH}`]);
    c = await compare({ cache: cacheValue(HOME), omitPutEtag: true }, CREATE(card(UID, 'New Person')));
    expect(wire(c.old)).toEqual([`PUT p42-contacts.icloud.com${NEW_PATH}`, `PROPFIND p42-contacts.icloud.com${NEW_PATH}`]);
    c = await compare({ cache: cacheValue(HOME), omitPutEtag: true, dav: (d) => d.inject({ method: 'PROPFIND', path: NEW_PATH, status: 404 }) }, CREATE(card(UID, 'New Person')));
    expect(c.result).toEqual({ ok: { local: NEW_PATH, etag: null } });
    expect(c.th.events).toEqual([{ code: 'etag_lookup_failed', fields: undefined }]);
    expect(c.neu.t.logs.filter((l) => l.includes('etag_lookup_failed'))).toEqual(['{"level":"warn","event":"upstream","upstream":"carddav","reason":"etag_lookup_failed"}']);
    c = await compare({ cache: cacheValue(HOME), dav: (d) => { d.putResource(NEW_PATH, card(UID, 'Existing')); } }, CREATE(card(UID, 'New Person')));
    expect(c.result).toEqual({ error: { code: 'conflict', detail: {} } });
    await compare({ cache: cacheValue(HOME), dav: answer('PUT', NEW_PATH, '', 201) }, CREATE(`${card(UID, 'New Person')}`));
    await compare({ cache: cacheValue(HOME) }, CREATE(`café \ud800 ${card(UID, 'Lone')}`));
  });

  it('overwrite: GET, then PUT with the strong If-Match; the lookup when the header is absent; a changed card is a conflict', async () => {
    const edited = CARD1.replace('END:VCARD', 'NOTE:x\r\nEND:VCARD');
    let c = await compare({ cache: cacheValue(HOME) }, PUT(C1, edited));
    expect(c.result).toEqual({ ok: { etag: expect.any(String) } });
    expect(wire(c.old)).toEqual([`GET p42-contacts.icloud.com${C1}`, `PUT p42-contacts.icloud.com${C1}`]);
    c = await compare({ cache: cacheValue(HOME), omitPutEtag: true }, PUT(C1, edited));
    expect(wire(c.old)).toEqual([`GET p42-contacts.icloud.com${C1}`, `PUT p42-contacts.icloud.com${C1}`, `PROPFIND p42-contacts.icloud.com${C1}`]);
    await compare({ cache: cacheValue(HOME), etagStyle: 'weak-get' }, PUT(C1, edited));
    expect((await compare({ cache: cacheValue(HOME) }, PUT(C1, edited, '"stale"'))).result).toEqual({ error: { code: 'conflict', detail: {} } });
    for (const bad of ['', '*', ' * ']) {
      expect((await compare({ cache: cacheValue(HOME) }, PUT(C1, edited, bad))).result, bad).toEqual({ error: { code: 'internal', detail: {} } });
    }
    expect((await compare({ cache: cacheValue(HOME) }, PUT(`${BOOK}x.txt`, edited))).result).toEqual({ error: { code: 'invalid_input', detail: { field: 'id' } } });
  });

  it('delete: GET, then DELETE with the strong If-Match; the same refusals before any request', async () => {
    const c = await compare({ cache: cacheValue(HOME) }, DELETE(C2));
    expect(c.result).toEqual({ ok: null });
    expect(wire(c.old)).toEqual([`GET p42-contacts.icloud.com${C2}`, `DELETE p42-contacts.icloud.com${C2}`]);
    await compare({ cache: cacheValue(HOME), etagStyle: 'weak-get' }, DELETE(C2));
    expect((await compare({ cache: cacheValue(HOME) }, DELETE(C2, '"stale"'))).result).toEqual({ error: { code: 'conflict', detail: {} } });
    expect((await compare({ cache: cacheValue(HOME) }, DELETE(C2, '*'))).result).toEqual({ error: { code: 'internal', detail: {} } });
  });

  it('an unusable tag and a refused path are refused by the connector itself before the handle is called', async () => {
    const w = await world({ cache: cacheValue(HOME) });
    const th = testHandles(w, icloudContactsConnector, {});
    const conn = icloudContactsConnector.create(th.h) as ContactsConnector;
    expect(await settle(conn.putCard!(C1, CARD1, ''))).toEqual({ error: { code: 'internal', detail: {} } });
    expect(await settle(conn.deleteCard!(C1, '*'))).toEqual({ error: { code: 'internal', detail: {} } });
    expect(await settle(conn.putCard!('', CARD1, ''))).toEqual({ error: { code: 'invalid_input', detail: { field: 'id' } } });
    expect(await settle(conn.createCard!(BOOK, 'a/b', CARD1))).toEqual({ error: { code: 'invalid_input', detail: { field: 'id' } } });
    expect(th.requests).toEqual([]);
  });
});
