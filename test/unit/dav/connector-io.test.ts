// src/protocols/dav/connector-io.ts (DAV home discovery over a port, for connectors) against the FROZEN discovery
// (test/oracle/dav-discovery-head.ts over the frozen DAV client test/oracle/dav-client-head.ts), side by side over two
// identically seeded scripted worlds (FakeDav behind the real egress, FakeState), for both services.
//
// THE TWO SIDES. The old side calls the frozen discoverHome / withHome with a frozen DavClient and the FakeState, exactly
// as the old services did. The new side calls discoverHomeVia / withHomeVia with a port built here over its own twin
// world: a PROPFIND goes through the frozen client's request routine (what DavClient.send, the transport below the
// handles, runs) with the old client's headers; its body text is taken as a connector takes it (the UTF-8 bytes back
// through davText), parsed with multistatusCounted, and a skipped count is rendered into the same logger as the core
// renders a connector's skip_malformed event (today's href_skipped line). The cache operations are the FakeState's under
// today's key. Every case runs the new side twice: over a port that swallows cache failures (as the connector's does) and
// over one that lets them through, so connector-io's own swallowing is tested as well.
//
// WHAT IS COMPARED, per case: every egress request (method, URL, header JSON in order, body, response limit), every
// request the server saw (method, host, path, Depth, headers, body), every state call with its arguments (the cache key,
// value and TTL, and the circuit calls), every log line, and the home (with withHome's value) or the error.
import { describe, expect, it } from 'vitest';
import type { DavHttpResponse, Egress } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import type { Logger } from '../../../src/core/log';
import { secretFingerprint } from '../../../src/core/secrets';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { davText } from '../../../src/protocols/dav/caldav';
import {
  DAV_HOME_TTL_SEC, davHomeCacheKey, discoverHomeVia, homeCacheValue, isIcloudDavOrigin, multistatusCounted, parseCachedHome, withHomeVia,
  type DavHome, type DavPort, type DavPreset,
} from '../../../src/protocols/dav/connector-io';
import { parseMultistatus, type DavResponse } from '../../../src/protocols/dav/multistatus';
import { DavClient } from '../../oracle/dav-client-head';
import { discoverHome, DISCOVERY_BODIES, withHome } from '../../oracle/dav-discovery-head';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';

type Service = 'caldav' | 'carddav';
type CacheMethod = 'cacheGet' | 'cachePut' | 'cacheDelete';

const NOW = Date.UTC(2026, 10, 16, 9, 0, 0);
const XML = 'application/xml; charset=utf-8';
const ROOT: Readonly<Record<Service, string>> = { caldav: 'https://caldav.icloud.com/', carddav: 'https://contacts.icloud.com/' };
/** The old discovery's per-service host rule (discovery.ts SERVICE_HOST_RE), restated as the specification. */
const OLD_HOST_RE: Readonly<Record<Service, RegExp>> = { caldav: /^(p\d{1,3}-)?caldav\.icloud\.com$/, carddav: /^(p\d{1,3}-)?contacts\.icloud\.com$/ };
const presetOf = (service: Service): DavPreset => ({ service, rootUrl: ROOT[service], originOk: (o) => isIcloudDavOrigin(service, o) });

const CAL_HOME: DavHome = { origin: 'https://p42-caldav.icloud.com', principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null };
const CARD_HOME: DavHome = { origin: 'https://p42-contacts.icloud.com', principalPath: '/123/principal/', homePath: '/123/carddavhome/', collectionPath: '/123/carddavhome/card/' };
const HOME_OF: Readonly<Record<Service, DavHome>> = { caldav: CAL_HOME, carddav: CARD_HOME };
/** A home the cache may hold but the server no longer serves (its listing answers 404). */
const STALE: Readonly<Record<Service, DavHome>> = {
  caldav: { ...CAL_HOME, homePath: '/123/oldcalendars/' },
  carddav: { ...CARD_HOME, homePath: '/123/oldhome/', collectionPath: '/123/oldhome/card/' },
};
const cached = (o: unknown): string => JSON.stringify(o);

// ---------------------------------------------------------------------------------------------------------------------
// Worlds

interface Sent { readonly method: string; readonly url: string; readonly headers: string; readonly body: string | null; readonly maxResponseBytes: number }
interface PortCall { readonly route: string; readonly host: string | null; readonly path: string; readonly depth: 0 | 1 }
interface World {
  readonly service: Service; readonly dav: FakeDav; readonly t: TestDeps; readonly client: DavClient;
  readonly sent: Sent[]; readonly portCalls: PortCall[];
}
interface Seed {
  readonly dav?: (dav: FakeDav) => void;
  /** The value cached under the service's key before the call. */
  readonly cache?: string;
  /** FakeState failures injected before the call: the next `times` calls of the method throw. */
  readonly fail?: readonly (readonly [CacheMethod, number])[];
}

async function world(service: Service, seed: Seed): Promise<World> {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  seed.dav?.(dav);
  const state = new FakeState({ now: () => NOW });
  if (seed.cache !== undefined) await state.cachePut(davHomeCacheKey(service), seed.cache, 3600);
  state.calls.splice(0);
  for (const [m, n] of seed.fail ?? []) state.failNext(m, n);
  const t = createTestDeps({ dav, state, now: () => NOW });
  const sent: Sent[] = [];
  const egress: Egress = {
    ...t.egress,
    davFetch: (req) => {
      sent.push({ method: req.method, url: req.url, headers: JSON.stringify(req.headers), body: req.body ?? null, maxResponseBytes: req.maxResponseBytes });
      return t.egress.davFetch(req);
    },
  };
  const client = new DavClient({
    egress, service, circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx,
  });
  return { service, dav, t, client, sent, portCalls: [] };
}

type Exchange = (method: string, url: string, headers: Record<string, string>, body: string | undefined, createOnly?: boolean) => Promise<DavHttpResponse>;
/** The frozen client's request routine, as DavClient.send runs it below the handles (createOnly for If-None-Match: *). */
function sendVia(c: DavClient, method: string, url: string, headers: Record<string, string>, body: string | undefined): Promise<DavHttpResponse> {
  return (c as unknown as { exchange: Exchange }).exchange(method, url, headers, body, headers['If-None-Match'] === '*');
}

/** A port over the new side's world, as a connector builds it over its handles. */
function portOf(w: World, swallow: boolean): DavPort {
  const key = davHomeCacheKey(w.service);
  const guard = <T>(f: () => Promise<T>, fallback: T): Promise<T> => (swallow ? f().catch(() => fallback) : f());
  return {
    propfind: async (route, host, path, depth, body) => {
      w.portCalls.push({ route, host, path, depth });
      const url = `https://${host ?? new URL(ROOT[w.service]).hostname}${path}`;
      const res = await sendVia(w.client, 'PROPFIND', url, { Depth: String(depth), 'Content-Type': XML }, body);
      const counted = multistatusCounted(davText(new TextEncoder().encode(res.body)));
      if (counted.skipped > 0) w.t.log.warn('upstream', { reason: 'href_skipped', count: counted.skipped });
      return { responses: counted.responses, finalUrl: new URL(res.finalUrl).href, skipped: counted.skipped };
    },
    cacheGet: () => guard(() => w.t.state.cacheGet(key), null),
    cachePut: (value) => guard(() => w.t.state.cachePut(key, value, DAV_HOME_TTL_SEC), undefined),
    cacheDelete: () => guard(() => w.t.state.cacheDelete(key), undefined),
  };
}

type Settled = { readonly ok: unknown } | { readonly error: unknown };
async function settle(p: Promise<unknown>): Promise<Settled> {
  try {
    return { ok: await p };
  } catch (e) {
    return { error: e instanceof BridgeError ? { code: e.code, detail: { ...e.detail } } : `non-bridge: ${String(e)}` };
  }
}

/** Everything observable of one side after the call. */
function observed(w: World, result: Settled): unknown {
  return {
    result,
    sent: w.sent,
    seen: w.dav.requests.map((r) => [r.method, r.host, r.path, r.depth, [...r.headers], r.body]),
    state: w.t.state.calls.map((c) => [c.method, c.args]),
    logs: [...w.t.logs],
  };
}

/** The listing withHome runs in these tests: the Depth-1 home listing through the side's own client. */
async function listing(w: World, home: DavHome, seen: DavHome[]): Promise<string[]> {
  seen.push(home);
  const rs = await w.client.propfind(home.origin + home.homePath, 1, DISCOVERY_BODIES.homeListing);
  return rs.map((r) => r.href);
}

/** discoverHome on both sides (the new side once per port kind); returns the old side's observation. */
async function compareDiscover(service: Service, seed: Seed): Promise<{ old: World; result: Settled }> {
  const old = await world(service, seed);
  const result = await settle(discoverHome(old.client, service, old.t.state));
  for (const swallow of [true, false]) {
    const neu = await world(service, seed);
    const got = await settle(discoverHomeVia(portOf(neu, swallow), presetOf(service)));
    expect(observed(neu, got), `${service} discover, ${swallow ? 'swallowing' : 'raw'} port`).toEqual(observed(old, result));
    for (const c of neu.portCalls) expect(c.host, `${c.route} names its host`).not.toBeNull();
  }
  return { old, result };
}

/** withHome on both sides, over `listing`; returns the old side's observation and the homes its listing ran with. */
async function compareWithHome(service: Service, seed: Seed): Promise<{ old: World; result: Settled; homes: DavHome[] }> {
  const old = await world(service, seed);
  const oldHomes: DavHome[] = [];
  const result = await settle(withHome(old.client, service, old.t.state, (h) => listing(old, h, oldHomes)));
  for (const swallow of [true, false]) {
    const neu = await world(service, seed);
    const homes: DavHome[] = [];
    const got = await settle(withHomeVia(portOf(neu, swallow), presetOf(service), (h) => listing(neu, h, homes)));
    const mapped: Settled = 'ok' in got ? { ok: (got.ok as { value: unknown }).value } : got;
    expect(observed(neu, mapped), `${service} withHome, ${swallow ? 'swallowing' : 'raw'} port`).toEqual(observed(old, result));
    expect(homes).toEqual(oldHomes);
    if ('ok' in got) expect((got.ok as { home: DavHome }).home).toEqual(oldHomes[oldHomes.length - 1]);
  }
  return { old, result, homes: oldHomes };
}

const methodsOf = (w: World): string[] => w.t.state.calls.map((c) => c.method);
const pathsOf = (w: World): string[] => w.dav.requests.map((r) => `${r.method} ${r.host}${r.path}`);

// Multistatus answers for hand-made discovery steps.
const ms = (inner: string): string => `<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:card="urn:ietf:params:xml:ns:carddav">${inner}</d:multistatus>`;
const ok200 = (props: string): string => `<d:propstat><d:prop>${props}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>`;
const principalAt = (href: string): string => ms(`<d:response><d:href>/</d:href>${ok200(`<d:current-user-principal><d:href>${href}</d:href></d:current-user-principal>`)}</d:response>`);
const calHomeAt = (href: string): string => ms(`<d:response><d:href>/123/principal/</d:href>${ok200(`<c:calendar-home-set><d:href>${href}</d:href></c:calendar-home-set>`)}</d:response>`);
const cardHomeAt = (href: string): string => ms(`<d:response><d:href>/123/principal/</d:href>${ok200(`<card:addressbook-home-set><d:href>${href}</d:href></card:addressbook-home-set>`)}</d:response>`);
const skippedEntry = (href: string): string => `<d:response><d:href>${href}</d:href>${ok200('<d:displayname>x</d:displayname>')}</d:response>`;
const book = (href: string): string => `<d:response><d:href>${href}</d:href>${ok200('<d:resourcetype><d:collection/><card:addressbook/></d:resourcetype>')}</d:response>`;
const fixture = (path: string, body: string, depth: '0' | '1' = '0') => (dav: FakeDav): void => { dav.fixture('PROPFIND', path, body, { depth }); };
const both = (...fs: ((dav: FakeDav) => void)[]) => (dav: FakeDav): void => { for (const f of fs) f(dav); };

// =====================================================================================================================

describe('the pure parts', () => {
  it('the cache key, the time to live and the origin rule are the old discovery\'s', () => {
    expect(davHomeCacheKey('caldav')).toBe('dav:caldav');
    expect(davHomeCacheKey('carddav')).toBe('dav:carddav');
    expect(DAV_HOME_TTL_SEC).toBe(86_400);
    const origins = [
      'https://caldav.icloud.com', 'https://p1-caldav.icloud.com', 'https://p42-caldav.icloud.com', 'https://p123-caldav.icloud.com',
      'https://p1234-caldav.icloud.com', 'https://pa-caldav.icloud.com', 'https://p42-contacts.icloud.com', 'https://contacts.icloud.com',
      'http://caldav.icloud.com', 'https://caldav.icloud.com:443', 'https://caldav.icloud.com:8443', 'https://CalDAV.icloud.com',
      'https://caldav.icloud.com.evil.example', 'https://xcaldav.icloud.com', 'https://caldav.icloud.com/', 'caldav.icloud.com', '', 'https://',
    ];
    for (const s of ['caldav', 'carddav'] as const) {
      for (const o of origins) expect(isIcloudDavOrigin(s, o), `${s} ${o}`).toBe(o.startsWith('https://') && OLD_HOST_RE[s].test(o.slice('https://'.length)));
    }
  });

  it('the cache value is JSON.stringify({ v: 1, ...home }): keys v, origin, principalPath, homePath, collectionPath, byte for byte', () => {
    expect(homeCacheValue(CAL_HOME)).toBe('{"v":1,"origin":"https://p42-caldav.icloud.com","principalPath":"/123/principal/","homePath":"/123/calendars/","collectionPath":null}');
    expect(homeCacheValue(CARD_HOME)).toBe(JSON.stringify({ v: 1, ...CARD_HOME }));
    expect(parseCachedHome(homeCacheValue(CAL_HOME), presetOf('caldav'))).toEqual(CAL_HOME);
    expect(parseCachedHome(homeCacheValue(CARD_HOME), presetOf('carddav'))).toEqual(CARD_HOME);
    expect(parseCachedHome(null, presetOf('caldav'))).toBeNull();
    // The other service's origin is refused by the preset's rule (a cache cannot be poisoned across services).
    expect(parseCachedHome(homeCacheValue(CARD_HOME), presetOf('caldav'))).toBeNull();
    // A throwing origin rule is a refusal, never a throw.
    expect(parseCachedHome(homeCacheValue(CAL_HOME), { ...presetOf('caldav'), originOk: () => { throw new Error('x'); } })).toBeNull();
  });

  it('multistatusCounted: the old parser\'s responses and errors, and the count of its href_skipped line instead of the line', () => {
    const lines: { e: string; f: unknown }[] = [];
    const log: Logger = { info: () => undefined, warn: (e, f) => { lines.push({ e, f }); }, error: () => undefined };
    const bodies = [
      ms(''), ms(skippedEntry('/a/')), ms(skippedEntry('/a/') + skippedEntry('../b') + skippedEntry('') + skippedEntry('http://x/')),
      ms(skippedEntry('https://p1-caldav.icloud.com/a/') + skippedEntry('//a/') + skippedEntry('/a/%zz')),
    ];
    for (const b of bodies) {
      lines.length = 0;
      const old: DavResponse[] = parseMultistatus(b, log);
      const got = multistatusCounted(b);
      expect(got.responses).toEqual(old);
      expect(got.skipped).toBe(lines.length === 0 ? 0 : (lines[0]!.f as { count: number }).count);
      expect(lines.length).toBeLessThanOrEqual(1);
    }
    expect(multistatusCounted(bodies[2]!).skipped).toBe(3);
    for (const bad of ['', 'x', '<d:error xmlns:d="DAV:"/>', '<!DOCTYPE x><x/>', '<a><b></a>']) {
      let oldErr: unknown = null;
      let newErr: unknown = null;
      try { parseMultistatus(bad, log); } catch (e) { oldErr = e; }
      try { multistatusCounted(bad); } catch (e) { newErr = e; }
      expect(newErr).toBeInstanceOf(BridgeError);
      expect([(newErr as BridgeError).code, { ...(newErr as BridgeError).detail }]).toEqual([(oldErr as BridgeError).code, { ...(oldErr as BridgeError).detail }]);
    }
  });
});

describe('discoverHome over a port equals the frozen discoverHome', () => {
  for (const service of ['caldav', 'carddav'] as const) {
    it(`${service}: a cold cache discovers (principal, home set${service === 'carddav' ? ', home listing' : ''}) and writes today's value for 24 h`, async () => {
      const { old, result } = await compareDiscover(service, {});
      expect(result).toEqual({ ok: HOME_OF[service] });
      expect(methodsOf(old).filter((m) => m.startsWith('cache'))).toEqual(['cacheGet', 'cachePut']);
      expect(old.t.state.calls.find((c) => c.method === 'cachePut')!.args).toEqual([davHomeCacheKey(service), homeCacheValue(HOME_OF[service]), 86_400]);
      expect(old.dav.requests.length).toBe(service === 'caldav' ? 2 : 3);
    });

    it(`${service}: a valid cache answers with no request`, async () => {
      const { old, result } = await compareDiscover(service, { cache: homeCacheValue(HOME_OF[service]) });
      expect(result).toEqual({ ok: HOME_OF[service] });
      expect(old.dav.requests).toEqual([]);
      expect(methodsOf(old)).toEqual(['cacheGet']);
    });

    it(`${service}: a cache whose read throws, then whose write throws, costs only a rediscovery`, async () => {
      expect((await compareDiscover(service, { cache: homeCacheValue(HOME_OF[service]), fail: [['cacheGet', 1]] })).result).toEqual({ ok: HOME_OF[service] });
      expect((await compareDiscover(service, { fail: [['cachePut', 1]] })).result).toEqual({ ok: HOME_OF[service] });
      expect((await compareDiscover(service, { fail: [['cacheGet', 1], ['cachePut', 1]] })).result).toEqual({ ok: HOME_OF[service] });
    });
  }

  it('every cache value the old parser refuses is refused alike (a rediscovery); every value it accepts is accepted alike', async () => {
    const h = CAL_HOME;
    const refused = [
      '', 'not json', '{"v":1', 'null', '[]', '"x"', '42', 'true', cached({ ...h }), cached({ v: 2, ...h }), cached({ v: '1', ...h }),
      cached({ v: 1, principalPath: h.principalPath, homePath: h.homePath, collectionPath: null }),
      cached({ v: 1, ...h, origin: 'https://evil.example.com' }), cached({ v: 1, ...h, origin: 'http://p42-caldav.icloud.com' }),
      cached({ v: 1, ...h, origin: 'https://p42-caldav.icloud.com:8443' }), cached({ v: 1, ...h, origin: 'https://p42-contacts.icloud.com' }),
      cached({ v: 1, ...h, origin: 'https://p1234-caldav.icloud.com' }), cached({ v: 1, ...h, origin: 7 }),
      cached({ v: 1, ...h, principalPath: 'principal/' }), cached({ v: 1, ...h, principalPath: '/a/../b/' }), cached({ v: 1, ...h, principalPath: 42 }),
      cached({ v: 1, ...h, homePath: '/123/calendars' }), cached({ v: 1, ...h, homePath: '/123//calendars/' }), cached({ v: 1, ...h, homePath: null }),
      cached({ v: 1, ...h, collectionPath: '/123/calendars/' }), cached({ v: 1, ...h, collectionPath: '/123/other/' }),
      cached({ v: 1, ...h, collectionPath: '/123/calendars/x' }), cached({ v: 1, ...h, collectionPath: 7 }),
      cached({ v: 1, origin: h.origin, principalPath: h.principalPath, homePath: h.homePath }),
    ];
    for (const value of refused) {
      const { old, result } = await compareDiscover('caldav', { cache: value });
      expect(result, value).toEqual({ ok: CAL_HOME });
      expect(old.dav.requests.length, value).toBe(2);
    }
    const accepted: readonly [string, DavHome][] = [
      [homeCacheValue(h), h],
      [cached({ homePath: h.homePath, v: 1, collectionPath: null, origin: h.origin, principalPath: h.principalPath }), h],
      [cached({ v: 1, ...h, extra: 'kept out' }), h],
      [cached({ v: 1, ...h, collectionPath: '/123/calendars/x/' }), { ...h, collectionPath: '/123/calendars/x/' }],
      [cached({ v: 1, ...h, origin: 'https://caldav.icloud.com' }), { ...h, origin: 'https://caldav.icloud.com' }],
    ];
    for (const [value, home] of accepted) {
      const { old, result } = await compareDiscover('caldav', { cache: value });
      expect(result, value).toEqual({ ok: home });
      expect(old.dav.requests, value).toEqual([]);
    }
    // CardDAV refuses a home without its address book, and accepts a complete one.
    expect((await compareDiscover('carddav', { cache: cached({ v: 1, ...CARD_HOME, collectionPath: null }) })).old.dav.requests.length).toBe(3);
    expect((await compareDiscover('carddav', { cache: homeCacheValue(CARD_HOME) })).old.dav.requests).toEqual([]);
  });

  it('the discovery errors, the redirect of the entry address, relative and absolute hrefs, and skipped entries', async () => {
    const cases: readonly [string, Seed, unknown][] = [
      ['missing principal', { dav: fixture('/', ms(`<d:response><d:href>/</d:href>${ok200('<d:displayname>x</d:displayname>')}</d:response>`)) },
        { error: { code: 'upstream_unavailable', detail: { reason: 'principal_missing' } } }],
      ['foreign principal', { dav: fixture('/', principalAt('https://evil.example.com/123/principal/')) },
        { error: { code: 'upstream_unavailable', detail: { reason: 'discovery_invalid' } } }],
      ['principal path invalid', { dav: fixture('/', principalAt('/123/../principal/')) }, { error: { code: 'upstream_unavailable', detail: { reason: 'discovery_invalid' } } }],
      ['absolute principal on a partition', { dav: fixture('/', principalAt('https://p42-caldav.icloud.com/123/principal/')) }, { ok: CAL_HOME }],
      ['missing home', { dav: fixture('/123/principal/', ms(`<d:response><d:href>/123/principal/</d:href>${ok200('<d:displayname>x</d:displayname>')}</d:response>`)) },
        { error: { code: 'upstream_unavailable', detail: { reason: 'home_missing' } } }],
      ['home without a trailing slash', { dav: fixture('/123/principal/', calHomeAt('https://p42-caldav.icloud.com/123/calendars')) },
        { error: { code: 'upstream_unavailable', detail: { reason: 'discovery_invalid' } } }],
      ['relative home (against the principal answer\'s URL)', { dav: fixture('/123/principal/', calHomeAt('/123/calendars/')) },
        { ok: { ...CAL_HOME, origin: 'https://caldav.icloud.com' } }],
      ['home on the other service', { dav: fixture('/123/principal/', calHomeAt('https://p42-contacts.icloud.com/123/calendars/')) },
        { error: { code: 'upstream_unavailable', detail: { reason: 'discovery_invalid' } } }],
      ['entry address redirected to a partition', { dav: (d) => { d.redirect({ host: 'caldav.icloud.com', path: '/', to: 'https://p7-caldav.icloud.com/', status: 301, times: 1 }); } },
        { ok: CAL_HOME }],
      ['malformed entries in every discovery answer', {
        dav: both(
          fixture('/', ms(`${skippedEntry('../x')}<d:response><d:href>/</d:href>${ok200('<d:current-user-principal><d:href>/123/principal/</d:href></d:current-user-principal>')}</d:response>${skippedEntry('http://x/')}`)),
          fixture('/123/principal/', ms(`${skippedEntry('')}<d:response><d:href>/123/principal/</d:href>${ok200('<c:calendar-home-set><d:href>https://p42-caldav.icloud.com/123/calendars/</d:href></c:calendar-home-set>')}</d:response>`)),
        ),
      }, { ok: CAL_HOME }],
      ['skipped entries before principal_missing', { dav: fixture('/', ms(skippedEntry('//a/') + skippedEntry('%zz'))) },
        { error: { code: 'upstream_unavailable', detail: { reason: 'principal_missing' } } }],
      ['root not found', { dav: (d) => { d.inject({ method: 'PROPFIND', path: '/', status: 404 }); } }, { error: { code: 'not_found', detail: {} } }],
      ['authentication refused', { dav: (d) => { d.authFailure = true; } }, { error: { code: 'upstream_auth_failed', detail: {} } }],
      ['busy, then served (Retry-After: 0)', { dav: (d) => { d.inject({ method: 'PROPFIND', path: '/', status: 503, headers: { 'Retry-After': '0' }, times: 2 }); } }, { ok: CAL_HOME }],
      ['not XML', { dav: fixture('/', 'this is not xml') }, { error: { code: 'upstream_unavailable', detail: { reason: 'xml_invalid' } } }],
      ['not a multistatus', { dav: fixture('/', '<d:error xmlns:d="DAV:"/>') }, { error: { code: 'upstream_unavailable', detail: { reason: 'xml_unexpected' } } }],
    ];
    for (const [name, seed, expected] of cases) {
      const { old, result } = await compareDiscover('caldav', seed);
      expect(result, name).toEqual(expected);
      if (name.startsWith('entry address')) expect(pathsOf(old), name).toEqual(['PROPFIND caldav.icloud.com/', 'PROPFIND p7-caldav.icloud.com/', 'PROPFIND p7-caldav.icloud.com/123/principal/']);
      if (name.startsWith('malformed')) expect(old.t.logs.filter((l) => l.includes('href_skipped')), name).toEqual([
        '{"level":"warn","event":"upstream","reason":"href_skipped","count":2}', '{"level":"warn","event":"upstream","reason":"href_skipped","count":1}',
      ]);
      if (name.startsWith('skipped entries before')) expect(old.t.logs.filter((l) => l.includes('href_skipped')), name).toHaveLength(1);
    }
  });

  it('carddav: the address book is the first candidate ending in /card/, else the first; none is not_found{addressbook_missing}', async () => {
    const listingOf = (inner: string): Seed => ({ dav: fixture('/123/carddavhome/', ms(`<d:response><d:href>/123/carddavhome/</d:href>${ok200('<d:resourcetype><d:collection/></d:resourcetype>')}</d:response>${inner}`), '1') });
    const cases: readonly [Seed, unknown][] = [
      [listingOf(book('/123/carddavhome/other/') + book('/123/carddavhome/card/')), { ok: CARD_HOME }],
      [listingOf(book('/123/carddavhome/b/') + book('/123/carddavhome/a/')), { ok: { ...CARD_HOME, collectionPath: '/123/carddavhome/b/' } }],
      [listingOf(book('https://p42-contacts.icloud.com/123/carddavhome/abs/')), { ok: { ...CARD_HOME, collectionPath: '/123/carddavhome/abs/' } }],
      [listingOf(book('https://p9-contacts.icloud.com/123/carddavhome/card/') + book('/123/carddavhome/') + book('/123/elsewhere/card/') + book('/123/carddavhome/x')),
        { error: { code: 'not_found', detail: { reason: 'addressbook_missing' } } }],
      [listingOf(skippedEntry('../card/') + book('/123/carddavhome/card/')), { ok: CARD_HOME }],
      [listingOf(''), { error: { code: 'not_found', detail: { reason: 'addressbook_missing' } } }],
      [{ dav: fixture('/123/principal/', cardHomeAt('https://p42-contacts.icloud.com/123/carddavhome')) }, { error: { code: 'upstream_unavailable', detail: { reason: 'discovery_invalid' } } }],
    ];
    for (const [seed, expected] of cases) expect((await compareDiscover('carddav', seed)).result).toEqual(expected);
  });

  it('a preset that is not one of the two services, or whose entry URL the old client would refuse, fails internal before any request', async () => {
    const w = await world('caldav', {});
    await expect(discoverHomeVia(portOf(w, true), { ...presetOf('caldav'), service: 'webdav' as never })).rejects.toMatchObject({ code: 'internal', detail: {} });
    expect(w.t.state.calls).toEqual([]);
    for (const rootUrl of ['caldav.icloud.com/', 'https://caldav.icloud.com', 'https://caldav.icloud.com:8443/', 'https://caldav.icloud.com/a/../']) {
      const x = await world('caldav', {});
      await expect(discoverHomeVia(portOf(x, true), { ...presetOf('caldav'), rootUrl })).rejects.toMatchObject({ code: 'internal', detail: {} });
      expect(x.dav.requests, rootUrl).toEqual([]);
    }
  });
});

describe('withHome over a port equals the frozen withHome', () => {
  for (const service of ['caldav', 'carddav'] as const) {
    it(`${service}: cold, valid and stale caches; a not_found on a fresh home is not retried; other errors are not retried`, async () => {
      // Cold: the cache read, discovery (which reads again), the listing.
      let r = await compareWithHome(service, {});
      expect(methodsOf(r.old).filter((m) => m.startsWith('cache'))).toEqual(['cacheGet', 'cacheGet', 'cachePut']);
      // Valid: two cache reads, one request.
      r = await compareWithHome(service, { cache: homeCacheValue(HOME_OF[service]) });
      expect(methodsOf(r.old)).toEqual(['cacheGet', 'cacheGet', 'checkCircuitFor', 'noteAuthFor']);
      // Stale: the listing answers 404, the entry is deleted, the home acquired again (one more read), the listing again.
      r = await compareWithHome(service, { cache: homeCacheValue(STALE[service]) });
      expect(r.result).toMatchObject({ ok: expect.any(Array) });
      expect(methodsOf(r.old).filter((m) => m.startsWith('cache'))).toEqual(['cacheGet', 'cacheGet', 'cacheDelete', 'cacheGet', 'cachePut']);
      expect(r.homes).toEqual([STALE[service], HOME_OF[service]]);
      // A fresh home whose listing answers 404: no retry, no delete.
      r = await compareWithHome(service, { dav: (d) => { d.inject({ method: 'PROPFIND', path: HOME_OF[service].homePath, status: 404 }); } });
      expect(r.result).toEqual({ error: { code: 'not_found', detail: {} } });
      expect(methodsOf(r.old)).not.toContain('cacheDelete');
      // A cached home whose listing fails otherwise (401): no retry.
      r = await compareWithHome(service, { cache: homeCacheValue(HOME_OF[service]), dav: (d) => { d.authFailure = true; } });
      expect(r.result).toEqual({ error: { code: 'upstream_auth_failed', detail: {} } });
      expect(methodsOf(r.old)).not.toContain('cacheDelete');
    });

    it(`${service}: cache failures: a failed delete reuses the stale home without discovery; failed reads decide "from the cache"`, async () => {
      // The delete fails: the second acquisition reads the stale entry and reuses it with NO discovery; the listing fails again.
      let r = await compareWithHome(service, { cache: homeCacheValue(STALE[service]), fail: [['cacheDelete', 1]] });
      expect(r.result).toEqual({ error: { code: 'not_found', detail: {} } });
      expect(r.homes).toEqual([STALE[service], STALE[service]]);
      expect(pathsOf(r.old).every((p) => p.endsWith(STALE[service].homePath))).toBe(true);
      // The first read fails: the home still comes from the cache (second read), but not "from the cache": no retry.
      r = await compareWithHome(service, { cache: homeCacheValue(STALE[service]), fail: [['cacheGet', 1]] });
      expect(r.result).toEqual({ error: { code: 'not_found', detail: {} } });
      expect(methodsOf(r.old)).not.toContain('cacheDelete');
      // Both reads fail: fresh discovery, the listing works.
      r = await compareWithHome(service, { cache: homeCacheValue(STALE[service]), fail: [['cacheGet', 2]] });
      expect(r.homes).toEqual([HOME_OF[service]]);
      // The rediscovery's write fails: the listing works all the same.
      r = await compareWithHome(service, { cache: homeCacheValue(STALE[service]), fail: [['cachePut', 1]] });
      expect(r.homes).toEqual([STALE[service], HOME_OF[service]]);
      // Every operation fails once.
      r = await compareWithHome(service, { cache: homeCacheValue(STALE[service]), fail: [['cacheGet', 1], ['cacheDelete', 1], ['cachePut', 1]] });
      expect(r.result).toEqual({ error: { code: 'not_found', detail: {} } });
    });
  }

  it('a corrupted cache value is never "from the cache" (no retry), and the retry\'s own not_found is final', async () => {
    let r = await compareWithHome('caldav', { cache: 'not json', dav: (d) => { d.inject({ method: 'PROPFIND', path: '/123/calendars/', status: 404 }); } });
    expect(r.result).toEqual({ error: { code: 'not_found', detail: {} } });
    expect(methodsOf(r.old)).not.toContain('cacheDelete');
    r = await compareWithHome('caldav', { cache: homeCacheValue(STALE.caldav), dav: (d) => { d.inject({ method: 'PROPFIND', path: '/123/calendars/', status: 404 }); } });
    expect(r.result).toEqual({ error: { code: 'not_found', detail: {} } });
    expect(r.homes).toEqual([STALE.caldav, CAL_HOME]);
  });
});

describe('S5a: a generic preset asks /.well-known first', () => {
  const preset: DavPreset = {
    service: 'caldav', rootUrl: 'https://dav.example.net/', wellKnownPath: '/.well-known/caldav',
    originOk: (o) => o === 'https://dav.example.net',
  };
  /** A port over scripted answers per route: a multistatus body, or the error the transport raises. */
  function scripted(answers: Readonly<Record<string, string | BridgeError>>): { port: DavPort; asked: string[] } {
    const asked: string[] = [];
    const port: DavPort = {
      propfind: async (route, host, path) => {
        asked.push(`${route} ${host}${path}`);
        const a = answers[route];
        if (a === undefined) throw new BridgeError('not_found');
        if (a instanceof BridgeError) throw a;
        return { ...multistatusCounted(a), finalUrl: `https://${host}${path}` };
      },
      cacheGet: async () => null, cachePut: async () => undefined, cacheDelete: async () => undefined,
    };
    return { port, asked };
  }
  const principal = principalAt('/owner/');
  const home = ms(`<d:response><d:href>/owner/</d:href>${ok200('<c:calendar-home-set><d:href>/owner/</d:href></c:calendar-home-set>')}</d:response>`);
  const found = { origin: 'https://dav.example.net', principalPath: '/owner/', homePath: '/owner/', collectionPath: null };
  const WELL = 'well-known dav.example.net/.well-known/caldav';

  it('an answer there is used and the root is not asked', async () => {
    const s = scripted({ 'well-known': principal, 'home-set': home });
    expect(await discoverHomeVia(s.port, preset)).toEqual(found);
    expect(s.asked).toEqual([WELL, 'home-set dav.example.net/owner/']);
  });

  it('any other failure falls back to the root URL', async () => {
    const s = scripted({ principal, 'home-set': home });
    expect(await discoverHomeVia(s.port, preset)).toEqual(found);
    expect(s.asked).toEqual([WELL, 'principal dav.example.net/', 'home-set dav.example.net/owner/']);
  });

  it('a refused password, an open breaker and an account without its password stop there', async () => {
    for (const code of ['upstream_auth_failed', 'circuit_open', 'disabled'] as const) {
      const s = scripted({ 'well-known': new BridgeError(code), principal, 'home-set': home });
      await expect(discoverHomeVia(s.port, preset)).rejects.toMatchObject({ code });
      expect(s.asked).toEqual([WELL]);
    }
  });

  it('a redirect to an unlisted host is the error reported when the root fails too', async () => {
    const s = scripted({ 'well-known': new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' }) });
    await expect(discoverHomeVia(s.port, preset)).rejects.toMatchObject({ detail: { reason: 'redirect_rejected' } });
    expect(s.asked).toEqual([WELL, 'principal dav.example.net/']);
  });
});
