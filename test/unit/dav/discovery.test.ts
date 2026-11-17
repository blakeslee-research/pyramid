// Principal/home discovery and its DO cache (DESIGN §6.11, §9.4, C-10, C-11): iCloud-shaped fixtures, hostile servers,
// cache validation and poisoning between the two DAV services, withHome's single rediscovery.
// D6c: src/protocols/dav/discovery.ts is deleted; this file now pins the behaviour of its FROZEN copy
// (test/oracle/dav-discovery-head.ts) on hostile servers, not of live code. The same table against the live
// `discoverHomeVia` / `withHomeVia` (src/protocols/dav/connector-io.ts), through the real connectors, handles and request
// checker and compared with this frozen copy case by case, is test/unit/dav/discovery-live.test.ts: add a hostile case
// here and add it there too.
import { describe, expect, it } from 'vitest';
import { secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { DavClient } from '../../oracle/dav-client-head'; // the frozen discovery takes the frozen client (private members make the two classes distinct types)
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { discoverHome, DISCOVERY_BODIES, invalidateHome, withHome, type DavHome } from '../../oracle/dav-discovery-head';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

const FIXTURES = import.meta.glob('/test/fixtures/dav/discovery/*.xml', { query: '?raw', import: 'default', eager: true });
function fixture(name: string): string {
  const body = FIXTURES[`/test/fixtures/dav/discovery/${name}`];
  if (body === undefined) throw new Error(`missing fixture ${name}`);
  return body;
}

const CAL_HOME: DavHome = { origin: 'https://p42-caldav.icloud.com', principalPath: '/123456789/principal/', homePath: '/123456789/calendars/', collectionPath: null };
const CARD_HOME: DavHome = {
  origin: 'https://p42-contacts.icloud.com', principalPath: '/123456789/principal/', homePath: '/123456789/carddavhome/', collectionPath: '/123456789/carddavhome/card/',
};

function client(t: TestDeps, service: 'caldav' | 'carddav'): DavClient {
  return new DavClient({ egress: t.egress, service, circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
}

/** A FakeDav that serves only the fixture bodies (iCloud's real discovery shape). */
function icloudFixtures(service: 'caldav' | 'carddav', over: Partial<Record<'root' | 'principal' | 'listing', string>> = {}): FakeDav {
  const dav = new FakeDav({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.fixture('PROPFIND', '/', over.root ?? fixture(`${service}-root.xml`), { depth: '0' });
  dav.fixture('PROPFIND', '/123456789/principal/', over.principal ?? fixture(`${service}-principal.xml`), { depth: '0' });
  if (service === 'carddav') dav.fixture('PROPFIND', '/123456789/carddavhome/', over.listing ?? fixture('carddav-home-listing.xml'), { depth: '1' });
  return dav;
}

async function failure(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e.detail.reason === undefined ? e.code : `${e.code}:${e.detail.reason}`;
    return `non-bridge:${String(e)}`;
  }
  return 'ok';
}

const ms = (inner: string): string => `<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:card="urn:ietf:params:xml:ns:carddav">${inner}</d:multistatus>`;
const principalAt = (href: string): string => ms(`<d:response><d:href>/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>${href}</d:href></d:current-user-principal></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`);
const calHomeAt = (href: string, status = '200 OK'): string => ms(`<d:response><d:href>/123456789/principal/</d:href><d:propstat><d:prop><c:calendar-home-set><d:href>${href}</d:href></c:calendar-home-set></d:prop><d:status>HTTP/1.1 ${status}</d:status></d:propstat></d:response>`);

describe('discovery bodies (§9.4)', () => {
  it('are exactly the documented XML', () => {
    expect(DISCOVERY_BODIES).toEqual({
      principal: '<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>',
      calendarHome: '<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><c:calendar-home-set/></d:prop></d:propfind>',
      addressbookHome: '<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><card:addressbook-home-set/></d:prop></d:propfind>',
      homeListing: '<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:displayname/></d:prop></d:propfind>',
    });
    expect(Object.isFrozen(DISCOVERY_BODIES)).toBe(true);
  });
});

describe('discoverHome against iCloud-shaped fixtures', () => {
  it('CalDAV: root → principal → home (default port removed); cached 24 h', async () => {
    const dav = icloudFixtures('caldav');
    const t = createTestDeps({ dav });
    const home = await discoverHome(client(t, 'caldav'), 'caldav', t.state);
    expect(home).toEqual(CAL_HOME);
    expect(dav.requests.map((r) => [r.method, `${r.host}${r.path}`, r.depth, r.body])).toEqual([
      ['PROPFIND', 'caldav.icloud.com/', '0', DISCOVERY_BODIES.principal],
      ['PROPFIND', 'caldav.icloud.com/123456789/principal/', '0', DISCOVERY_BODIES.calendarHome],
    ]);
    const putCall = t.state.calls.find((c) => c.method === 'cachePut')!;
    expect(putCall.args[0]).toBe('dav:caldav');
    expect(JSON.parse(putCall.args[1] as string)).toEqual({ v: 1, ...CAL_HOME });
    expect(putCall.args[2]).toBe(86_400);
    // Served from the cache: no more requests.
    expect(await discoverHome(client(t, 'caldav'), 'caldav', t.state)).toEqual(CAL_HOME);
    expect(dav.requests).toHaveLength(2);
    expect(t.logs.join('')).not.toContain(TEST_PASSWORD);
  });

  it('CardDAV: also finds the address book collection with a Depth 1 listing of the home', async () => {
    const dav = icloudFixtures('carddav');
    const t = createTestDeps({ dav });
    expect(await discoverHome(client(t, 'carddav'), 'carddav', t.state)).toEqual(CARD_HOME);
    expect(dav.requests.map((r) => [`${r.host}${r.path}`, r.depth, r.body])).toEqual([
      ['contacts.icloud.com/', '0', DISCOVERY_BODIES.principal],
      ['contacts.icloud.com/123456789/principal/', '0', DISCOVERY_BODIES.addressbookHome],
      ['p42-contacts.icloud.com/123456789/carddavhome/', '1', DISCOVERY_BODIES.homeListing],
    ]);
    expect(t.state.cache.has('dav:carddav')).toBe(true);
    expect(t.state.cache.has('dav:caldav')).toBe(false);
  });

  it('works with the FakeDav iCloud layout too (relative hrefs resolved against the post-redirect URL)', async () => {
    const dav = FakeDav.icloud();
    dav.redirect({ host: 'caldav.icloud.com', path: '/', to: 'https://p42-caldav.icloud.com/', status: 301 });
    const t = createTestDeps({ dav });
    const home = await discoverHome(client(t, 'caldav'), 'caldav', t.state);
    expect(home.origin).toBe('https://p42-caldav.icloud.com');
    expect(dav.requests[1]!.host).toBe('p42-caldav.icloud.com');
  });

  it('picks the address book ending in /card/, else the first valid candidate; ignores every hostile candidate', async () => {
    const t1 = createTestDeps({ dav: icloudFixtures('carddav', { listing: fixture('hostile-addressbooks.xml') }) });
    expect((await discoverHome(client(t1, 'carddav'), 'carddav', t1.state)).collectionPath).toBe('/123456789/carddavhome/second/');
    const both = fixture('hostile-addressbooks.xml').replace('</d:multistatus>',
      '<d:response><d:href>/123456789/carddavhome/card/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>');
    const t2 = createTestDeps({ dav: icloudFixtures('carddav', { listing: both }) });
    expect((await discoverHome(client(t2, 'carddav'), 'carddav', t2.state)).collectionPath).toBe('/123456789/carddavhome/card/');
  });

  it('no address book → not_found{addressbook_missing}, nothing cached', async () => {
    const listing = ms('<d:response><d:href>/123456789/carddavhome/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>');
    const t = createTestDeps({ dav: icloudFixtures('carddav', { listing }) });
    expect(await failure(discoverHome(client(t, 'carddav'), 'carddav', t.state))).toBe('not_found:addressbook_missing');
    expect(t.state.cache.size).toBe(0);
  });

  it('refuses a client of the other service', async () => {
    const t = createTestDeps({ dav: icloudFixtures('caldav') });
    expect(await failure(discoverHome(client(t, 'carddav'), 'caldav', t.state))).toBe('internal');
    expect(t.egressCalls).toHaveLength(0);
  });
});

describe('discoverHome against hostile servers (nothing is cached)', () => {
  it.each([
    ['a foreign principal URL', { root: fixture('hostile-principal-foreign.xml') }, 'upstream_unavailable:discovery_invalid'],
    ['a protocol-relative principal', { root: principalAt('//evil.tld/123/principal/') }, 'upstream_unavailable:discovery_invalid'],
    ['a traversal principal', { root: principalAt('/123/../999/principal/') }, 'upstream_unavailable:discovery_invalid'],
    ['an encoded-traversal principal', { root: principalAt('/123/%2e%2e/principal/') }, 'upstream_unavailable:discovery_invalid'],
    ['a principal on the contacts host', { root: principalAt('https://p42-contacts.icloud.com/123456789/principal/') }, 'upstream_unavailable:discovery_invalid'],
    ['a principal with userinfo', { root: principalAt('https://u:p@caldav.icloud.com/123456789/principal/') }, 'upstream_unavailable:discovery_invalid'],
    ['an http principal', { root: principalAt('http://caldav.icloud.com/123456789/principal/') }, 'upstream_unavailable:discovery_invalid'],
    ['a missing principal', { root: ms('<d:response><d:href>/</d:href><d:propstat><d:prop><d:current-user-principal><d:unauthenticated/></d:current-user-principal></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>') }, 'upstream_unavailable:principal_missing'],
    ['a 404 principal prop', { root: ms('<d:response><d:href>/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>/1/principal/</d:href></d:current-user-principal></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response>') }, 'upstream_unavailable:principal_missing'],
    ['an empty multistatus', { root: ms('') }, 'upstream_unavailable:principal_missing'],
    ['a DOCTYPE', { root: '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><d:multistatus xmlns:d="DAV:">&e;</d:multistatus>' }, 'upstream_unavailable:xml_rejected'],
    ['a non-multistatus', { root: '<html>login</html>' }, 'upstream_unavailable:xml_unexpected'],
    ['a calendar home on the contacts host', { principal: fixture('hostile-home-cross-service.xml') }, 'upstream_unavailable:discovery_invalid'],
    ['a calendar home on a foreign host', { principal: calHomeAt('https://evil.tld/123/calendars/') }, 'upstream_unavailable:discovery_invalid'],
    ['a calendar home on port 8443', { principal: calHomeAt('https://p42-caldav.icloud.com:8443/123456789/calendars/') }, 'upstream_unavailable:discovery_invalid'],
    ['a calendar home with a suffix trick', { principal: calHomeAt('https://p42-caldav.icloud.com.evil.tld/123/calendars/') }, 'upstream_unavailable:discovery_invalid'],
    ['a calendar home without a trailing slash', { principal: calHomeAt('https://p42-caldav.icloud.com/123456789/calendars') }, 'upstream_unavailable:discovery_invalid'],
    ['a traversal calendar home', { principal: calHomeAt('/123456789/calendars/../../x/') }, 'upstream_unavailable:discovery_invalid'],
    ['a 404 calendar home', { principal: calHomeAt('/123456789/calendars/', '404 Not Found') }, 'upstream_unavailable:home_missing'],
  ] as const)('%s → %s', async (_l, over, want) => {
    const dav = icloudFixtures('caldav', over);
    const t = createTestDeps({ dav });
    expect(await failure(discoverHome(client(t, 'caldav'), 'caldav', t.state))).toBe(want);
    expect(t.state.cache.size).toBe(0);
    expect(dav.requests.every((r) => /^(p\d+-)?(caldav|contacts)\.icloud\.com$/.test(r.host))).toBe(true);
  });

  it('a root redirected to the contacts host cannot yield a CalDAV home (relative principal resolves to the wrong service)', async () => {
    const dav = icloudFixtures('caldav');
    dav.redirect({ host: 'caldav.icloud.com', path: '/', to: 'https://p42-contacts.icloud.com/' });
    const t = createTestDeps({ dav });
    expect(await failure(discoverHome(client(t, 'caldav'), 'caldav', t.state))).toBe('upstream_unavailable:redirect_rejected');
    expect(t.state.cache.size).toBe(0);
  });

  it('a redirect off iCloud during discovery is refused by egress', async () => {
    const dav = icloudFixtures('caldav');
    dav.redirect({ path: '/', to: 'https://evil.tld/' });
    const t = createTestDeps({ dav });
    expect(await failure(discoverHome(client(t, 'caldav'), 'caldav', t.state))).toBe('upstream_unavailable:redirect_rejected');
  });

  it('a 401 during discovery → upstream_auth_failed (circuit noted)', async () => {
    const dav = icloudFixtures('caldav');
    dav.authFailure = true;
    const t = createTestDeps({ dav });
    expect(await failure(discoverHome(client(t, 'caldav'), 'caldav', t.state))).toBe('upstream_auth_failed');
    expect(t.state.calls.some((c) => c.method === 'noteAuthFor' && c.args[0] === 'icloud' && c.args[1] === 'failed')).toBe(true);
  });
});

describe('cache validation and poisoning', () => {
  async function withCached(service: 'caldav' | 'carddav', value: unknown): Promise<{ home: DavHome; requests: number }> {
    const dav = icloudFixtures(service);
    const t = createTestDeps({ dav });
    await t.state.cachePut(service === 'caldav' ? 'dav:caldav' : 'dav:carddav', typeof value === 'string' ? value : JSON.stringify(value), 3600);
    const home = await discoverHome(client(t, service), service, t.state);
    return { home, requests: dav.requests.length };
  }

  it('a valid cached home is used without requests', async () => {
    expect(await withCached('caldav', { v: 1, ...CAL_HOME })).toEqual({ home: CAL_HOME, requests: 0 });
    expect(await withCached('carddav', { v: 1, ...CARD_HOME })).toEqual({ home: CARD_HOME, requests: 0 });
  });

  it.each([
    ['a CardDAV home in the CalDAV slot', 'caldav', { v: 1, ...CARD_HOME }],
    ['a CalDAV home in the CardDAV slot', 'carddav', { v: 1, ...CAL_HOME, collectionPath: '/123456789/calendars/home/' }],
    ['a foreign origin', 'caldav', { v: 1, ...CAL_HOME, origin: 'https://evil.tld' }],
    ['an origin with a port', 'caldav', { v: 1, ...CAL_HOME, origin: 'https://p42-caldav.icloud.com:8443' }],
    ['an http origin', 'caldav', { v: 1, ...CAL_HOME, origin: 'http://p42-caldav.icloud.com' }],
    ['an origin with a path', 'caldav', { v: 1, ...CAL_HOME, origin: 'https://p42-caldav.icloud.com/x' }],
    ['a traversal home', 'caldav', { v: 1, ...CAL_HOME, homePath: '/123456789/../999/calendars/' }],
    ['a home without trailing slash', 'caldav', { v: 1, ...CAL_HOME, homePath: '/123456789/calendars' }],
    ['an invalid principal', 'caldav', { v: 1, ...CAL_HOME, principalPath: 'principal' }],
    ['a collection outside the home', 'carddav', { v: 1, ...CARD_HOME, collectionPath: '/999/carddavhome/card/' }],
    ['a collection equal to the home', 'carddav', { v: 1, ...CARD_HOME, collectionPath: CARD_HOME.homePath }],
    ['a CardDAV home without a collection', 'carddav', { v: 1, ...CARD_HOME, collectionPath: null }],
    ['a wrong version', 'caldav', { v: 2, ...CAL_HOME }],
    ['no version', 'caldav', { ...CAL_HOME }],
    ['non-string fields', 'caldav', { v: 1, ...CAL_HOME, homePath: ['/123456789/calendars/'] }],
    ['malformed JSON', 'caldav', '{"v":1,'],
    ['JSON null', 'caldav', 'null'],
    ['a JSON string', 'caldav', '"https://evil.tld"'],
  ] as const)('%s → rediscovered from the server', async (_l, service, value) => {
    const r = await withCached(service, value);
    expect(r.home).toEqual(service === 'caldav' ? CAL_HOME : CARD_HOME);
    expect(r.requests).toBeGreaterThan(0);
  });

  it('a cache read failure costs only a rediscovery; a cache write failure still returns the home', async () => {
    const dav = icloudFixtures('caldav');
    const t = createTestDeps({ dav });
    t.state.failNext('cacheGet', 1);
    t.state.failNext('cachePut', 1);
    expect(await discoverHome(client(t, 'caldav'), 'caldav', t.state)).toEqual(CAL_HOME);
  });

  it('the cache expires after 24 h', async () => {
    let now = Date.UTC(2026, 10, 11);
    const dav = icloudFixtures('caldav');
    const t = createTestDeps({ dav, now: () => now });
    await discoverHome(client(t, 'caldav'), 'caldav', t.state);
    now += 86_400_000 - 1;
    await discoverHome(client(t, 'caldav'), 'caldav', t.state);
    expect(dav.requests).toHaveLength(2);
    now += 2;
    await discoverHome(client(t, 'caldav'), 'caldav', t.state);
    expect(dav.requests).toHaveLength(4);
  });

  it('invalidateHome deletes only that service\'s entry', async () => {
    const t = createTestDeps();
    await t.state.cachePut('dav:caldav', JSON.stringify({ v: 1, ...CAL_HOME }), 3600);
    await t.state.cachePut('dav:carddav', JSON.stringify({ v: 1, ...CARD_HOME }), 3600);
    await invalidateHome('caldav', t.state);
    expect(t.state.cache.has('dav:caldav')).toBe(false);
    expect(t.state.cache.has('dav:carddav')).toBe(true);
  });
});

describe('withHome', () => {
  it('a cached home failing with not_found is invalidated and rediscovered exactly once', async () => {
    const dav = icloudFixtures('caldav');
    const t = createTestDeps({ dav });
    const stale: DavHome = { ...CAL_HOME, origin: 'https://p7-caldav.icloud.com', homePath: '/123456789/old/' };
    await t.state.cachePut('dav:caldav', JSON.stringify({ v: 1, ...stale }), 3600);
    const seen: DavHome[] = [];
    const out = await withHome(client(t, 'caldav'), 'caldav', t.state, async (h) => {
      seen.push(h);
      if (seen.length === 1) throw new BridgeError('not_found');
      return 'listed';
    });
    expect(out).toBe('listed');
    expect(seen).toEqual([stale, CAL_HOME]);
    expect(t.state.callCount('cacheDelete')).toBe(1);
  });

  it('a second not_found after rediscovery propagates', async () => {
    const t = createTestDeps({ dav: icloudFixtures('caldav') });
    await t.state.cachePut('dav:caldav', JSON.stringify({ v: 1, ...CAL_HOME }), 3600);
    let n = 0;
    expect(await failure(withHome(client(t, 'caldav'), 'caldav', t.state, async () => { n++; throw new BridgeError('not_found'); }))).toBe('not_found');
    expect(n).toBe(2);
  });

  it('a freshly discovered home is never retried', async () => {
    const t = createTestDeps({ dav: icloudFixtures('caldav') });
    let n = 0;
    expect(await failure(withHome(client(t, 'caldav'), 'caldav', t.state, async () => { n++; throw new BridgeError('not_found'); }))).toBe('not_found');
    expect(n).toBe(1);
  });

  it.each(['conflict', 'upstream_unavailable', 'readonly_calendar', 'upstream_auth_failed'] as const)('%s from a cached home is not retried', async (code) => {
    const t = createTestDeps({ dav: icloudFixtures('caldav') });
    await t.state.cachePut('dav:caldav', JSON.stringify({ v: 1, ...CAL_HOME }), 3600);
    let n = 0;
    expect(await failure(withHome(client(t, 'caldav'), 'caldav', t.state, async () => { n++; throw new BridgeError(code); }))).toBe(code);
    expect(n).toBe(1);
    expect(t.state.callCount('cacheDelete')).toBe(0);
  });
});
