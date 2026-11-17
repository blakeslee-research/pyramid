// The hostile-server table of discovery.test.ts, run against the LIVE discovery (D6c). That file now pins the FROZEN copy
// of the old module (test/oracle/dav-discovery-head.ts); this one runs every case of its table (hostile principals and
// homes, the DOCTYPE and non-XML answers, redirects, the 401, the hostile address-book listing, cache poisoning and
// withHome's single rediscovery) over TWIN worlds, one per side, and holds the live side to the frozen one.
//
// THE TWO SIDES. The reference side is the frozen `discoverHome` / `withHome` over the frozen DAV client
// (test/oracle/dav-client-head.ts), as the old services ran them. The live side is the code production runs, through the
// smallest stack that still contains every layer that can refuse an address: the REAL connector of the `icloud-calendar`
// / `icloud-contacts` preset (CONNECTORS in src/gateway/registry.ts: `discoverHomeVia` and `withHomeVia` over the
// connector's own DavPort) over the REAL handles (createConnectorHandles: the route checker bound from the declaration,
// host, path and header checks, the cache key mapping to today's bare key for the `icloud` account), over the live DAV
// client (src/protocols/dav/client.ts) behind the observe-mode decorator (checkedEgress) around the real egress, over the
// same FakeDav and FakeState as the reference. Only the tool layer and the call recorder are left out (they add no check
// on an address).
//
// HOW THE LIVE SIDE IS DRIVEN. The connectors offer no call that only discovers, so: CalDAV `containerOf('')` acquires the
// home with discoverHomeVia and then fails with invalid_input (its documented answer to an id the category could not decode;
// connectors/caldav/index.ts "Ids"), which this file reads as "discovery succeeded"; CardDAV `book()` acquires the home and
// answers its address-book path. `listCalendars()` / `listCards()` (withHomeVia) are the second drive; the reference's
// withHome runs a listing of the very path the connector lists, so both sides make the same requests after the home.
//
// WHAT EACH CASE REQUIRES (the contract of the step):
//  (a) the live outcome is the reference's, error code and reason alike;
//  (b) every request the live side sent was also sent by the reference, in the same order: the live requests are a PREFIX
//      of the reference's (the live side may stop earlier, never go elsewhere), compared as sent to the egress (method and
//      URL: scheme, host, port, path) and as the server saw them (method, host, path, Depth); and every URL either side sent
//      is an https URL on the service's own iCloud hosts with no port and no traversal;
//  (c) nothing is cached from a hostile answer on either side (no cachePut, an empty cache);
//  (d) a live outcome or request list that differs from the reference's is a DESIGNED DIFFERENCE, written in the case's own
//      entry with the decision it follows. Exactly one is documented: D-FIX-HOME (GATEWAY-CONTRACTS C§26.7: a cached home
//      the route checker refuses, `internal{route_refused}`, is dropped and discovered once, as one the server refused with
//      not_found already was): the reference sent the stale home's listing and got a 404; the live side's checker refuses it
//      before the request is sent. The outcome is the same, the live requests are the reference's minus that listing.
//
// NOT A CASE. discovery.test.ts also has "refuses a client of the other service" (the frozen discoverHome's `c.service !==
// service` guard, answered `internal` before any egress). The live discovery has no such client to mismatch: a connector's
// handles are built over its own declaration, so an iCloud Contacts connector cannot be handed a CalDAV transport; the
// live analogue of that guard is the route and host checker, which every case below passes through (a contacts connector
// asked for a principal on the calendar host is refused as discovery_invalid, "a principal on the other service's host").
import { describe, expect, it } from 'vitest';
import type { DavHttpRequest, Egress } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { secretFingerprint } from '../../../src/core/secrets';
import { cacheDeleteFor, cacheGetFor, cachePutFor, davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { checkedEgress } from '../../../src/gateway/checked-egress';
import type { CalendarConnector } from '../../../src/categories/calendar/dto';
import type { ContactsConnector } from '../../../src/categories/contacts/dto';
import type { ConnectorHandles } from '../../../src/gateway/contract';
import { type AccountCachePort, type BasicTransport, createConnectorHandles } from '../../../src/gateway/handles';
import { createCallState } from '../../../src/gateway/inspect';
import { CONNECTOR_DECLS, CONNECTORS } from '../../../src/gateway/registry';
import { bindSettings, checkHost, checkRequest, compileManifest } from '../../../src/gateway/routes';
import { DavClient as LiveDavClient } from '../../../src/protocols/dav/client';
import { DavClient } from '../../oracle/dav-client-head'; // the frozen discovery takes the frozen client
import { discoverHome, withHome, type DavHome } from '../../oracle/dav-discovery-head';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

type Service = 'caldav' | 'carddav';
const SERVICES: readonly Service[] = ['caldav', 'carddav'];

// ---------------------------------------------------------------------------------------------------------------------
// The worlds: the same builders as discovery.test.ts (its fixtures, not copies of them)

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
const HOME_OF: Readonly<Record<Service, DavHome>> = { caldav: CAL_HOME, carddav: CARD_HOME };
const HOST: Readonly<Record<Service, string>> = { caldav: 'caldav', carddav: 'contacts' };
const OTHER: Readonly<Record<Service, Service>> = { caldav: 'carddav', carddav: 'caldav' };
const CONNECTOR_ID = { caldav: 'icloud-calendar', carddav: 'icloud-contacts' } as const;
const KEY = { caldav: 'dav:caldav', carddav: 'dav:carddav' } as const;

/** A FakeDav that serves only the fixture bodies (iCloud's real discovery shape), as discovery.test.ts builds it. */
function icloudFixtures(service: Service, over: Partial<Record<'root' | 'principal' | 'listing', string>> = {}): FakeDav {
  const dav = new FakeDav({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.fixture('PROPFIND', '/', over.root ?? fixture(`${service}-root.xml`), { depth: '0' });
  dav.fixture('PROPFIND', '/123456789/principal/', over.principal ?? fixture(`${service}-principal.xml`), { depth: '0' });
  if (service === 'carddav') dav.fixture('PROPFIND', '/123456789/carddavhome/', over.listing ?? fixture('carddav-home-listing.xml'), { depth: '1' });
  return dav;
}

const ms = (inner: string): string => `<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:card="urn:ietf:params:xml:ns:carddav">${inner}</d:multistatus>`;
const principalAt = (href: string): string => ms(`<d:response><d:href>/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>${href}</d:href></d:current-user-principal></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`);
const calHomeAt = (href: string, status = '200 OK'): string => ms(`<d:response><d:href>/123456789/principal/</d:href><d:propstat><d:prop><c:calendar-home-set><d:href>${href}</d:href></c:calendar-home-set></d:prop><d:status>HTTP/1.1 ${status}</d:status></d:propstat></d:response>`);
const cardHomeAt = (href: string, status = '200 OK'): string => ms(`<d:response><d:href>/123456789/principal/</d:href><d:propstat><d:prop><card:addressbook-home-set><d:href>${href}</d:href></card:addressbook-home-set></d:prop><d:status>HTTP/1.1 ${status}</d:status></d:propstat></d:response>`);
const homeAt = (service: Service, href: string, status?: string): string => (service === 'caldav' ? calHomeAt(href, status) : cardHomeAt(href, status));
/** The service's own home path segment: `calendars` or `carddavhome`. */
const SEG: Readonly<Record<Service, string>> = { caldav: 'calendars', carddav: 'carddavhome' };

/** The fixtures world plus the listing the connector asks for after the home: the calendar home, or the address book. */
function withListing(service: Service): FakeDav {
  const dav = icloudFixtures(service);
  if (service === 'caldav') dav.addCollection('/123456789/calendars/', { displayname: 'calendars' }, 'home');
  else dav.addCollection('/123456789/carddavhome/card/', { displayname: 'card' }, 'addressbook');
  return dav;
}

// ---------------------------------------------------------------------------------------------------------------------
// One side of one run

interface Seed {
  readonly dav: () => FakeDav;
  /** The value cached under the service's key before the call. */
  readonly cache?: string;
  /** FakeState failures injected before the call: the next `times` calls of the method throw. */
  readonly fail?: readonly (readonly ['cacheGet' | 'cachePut' | 'cacheDelete', number])[];
  readonly now?: () => number;
}

interface Side {
  readonly service: Service;
  readonly dav: FakeDav;
  readonly t: TestDeps;
  /** '<method> <url>' of every request that reached the egress (scheme, host, port and path as sent). */
  readonly sent: string[];
  /** The request the live side's drive makes after the home, or the reference's `fn` (see `drive`). */
  readonly run: (kind: Drive) => Promise<Outcome>;
}
type Drive = 'discover' | 'withHome';
/** `ok`, `<code>` or `<code>:<reason>` (discovery.test.ts `failure`), and the address book the CardDAV drive answered. */
interface Outcome { readonly result: string; readonly book: string | null }

async function failure(p: Promise<unknown>): Promise<Outcome> {
  try {
    const v = await p;
    return { result: 'ok', book: typeof v === 'string' ? v : null };
  } catch (e) {
    if (e instanceof BridgeError) return { result: e.detail.reason === undefined ? e.code : `${e.code}:${e.detail.reason}`, book: null };
    return { result: `non-bridge:${String(e)}`, book: null };
  }
}

async function seeded(service: Service, seed: Seed): Promise<{ dav: FakeDav; t: TestDeps }> {
  const dav = seed.dav();
  const t = createTestDeps({ dav, ...(seed.now !== undefined ? { now: seed.now } : {}) });
  if (seed.cache !== undefined) await t.state.cachePut(KEY[service], seed.cache, 3600);
  t.state.calls.splice(0);
  for (const [m, n] of seed.fail ?? []) t.state.failNext(m, n);
  return { dav, t };
}

function spied(t: TestDeps, sent: string[]): Egress {
  return { ...t.egress, davFetch: (req: DavHttpRequest) => { sent.push(`${req.method} ${req.url}`); return t.egress.davFetch(req); } };
}

const circuitOf = (t: TestDeps) => davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD'));

/** What the reference's withHome runs on the home: the same Depth-1 listing the connector's listing sends (CalDAV: the
 *  home; CardDAV: the address book), through the reference's own client. */
function listingOf(client: DavClient, service: Service, h: DavHome): Promise<unknown> {
  const path = service === 'caldav' ? h.homePath : h.collectionPath;
  if (path === null) throw new BridgeError('internal');
  return client.propfind(h.origin + path, 1, '<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>');
}

/** The frozen side: the old discoverHome / withHome over the old client, as the old services ran them. */
async function referenceSide(service: Service, seed: Seed): Promise<Side> {
  const { dav, t } = await seeded(service, seed);
  const sent: string[] = [];
  const client = new DavClient({ egress: spied(t, sent), service, circuit: circuitOf(t), log: t.log, sctx: t.sctx });
  return {
    service, dav, t, sent,
    run: (kind) => (kind === 'discover'
      ? failure(discoverHome(client, service, t.state).then((h) => h.collectionPath))
      : failure(withHome(client, service, t.state, async (h) => { await listingOf(client, service, h); return h.collectionPath; }))),
  };
}

/** The live side: the real connector over the real handles over the live client and the decorator over the real egress. */
async function liveSide(service: Service, seed: Seed): Promise<Side> {
  const { dav, t } = await seeded(service, seed);
  const sent: string[] = [];
  const source = { decls: CONNECTOR_DECLS, compileManifest, bindSettings, checkRequest, checkHost };
  // A fresh checker source, so this file's lines never use up the real source's per-isolate caps.
  const decorator = checkedEgress(spied(t, sent), { log: t.log, publicHostname: t.cfg.hostname, source });
  const client = new LiveDavClient({ egress: decorator, service, circuit: circuitOf(t), log: t.log, sctx: t.sctx });
  const decl = CONNECTOR_DECLS[CONNECTOR_ID[service]];
  const compiled = compileManifest(decl, t.cfg.hostname);
  if (!compiled.ok) throw new Error(`${decl.id} does not compile`);
  const bound = bindSettings(compiled.manifest, {});
  if (!bound.ok) throw new Error(`${decl.id} does not bind`);
  const basic: BasicTransport = {
    service,
    davFetch: (req) => client.send(req.method, req.url, req.headers ?? {}, req.body, req.onRedirect !== undefined ? { onRedirect: req.onRedirect } : undefined),
  };
  const state = t.deps.state;
  const cache: AccountCachePort = {
    get: (account, key) => cacheGetFor(state, account, key),
    put: (account, key, value, ttl) => cachePutFor(state, account, key, value, ttl),
    delete: (account, key) => cacheDeleteFor(state, account, key),
  };
  const manifest = CONNECTORS[CONNECTOR_ID[service]] as unknown as { readonly create: (h: ConnectorHandles<unknown>) => unknown };
  /** One connector instance over fresh handles, as one tool call builds them (an instance keeps its home for its life). */
  const connect = (): unknown => manifest.create(createConnectorHandles({
    decl, checker: bound.checker, account: { id: LEGACY_ACCOUNT, address: null, selfAddresses: ['owner@icloud.com'], timeZone: 'UTC' },
    writable: false, callKind: 'read', settings: {}, transports: { basic }, cache, log: t.log, correlationId: t.sctx.correlationId,
    now: () => Date.now(), deadlineAt: t.sctx.deadlineAt, signal: t.sctx.signal, budget: { take: () => true, remaining: 1 }, call: createCallState(), davLegacy: true,
  }).handles as ConnectorHandles<unknown>);
  return {
    service, dav, t, sent,
    run: async (kind) => {
      const conn = connect();   // every run is a new call: a new connector, so the cache is read again
      if (service === 'caldav') {
        const c = conn as CalendarConnector;
        if (kind === 'withHome') return failure(c.listCalendars());
        // containerOf('') acquires the home, then refuses the empty id: invalid_input after a successful discovery.
        const r = await failure(c.containerOf(''));
        return r.result === 'invalid_input' ? { result: 'ok', book: null } : r;
      }
      const c = conn as ContactsConnector;
      return failure(kind === 'withHome' ? c.listCards().then((l) => l.book) : c.book());
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// The comparison

/** '<method> <host><path> <depth>' of every request the server saw. */
const seenBy = (s: Side): string[] => s.dav.requests.map((r) => `${r.method} ${r.host}${r.path} ${r.depth ?? '-'}`);
const putsOf = (s: Side): unknown[][] => s.t.state.calls.filter((c) => c.method === 'cachePut').map((c) => c.args);
const deletesOf = (s: Side): number => s.t.state.callCount('cacheDelete');

/** Every URL a side sent: https, one of the service's own iCloud hosts, no userinfo, no port, no query, no traversal. */
function expectOnlyOwnHosts(s: Side, label: string): void {
  const re = new RegExp(`^https://(p\\d{1,3}-)?${HOST[s.service]}\\.icloud\\.com/[^?#:@]*$`);
  for (const line of s.sent) {
    const url = line.slice(line.indexOf(' ') + 1);
    expect(url, `${label}: ${line}`).toMatch(re);
    expect(url.toLowerCase(), `${label}: ${line}`).not.toMatch(/\.\.|%2e|%2f|%5c|\\/);
  }
}

interface Pair { readonly ref: Side; readonly live: Side; readonly want: Outcome; readonly got: Outcome }

/**
 * Runs `kind` on both sides and requires (a) the same outcome, (b) live requests that are a prefix of the reference's (and
 * only on the service's own hosts), (c) the same cache writes. `fewer` names the designed difference when the live side is
 * expected to send fewer requests: then the live requests must be exactly the reference's minus the listed entries.
 */
async function compare(service: Service, seed: Seed, kind: Drive, label: string, fewer?: { readonly without: (line: string) => boolean }): Promise<Pair> {
  const ref = await referenceSide(service, seed);
  const want = await ref.run(kind);
  const live = await liveSide(service, seed);
  const got = await live.run(kind);
  expect(got, `${label}: outcome`).toEqual(want);
  if (fewer === undefined) {
    expect(live.sent, `${label}: requests sent`).toEqual(ref.sent.slice(0, live.sent.length));
    expect(seenBy(live), `${label}: requests seen`).toEqual(seenBy(ref).slice(0, seenBy(live).length));
  } else {
    expect(live.sent, `${label}: requests sent (designed difference)`).toEqual(ref.sent.filter((l) => !fewer.without(l)));
    expect(seenBy(live), `${label}: requests seen (designed difference)`).toEqual(seenBy(ref).filter((l) => !fewer.without(l)));
    expect(live.sent.length, `${label}: the designed difference happened`).toBeLessThan(ref.sent.length);
  }
  expectOnlyOwnHosts(ref, `${label} (reference)`);
  expectOnlyOwnHosts(live, `${label} (live)`);
  expect(putsOf(live), `${label}: cache writes`).toEqual(putsOf(ref));
  expect(deletesOf(live), `${label}: cache deletes`).toBe(deletesOf(ref));
  expect([...live.t.state.cache.keys()], `${label}: cache keys`).toEqual([...ref.t.state.cache.keys()]);
  return { ref, live, want, got };
}

/** A refusal: the reference refuses with `reason`, so does the live side, and neither side cached a thing. */
async function expectRefused(service: Service, seed: Seed, want: string, label: string): Promise<void> {
  for (const kind of ['discover', 'withHome'] as const) {
    const { ref, live, want: w } = await compare(service, seed, kind, `${label} [${kind}]`);
    expect(w.result, `${label} [${kind}]: the reference's own answer`).toBe(want);
    for (const s of [ref, live]) {
      expect(putsOf(s)).toEqual([]);
      expect(s.t.state.cache.size).toBe(0);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------------

describe('discovery against iCloud-shaped fixtures: the live side does what the reference does', () => {
  for (const service of SERVICES) {
    it(`${service}: root → principal${service === 'carddav' ? ' → home → address book' : ' → home'}; the same requests, the same cache value for 24 h; then served from the cache`, async () => {
      const seed: Seed = { dav: () => icloudFixtures(service) };
      const { ref, live, want } = await compare(service, seed, 'discover', service);
      expect(want.result).toBe('ok');
      expect(ref.dav.requests).toHaveLength(service === 'caldav' ? 2 : 3);
      expect(live.sent).toEqual(ref.sent);   // a good server: all of them, in order
      const put = putsOf(live)[0]!;
      expect(put[0]).toBe(KEY[service]);
      expect(JSON.parse(put[1] as string)).toEqual({ v: 1, ...HOME_OF[service] });
      expect(put[2]).toBe(86_400);
      // The second run on the same world is served from the cache: no more requests.
      const again = await live.run('discover');
      expect(again.result).toBe('ok');
      expect(live.dav.requests).toHaveLength(ref.dav.requests.length);
    });
  }

  it('the FakeDav iCloud layout, root redirected to the partition (relative hrefs resolved against the post-redirect URL), both services', async () => {
    for (const service of SERVICES) {
      const seed: Seed = {
        dav: () => {
          const dav = FakeDav.icloud();
          dav.redirect({ host: `${HOST[service]}.icloud.com`, path: '/', to: `https://p42-${HOST[service]}.icloud.com/`, status: 301 });
          return dav;
        },
      };
      const { ref, want } = await compare(service, seed, 'discover', service);
      expect(want.result).toBe('ok');
      expect(ref.dav.requests[1]!.host).toBe(`p42-${HOST[service]}.icloud.com`);
    }
  });

  it('CardDAV: the address book ending in /card/, else the first valid candidate; every hostile candidate ignored', async () => {
    const hostile = fixture('hostile-addressbooks.xml');
    const r1 = await compare('carddav', { dav: () => icloudFixtures('carddav', { listing: hostile }) }, 'discover', 'hostile candidates');
    expect(r1.want).toEqual({ result: 'ok', book: '/123456789/carddavhome/second/' });
    const both = hostile.replace('</d:multistatus>',
      '<d:response><d:href>/123456789/carddavhome/card/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>');
    const r2 = await compare('carddav', { dav: () => icloudFixtures('carddav', { listing: both }) }, 'discover', 'card wins');
    expect(r2.want).toEqual({ result: 'ok', book: '/123456789/carddavhome/card/' });
    // Through withHomeVia the listing of the chosen book follows; its answer is the same on both sides (a 404 here).
    await compare('carddav', { dav: () => icloudFixtures('carddav', { listing: hostile }) }, 'withHome', 'hostile candidates, listed');
  });

  it('CardDAV: no address book → not_found{addressbook_missing}, nothing cached', async () => {
    const listing = ms('<d:response><d:href>/123456789/carddavhome/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>');
    await expectRefused('carddav', { dav: () => icloudFixtures('carddav', { listing }) }, 'not_found:addressbook_missing', 'no address book');
  });
});

describe('discovery against hostile servers (nothing is cached): the live side refuses where the reference refuses, and sends nothing the reference would not', () => {
  const INVALID = 'upstream_unavailable:discovery_invalid';
  const MISSING = 'upstream_unavailable:principal_missing';
  type Over = Partial<Record<'root' | 'principal' | 'listing', string>>;
  /** discovery.test.ts's table (CalDAV), with its CardDAV counterpart of every case: [label, over, want] per service. */
  const table = (service: Service): readonly (readonly [string, Over, string])[] => {
    const own = HOST[service];
    const other = HOST[OTHER[service]];
    const seg = SEG[service];
    return [
      ['a foreign principal URL', { root: fixture('hostile-principal-foreign.xml') }, INVALID],
      ['a protocol-relative principal', { root: principalAt('//evil.tld/123/principal/') }, INVALID],
      ['a traversal principal', { root: principalAt('/123/../999/principal/') }, INVALID],
      ['an encoded-traversal principal', { root: principalAt('/123/%2e%2e/principal/') }, INVALID],
      [`a principal on the other service's host (${other})`, { root: principalAt(`https://p42-${other}.icloud.com/123456789/principal/`) }, INVALID],
      ['a principal with userinfo', { root: principalAt(`https://u:p@${own}.icloud.com/123456789/principal/`) }, INVALID],
      ['an http principal', { root: principalAt(`http://${own}.icloud.com/123456789/principal/`) }, INVALID],
      ['a missing principal', { root: ms('<d:response><d:href>/</d:href><d:propstat><d:prop><d:current-user-principal><d:unauthenticated/></d:current-user-principal></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>') }, MISSING],
      ['a 404 principal prop', { root: ms('<d:response><d:href>/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>/1/principal/</d:href></d:current-user-principal></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response>') }, MISSING],
      ['an empty multistatus', { root: ms('') }, MISSING],
      ['a DOCTYPE', { root: '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><d:multistatus xmlns:d="DAV:">&e;</d:multistatus>' }, 'upstream_unavailable:xml_rejected'],
      ['a non-multistatus', { root: '<html>login</html>' }, 'upstream_unavailable:xml_unexpected'],
      [`a home on the other service's host (${other})`,
        { principal: service === 'caldav' ? fixture('hostile-home-cross-service.xml') : homeAt(service, 'https://p42-caldav.icloud.com:443/123456789/carddavhome/') }, INVALID],
      ['a home on a foreign host', { principal: homeAt(service, `https://evil.tld/123/${seg}/`) }, INVALID],
      ['a home on port 8443', { principal: homeAt(service, `https://p42-${own}.icloud.com:8443/123456789/${seg}/`) }, INVALID],
      ['a home with a suffix trick', { principal: homeAt(service, `https://p42-${own}.icloud.com.evil.tld/123/${seg}/`) }, INVALID],
      ['a home without a trailing slash', { principal: homeAt(service, `https://p42-${own}.icloud.com/123456789/${seg}`) }, INVALID],
      ['a traversal home', { principal: homeAt(service, `/123456789/${seg}/../../x/`) }, INVALID],
      ['a 404 home', { principal: homeAt(service, `/123456789/${seg}/`, '404 Not Found') }, 'upstream_unavailable:home_missing'],
    ];
  };

  for (const service of SERVICES) {
    it.each(table(service))(`${service}: %s → %s`, async (label, over, want) => {
      await expectRefused(service, { dav: () => icloudFixtures(service, over) }, want, `${service} ${label}`);
    });
  }

  it('the table has all nineteen CalDAV cases and a CardDAV counterpart of each', () => {
    expect(table('caldav')).toHaveLength(19);
    expect(table('carddav')).toHaveLength(19);
  });

  it.each(SERVICES)('%s: a root redirected to the other service\'s host cannot yield a home (the relative principal would resolve to the wrong service)', async (service) => {
    const seed: Seed = {
      dav: () => {
        const dav = icloudFixtures(service);
        dav.redirect({ host: `${HOST[service]}.icloud.com`, path: '/', to: `https://p42-${HOST[OTHER[service]]}.icloud.com/` });
        return dav;
      },
    };
    await expectRefused(service, seed, 'upstream_unavailable:redirect_rejected', `${service} root redirected to the other host`);
  });

  it.each(SERVICES)('%s: a redirect off iCloud during discovery is refused, and evil.tld is never contacted', async (service) => {
    const seed: Seed = {
      dav: () => {
        const dav = icloudFixtures(service);
        dav.redirect({ path: '/', to: 'https://evil.tld/' });
        return dav;
      },
    };
    const r = await compare(service, seed, 'discover', `${service} redirect off iCloud`);
    expect(r.want.result).toBe('upstream_unavailable:redirect_rejected');
    for (const s of [r.ref, r.live]) expect(s.dav.requests.some((q) => q.host === 'evil.tld')).toBe(false);
  });

  it.each(SERVICES)('%s: a 401 during discovery → upstream_auth_failed, the circuit noted the same way', async (service) => {
    const seed: Seed = { dav: () => { const dav = icloudFixtures(service); dav.authFailure = true; return dav; } };
    const r = await compare(service, seed, 'discover', `${service} 401`);
    expect(r.want.result).toBe('upstream_auth_failed');
    const noted = (s: Side): unknown[] => s.t.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args);
    expect(noted(r.live)).toEqual(noted(r.ref));
    expect(noted(r.ref).some((a) => (a as unknown[])[0] === 'icloud' && (a as unknown[])[1] === 'failed')).toBe(true);
  });
});

describe('cache validation and poisoning: a poisoned entry is never used, the server is asked instead (live = reference)', () => {
  const CARD_AS_CAL = { v: 1, ...CARD_HOME };
  const CAL_AS_CARD = { v: 1, ...CAL_HOME, collectionPath: '/123456789/calendars/home/' };

  it.each(SERVICES)('%s: a valid cached home is used without requests', async (service) => {
    const seed: Seed = { dav: () => withListing(service), cache: JSON.stringify({ v: 1, ...HOME_OF[service] }) };
    for (const kind of ['discover', 'withHome'] as const) {
      const r = await compare(service, seed, kind, `${service} valid cache [${kind}]`);
      expect(r.ref.dav.requests.length).toBe(kind === 'discover' ? 0 : 1);   // withHome: only the listing of the home
      expect(r.live.dav.requests.length).toBe(r.ref.dav.requests.length);
    }
  });

  it.each([
    ['a CardDAV home in the CalDAV slot', 'caldav', CARD_AS_CAL],
    ['a CalDAV home in the CardDAV slot', 'carddav', CAL_AS_CARD],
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
  ] as const)('%s → rediscovered from the server, the answer and the new cache value the reference\'s', async (label, service, value) => {
    const seed: Seed = { dav: () => icloudFixtures(service), cache: typeof value === 'string' ? value : JSON.stringify(value) };
    const r = await compare(service, seed, 'discover', label);
    expect(r.want.result).toBe('ok');
    expect(r.ref.dav.requests.length).toBeGreaterThan(0);
    expect(r.live.dav.requests.length).toBe(r.ref.dav.requests.length);
    // The poisoned value is replaced by the server's home, never kept.
    const put = putsOf(r.live)[0]!;
    expect(JSON.parse(put[1] as string)).toEqual({ v: 1, ...HOME_OF[service] });
  });

  it.each(SERVICES)('%s: the poisoned entries above also never reach a request through withHome (the listing goes to the rediscovered home)', async (service) => {
    const value = service === 'caldav' ? { v: 1, ...CAL_HOME, origin: 'https://evil.tld' } : { v: 1, ...CARD_HOME, collectionPath: '/999/carddavhome/card/' };
    const seed: Seed = { dav: () => icloudFixtures(service), cache: JSON.stringify(value) };
    const r = await compare(service, seed, 'withHome', `${service} poisoned, listed`);
    for (const s of [r.ref, r.live]) expect(s.dav.requests.some((q) => q.host === 'evil.tld' || q.path.startsWith('/999/'))).toBe(false);
  });

  it.each(SERVICES)('%s: a cache read failure costs only a rediscovery; a cache write failure still returns the home', async (service) => {
    const seed: Seed = { dav: () => icloudFixtures(service), fail: [['cacheGet', 1], ['cachePut', 1]] };
    const r = await compare(service, seed, 'discover', `${service} cache failures`);
    expect(r.want.result).toBe('ok');
  });

  it.each(SERVICES)('%s: the cache expires after 24 h (written for 86 400 s; asked again only after that)', async (service) => {
    let now = Date.UTC(2026, 10, 11);
    for (const make of [referenceSide, liveSide]) {
      const s = await make(service, { dav: () => icloudFixtures(service), now: () => now });
      const per = service === 'caldav' ? 2 : 3;
      await s.run('discover');
      now += 86_400_000 - 1;
      await s.run('discover');
      expect(s.dav.requests, `${make.name}: just before expiry`).toHaveLength(per);
      now += 2;
      await s.run('discover');
      expect(s.dav.requests, `${make.name}: after expiry`).toHaveLength(per * 2);
      now = Date.UTC(2026, 10, 11);
    }
  });
});

describe('withHome: a cached home the server or the checker refuses is dropped and discovered once (live = reference, but for D-FIX-HOME)', () => {
  const served = (service: Service) => (): FakeDav => withListing(service);
  const cachedOf = (service: Service, home: DavHome): string => JSON.stringify({ v: 1, ...home });

  it.each(SERVICES)('%s: a cached home whose listing is a 404 is invalidated and rediscovered exactly once, the listing then served', async (service) => {
    const stale: DavHome = service === 'caldav'
      ? { ...CAL_HOME, origin: 'https://p7-caldav.icloud.com', homePath: '/999/calendars/' }
      : { ...CARD_HOME, origin: 'https://p7-contacts.icloud.com', homePath: '/999/carddavhome/', collectionPath: '/999/carddavhome/card/' };
    const r = await compare(service, { dav: served(service), cache: cachedOf(service, stale) }, 'withHome', `${service} stale home`);
    expect(r.want.result).toBe('ok');
    expect(deletesOf(r.ref)).toBe(1);
    expect(deletesOf(r.live)).toBe(1);
    // The stale listing, then discovery, then the listing of the fresh home: the same requests on both sides.
    expect(r.live.sent).toEqual(r.ref.sent);
    expect(r.ref.dav.requests.filter((q) => q.path.startsWith('/999/'))).toHaveLength(1);
  });

  it.each(SERVICES)('%s: D-FIX-HOME: a cached home of another path shape (the route checker refuses it) is dropped and discovered once; the reference had asked the server and got a 404', async (service) => {
    // `/123456789/old…/` is a valid path, but no route of the declaration accepts a listing there (the checker's paths are
    // /<digits>/calendars/ and /<digits>/carddavhome/<name>/). The reference sent the listing and the server said 404; the
    // live side's checker refuses it before it is sent (internal{route_refused}), and the home is rediscovered all the same.
    const stale: DavHome = service === 'caldav'
      ? { ...CAL_HOME, homePath: '/123456789/oldcalendars/' }
      : { ...CARD_HOME, homePath: '/123456789/oldhome/', collectionPath: '/123456789/oldhome/card/' };
    const stalePath = service === 'caldav' ? '/123456789/oldcalendars/' : '/123456789/oldhome/card/';
    const r = await compare(service, { dav: served(service), cache: cachedOf(service, stale) }, 'withHome', `${service} D-FIX-HOME`,
      { without: (line) => line.includes(stalePath) });
    expect(r.want.result).toBe('ok');
    expect(r.ref.sent.filter((l) => l.includes(stalePath))).toHaveLength(1);   // the reference asked the server
    expect(r.live.sent.filter((l) => l.includes(stalePath))).toHaveLength(0);  // the live checker did not let it out
    expect(deletesOf(r.ref)).toBe(1);
    expect(deletesOf(r.live)).toBe(1);
    expect(putsOf(r.live).map((p) => JSON.parse(p[1] as string))).toEqual([{ v: 1, ...HOME_OF[service] }]);
  });

  it.each(SERVICES)('%s: a second not_found after rediscovery propagates (one retry, no more)', async (service) => {
    // The world serves no listing: the cached home's 404 is invalidated and rediscovered, and the fresh home's 404 is final.
    const r = await compare(service, { dav: () => icloudFixtures(service), cache: cachedOf(service, HOME_OF[service]) }, 'withHome', `${service} second not_found`);
    expect(r.want.result).toBe('not_found');
    expect(deletesOf(r.live)).toBe(1);
    const listing = service === 'caldav' ? '/123456789/calendars/' : '/123456789/carddavhome/card/';
    expect(r.live.dav.requests.filter((q) => q.path === listing)).toHaveLength(2);
  });

  it.each(SERVICES)('%s: a freshly discovered home is never retried', async (service) => {
    const r = await compare(service, { dav: () => icloudFixtures(service) }, 'withHome', `${service} fresh home 404`);
    expect(r.want.result).toBe('not_found');
    expect(deletesOf(r.ref)).toBe(0);
    expect(deletesOf(r.live)).toBe(0);
  });

  it.each(SERVICES)('%s: an authentication failure from a cached home is not retried and the cache entry is kept', async (service) => {
    const seed: Seed = { dav: () => { const dav = served(service)(); dav.authFailure = true; return dav; }, cache: cachedOf(service, HOME_OF[service]) };
    const r = await compare(service, seed, 'withHome', `${service} cached home 401`);
    expect(r.want.result).toBe('upstream_auth_failed');
    expect(deletesOf(r.ref)).toBe(0);
    expect(deletesOf(r.live)).toBe(0);
    expect(r.live.t.state.cache.has(KEY[service])).toBe(true);
  });
});
