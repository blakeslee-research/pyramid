// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/protocols/dav/discovery.ts as it was at commit e06082c (D4c-mail-4; blob
// 688158eb0d81c482e6520bcb69b29e03a539041d), the DAV discovery of the old calendar service. The CalDAV connectors
// re-implement it over ports (src/protocols/dav/connector-io.ts); contacts still uses the tree's file. Only the relative
// import specifiers differ from that file: they resolve from test/oracle/, and the DAV client is imported as its frozen copy
// beside it instead of the tree's; every other byte below the end marker is the original.
// test/unit/oracle/calendar-heads.test.ts pins it: it strips this header, undoes the specifier change, and compares the
// result with the sha256 of `git show e06082c:src/protocols/dav/discovery.ts`; any edit to the body fails it.
//
// What it is for: the discovery of the frozen calendar service (test/oracle/calendar-service-head.ts), and the reference
// the port-based discovery is compared with for both services, so a later edit of the tree's discovery cannot move it. It
// is test code: nothing under src/ may import it.
//
// When it goes: together with test/oracle/calendar-service-head.ts.
// ===== end of the oracle header; below: src/protocols/dav/discovery.ts at e06082c, byte for byte except relative import specifiers =====
// Principal and home-set discovery with a 24 h cache in the Durable Object (DESIGN §6.11, §9.4).
// No Workers-runtime module imports. Every server-supplied href is validated with dav/href.ts; the home origin must be
// an iCloud host of the right service (the egress pin re-checks every request anyway).
import type { DavService } from '../../src/core/egress';
import { BridgeError } from '../../src/core/errors';
import type { BridgeStateApi, CacheKey } from '../../src/core/state';
import type { DavClient } from './dav-client-head';
import { isValidPath, splitAbsoluteHref } from '../../src/protocols/dav/href';
import { hasResourceType, propHref, propOk, type DavResponse } from '../../src/protocols/dav/multistatus';
import { el, NS, renderXml } from '../../src/protocols/dav/xml';

export interface DavHome { origin: string; principalPath: string; homePath: string; collectionPath: string | null }

const CACHE_TTL_SEC = 86_400;
const CACHE_KEY: Readonly<Record<DavService, CacheKey>> = { caldav: 'dav:caldav', carddav: 'dav:carddav' };
const ROOT_URL: Readonly<Record<DavService, string>> = { caldav: 'https://caldav.icloud.com/', carddav: 'https://contacts.icloud.com/' };
const SERVICE_HOST_RE: Readonly<Record<DavService, RegExp>> = {
  caldav: /^(p\d{1,3}-)?caldav\.icloud\.com$/,
  carddav: /^(p\d{1,3}-)?contacts\.icloud\.com$/,
};

const D = (local: string): string => `{${NS.DAV}}${local}`;
const bad = (reason: string): BridgeError => new BridgeError('upstream_unavailable', { reason });

/** §9.4 discovery request bodies (exported for tests and fixtures). */
export const DISCOVERY_BODIES: Readonly<{ principal: string; calendarHome: string; addressbookHome: string; homeListing: string }> = Object.freeze({
  principal: renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'current-user-principal')])]), { d: NS.DAV }),
  calendarHome: renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.CALDAV, 'calendar-home-set')])]), { d: NS.DAV, c: NS.CALDAV }),
  addressbookHome: renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.CARDDAV, 'addressbook-home-set')])]), { d: NS.DAV, card: NS.CARDDAV }),
  homeListing: renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'resourcetype'), el(NS.DAV, 'displayname')])]), { d: NS.DAV }),
});

function originOk(origin: string, service: DavService): boolean {
  // https://host only: a non-default port is never accepted (the egress pin allows 443 only).
  if (!origin.startsWith('https://')) return false;
  const host = origin.slice('https://'.length);
  return SERVICE_HOST_RE[service].test(host);
}

/** Resolves a server href against the URL it came from; returns origin + raw path, never decoding. */
function locate(href: string, base: string, service: DavService): { origin: string; path: string } {
  let origin: string;
  let path: string;
  if (href.startsWith('/')) {
    const b = splitAbsoluteHref(base);
    if (b === null) throw bad('discovery_invalid');
    origin = b.origin;
    path = href;
  } else {
    const a = splitAbsoluteHref(href);
    if (a === null) throw bad('discovery_invalid');
    origin = a.origin;
    path = a.path;
  }
  if (!isValidPath(path) || !originOk(origin, service)) throw bad('discovery_invalid');
  return { origin, path };
}

function firstPropHref(responses: DavResponse[], clarkName: string): string | null {
  for (const r of responses) {
    const h = propHref(propOk(r, clarkName));
    if (h !== null) return h;
  }
  return null;
}

function parseCached(raw: string | null, service: DavService): DavHome | null {
  if (raw === null) return null;
  try {
    const v = JSON.parse(raw) as Record<string, unknown>;
    if (v === null || typeof v !== 'object' || v.v !== 1) return null;
    const { origin, principalPath, homePath, collectionPath } = v;
    if (typeof origin !== 'string' || !originOk(origin, service)) return null;
    if (typeof principalPath !== 'string' || !isValidPath(principalPath)) return null;
    if (typeof homePath !== 'string' || !isValidPath(homePath) || !homePath.endsWith('/')) return null;
    if (collectionPath !== null && (typeof collectionPath !== 'string' || !isValidPath(collectionPath)
      || !collectionPath.startsWith(homePath) || collectionPath === homePath || !collectionPath.endsWith('/'))) return null;
    if (service === 'carddav' && collectionPath === null) return null;
    return { origin, principalPath, homePath, collectionPath: collectionPath as string | null };
  } catch {
    return null;
  }
}

async function discoverFresh(c: DavClient, service: DavService): Promise<DavHome> {
  // 1. current-user-principal on the service root.
  const root = await c.propfindDetailed(ROOT_URL[service], 0, DISCOVERY_BODIES.principal);
  const principalHref = firstPropHref(root.responses, D('current-user-principal'));
  if (principalHref === null) throw bad('principal_missing');
  const principal = locate(principalHref, root.finalUrl, service);

  // 2. The home set on the principal.
  const homeProp = service === 'caldav' ? `{${NS.CALDAV}}calendar-home-set` : `{${NS.CARDDAV}}addressbook-home-set`;
  const homeBody = service === 'caldav' ? DISCOVERY_BODIES.calendarHome : DISCOVERY_BODIES.addressbookHome;
  const p = await c.propfindDetailed(principal.origin + principal.path, 0, homeBody);
  const homeHref = firstPropHref(p.responses, homeProp);
  if (homeHref === null) throw bad('home_missing');
  const home = locate(homeHref, p.finalUrl, service);
  if (!home.path.endsWith('/')) throw bad('discovery_invalid');

  // 3. CardDAV: the address book collection inside the home.
  let collectionPath: string | null = null;
  if (service === 'carddav') {
    const listing = await c.propfind(home.origin + home.path, 1, DISCOVERY_BODIES.homeListing);
    const candidates: string[] = [];
    for (const r of listing) {
      if (!hasResourceType(r, `{${NS.CARDDAV}}addressbook`)) continue;
      let loc: { origin: string; path: string };
      try {
        loc = locate(r.href, home.origin + home.path, service);
      } catch {
        continue;
      }
      if (loc.origin !== home.origin || !loc.path.endsWith('/') || !loc.path.startsWith(home.path) || loc.path === home.path) continue;
      candidates.push(loc.path);
    }
    collectionPath = candidates.find((x) => x.endsWith('/card/')) ?? candidates[0] ?? null;
    if (collectionPath === null) throw new BridgeError('not_found', { reason: 'addressbook_missing' });
  }
  return { origin: home.origin, principalPath: principal.path, homePath: home.path, collectionPath };
}

/** The service's home, from the DO cache (24 h) or discovered afresh. `c.service` must equal `service`. */
export async function discoverHome(c: DavClient, service: DavService, state: BridgeStateApi): Promise<DavHome> {
  if (c.service !== service) throw new BridgeError('internal');
  const key = CACHE_KEY[service];
  let cachedRaw: string | null = null;
  try {
    cachedRaw = await state.cacheGet(key);
  } catch {
    cachedRaw = null;   // a cache failure only costs a rediscovery
  }
  const cached = parseCached(cachedRaw, service);
  if (cached !== null) return cached;
  const home = await discoverFresh(c, service);
  await state.cachePut(key, JSON.stringify({ v: 1, ...home }), CACHE_TTL_SEC).catch(() => undefined);
  return home;
}

export async function invalidateHome(service: DavService, state: BridgeStateApi): Promise<void> {
  await state.cacheDelete(CACHE_KEY[service]);
}

/**
 * Runs `fn` with the home; if `fn` fails with not_found (a 404, or a 403 on a read) and the home came from the
 * cache, invalidates it, rediscovers once and runs `fn` again (§6.11 "A cached home returning 403/404").
 * Use this only for operations on the home or a collection (listings), never for a write to a single resource.
 */
export async function withHome<T>(c: DavClient, service: DavService, state: BridgeStateApi, fn: (home: DavHome) => Promise<T>): Promise<T> {
  let fromCache = false;
  try {
    fromCache = parseCached(await state.cacheGet(CACHE_KEY[service]), service) !== null;
  } catch {
    fromCache = false;
  }
  const home = await discoverHome(c, service, state);
  try {
    return await fn(home);
  } catch (e) {
    if (!fromCache || !(e instanceof BridgeError) || e.code !== 'not_found') throw e;
    await invalidateHome(service, state).catch(() => undefined);
    return fn(await discoverHome(c, service, state));
  }
}
