// DAV home discovery over ports, for connectors (GATEWAY-CONTRACTS C§23.1, C§23.11). CONNECTOR-SAFE protocol code: it
// value-imports only core base modules and other connector-safe protocol modules, holds no module state beyond frozen
// constants, and performs no I/O itself: a connector supplies a DavPort over its handles (h.http for the PROPFINDs,
// h.cache for the cache). It replaced the old discovery module (src/protocols/dav/discovery.ts, deleted in D6c) for both
// services, the CardDAV address-book step included, with the same requests, the same cache key, TTL and value bytes, the
// same validation and the same errors; it is compared with the frozen copy of that module (test/oracle/dav-discovery-head.ts)
// over the same worlds. Imports: core base modules (BASE_CORE in test/security/scan-lib.ts) and the protocol modules beside it
// only; never src/core/ids, and nothing outside that base.
import { BridgeError } from '../../core/errors';
import type { Logger } from '../../core/log';
import { isValidPath, splitAbsoluteHref } from './href';
import { hasResourceType, parseMultistatusDetailed, propHref, propOk, type DavResponse } from './multistatus';
import { el, NS, renderXml } from './xml';

/**
 * A discovered DAV home (the type lives here; the old src/protocols/dav/discovery.ts, deleted in D6c, declared the same
 * shape, and so does its frozen copy test/oracle/dav-discovery-head.ts).
 */
export interface DavHome { origin: string; principalPath: string; homePath: string; collectionPath: string | null }

const D = (local: string): string => `{${NS.DAV}}${local}`;
const bad = (reason: string): BridgeError => new BridgeError('upstream_unavailable', { reason });

// The discovery request bodies, byte for byte the old discovery.ts DISCOVERY_BODIES (kept private: this module's exports are
// fixed).
const PRINCIPAL_BODY: string = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'current-user-principal')])]), { d: NS.DAV });
const CALENDAR_HOME_BODY: string = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.CALDAV, 'calendar-home-set')])]), { d: NS.DAV, c: NS.CALDAV });
const ADDRESSBOOK_HOME_BODY: string = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.CARDDAV, 'addressbook-home-set')])]), { d: NS.DAV, card: NS.CARDDAV });
const HOME_LISTING_BODY: string = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'resourcetype'), el(NS.DAV, 'displayname')])]), { d: NS.DAV });

/**
 * What a connector supplies, over its handles.
 *
 * The skipped-entries rule. Whoever parses a response reports the skipped count itself: the connector's implementation of
 * `propfind` below parses with multistatusCounted and, immediately after parsing, synchronously and only when the count
 * is at least 1, calls `h.log.event('skip_malformed', { route, count })` (once per accepted response, before it returns
 * the responses, so before discovery can throw on what they hold). The core renders that event exactly as the old line
 * (`warn`, event `upstream`, `reason: 'href_skipped'`, `count`, keys in that order, nothing else, no call id, connector or
 * route), and it does not count toward the per-call cap on log events. The discovery functions of this module never
 * report a skipped count themselves (the returned `skipped` only repeats what the implementation has reported).
 *
 * The cache methods swallow EVERY failure, including the error a handle's cache raises for a state without the method
 * (a failure only costs a rediscovery).
 */
export interface DavPort {
  /**
   * One PROPFIND on a declared route (`principal`, `home-set`, `home-list`, `well-known`): `host` one of the endpoint's declared hosts,
   * or null for its entry host; `path` the raw path; the response's multistatus parsed with multistatusCounted (and its
   * skipped count reported, as above), and the absolute URL of the response returned after any redirects (relative hrefs
   * are resolved against it). Errors are the transport's, unchanged.
   */
  propfind(route: string, host: string | null, path: string, depth: 0 | 1, body: string):
    Promise<{ readonly responses: readonly DavResponse[]; readonly finalUrl: string; readonly skipped: number }>;
  /** h.cache.get of the service's home key (davHomeCacheKey); every failure answers null (it only costs a rediscovery). */
  cacheGet(): Promise<string | null>;
  /** h.cache.put of the home key with ttl DAV_HOME_TTL_SEC; every failure is swallowed. */
  cachePut(value: string): Promise<void>;
  /** h.cache.delete of the home key; every failure is swallowed. */
  cacheDelete(): Promise<void>;
}

/** What distinguishes one DAV service and server: the service, the discovery entry URL (`https://host/path`) and the
 *  rule a discovered principal's or home's origin (`https://host`) must pass. */
export interface DavPreset {
  readonly service: 'caldav' | 'carddav';
  readonly rootUrl: string;
  readonly originOk: (origin: string) => boolean;
  /**
   * S5a: `/.well-known/caldav` or `/.well-known/carddav` on the root's host, asked for the principal BEFORE the root URL
   * (RFC 6764; its redirects are followed on the account's own hosts only). Set for a generic server typed as a host
   * alone; any failure but a refused password then falls back to `rootUrl`. Absent: the root URL only, as before.
   */
  readonly wellKnownPath?: string;
  /** S5a: a calendar whose {DAV:}owner is not the account's own principal counts as shared (generic servers). */
  readonly ownerMarksShared?: boolean;
}

/** The discovery cache's lifetime, seconds (the old discovery.ts CACHE_TTL_SEC: 24 h). */
export const DAV_HOME_TTL_SEC = 86_400;

/** The cache key of a service's discovered home as a connector passes it to h.cache: `dav:caldav` or `dav:carddav`
 *  (discovery.ts CACHE_KEY). The handles map it to today's bare key for the `icloud` account (LEGACY_CACHE_KEYS) and
 *  namespace it for every other binding. */
export function davHomeCacheKey(service: 'caldav' | 'carddav'): 'dav:caldav' | 'dav:carddav' {
  if (service === 'caldav') return 'dav:caldav';
  if (service === 'carddav') return 'dav:carddav';
  throw new BridgeError('internal');
}

/** Today's iCloud origin rule of discovery (discovery.ts originOk): `https://` and a host matching
 *  ^(p\d{1,3}-)?caldav\.icloud\.com$ (caldav) or ^(p\d{1,3}-)?contacts\.icloud\.com$ (carddav); no port. */
export function isIcloudDavOrigin(service: 'caldav' | 'carddav', origin: string): boolean {
  // https://host only: a non-default port is never accepted (the egress pin allows 443 only).
  if (typeof origin !== 'string' || !origin.startsWith('https://')) return false;
  const host = origin.slice('https://'.length);
  if (service === 'caldav') return /^(p\d{1,3}-)?caldav\.icloud\.com$/.test(host);
  if (service === 'carddav') return /^(p\d{1,3}-)?contacts\.icloud\.com$/.test(host);
  return false;
}

/**
 * The cached home, or null (discovery.ts parseCached, with preset.originOk for the origin rule): a JSON object with v 1, an
 * origin the preset admits, a valid principal path, a valid home path ending in '/', and a collection path that is null
 * or a valid path strictly inside the home ending in '/' (CardDAV: never null). Anything else, unparseable JSON included,
 * is null. Never throws.
 */
export function parseCachedHome(raw: string | null, preset: DavPreset): DavHome | null {
  if (raw === null) return null;
  try {
    const v = JSON.parse(raw) as Record<string, unknown>;
    if (v === null || typeof v !== 'object' || v.v !== 1) return null;
    const { origin, principalPath, homePath, collectionPath } = v;
    if (typeof origin !== 'string' || !preset.originOk(origin)) return null;
    if (typeof principalPath !== 'string' || !isValidPath(principalPath)) return null;
    if (typeof homePath !== 'string' || !isValidPath(homePath) || !homePath.endsWith('/')) return null;
    if (collectionPath !== null && (typeof collectionPath !== 'string' || !isValidPath(collectionPath)
      || !collectionPath.startsWith(homePath) || collectionPath === homePath || !collectionPath.endsWith('/'))) return null;
    if (preset.service === 'carddav' && collectionPath === null) return null;
    return { origin, principalPath, homePath, collectionPath: collectionPath as string | null };
  } catch {
    return null;
  }
}

/** The cache value of a home, byte for byte today's: JSON.stringify({ v: 1, ...home }), so the keys are written in the
 *  order v, origin, principalPath, homePath, collectionPath. */
export function homeCacheValue(home: DavHome): string {
  return JSON.stringify({ v: 1, ...home });
}

/** The host of an origin (`https://host` → `host`), as a DavPort request names it. */
function hostOf(origin: string): string {
  return origin.slice('https://'.length);
}

/** Resolves a server href against the URL it came from; returns origin + raw path, never decoding (discovery.ts locate,
 *  with preset.originOk for the origin rule). */
function locate(href: string, base: string, preset: DavPreset): { origin: string; path: string } {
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
  if (!isValidPath(path) || !preset.originOk(origin)) throw bad('discovery_invalid');
  return { origin, path };
}

function firstPropHref(responses: readonly DavResponse[], clarkName: string): string | null {
  for (const r of responses) {
    const h = propHref(propOk(r, clarkName));
    if (h !== null) return h;
  }
  return null;
}

/** One current-user-principal PROPFIND (Depth 0) and the principal it names, resolved against the answer's final URL. */
async function principalAt(port: DavPort, preset: DavPreset, route: string, host: string, path: string): Promise<{ origin: string; path: string }> {
  const res = await port.propfind(route, host, path, 0, PRINCIPAL_BODY);
  const href = firstPropHref(res.responses, D('current-user-principal'));
  if (href === null) throw bad('principal_missing');
  return locate(href, res.finalUrl, preset);
}

/**
 * The principal. Without `wellKnownPath`: the root URL, as before. With it (S5a): `/.well-known/…` first; when that fails
 * for any reason but a refused password (or an open breaker, or an account that is switched off), the root URL. When both
 * fail and the first was a redirect to a host the account does not list, that is the error: it says what to add.
 */
async function findPrincipal(port: DavPort, preset: DavPreset, host: string, rootPath: string): Promise<{ origin: string; path: string }> {
  if (preset.wellKnownPath === undefined) return principalAt(port, preset, 'principal', host, rootPath);
  try {
    return await principalAt(port, preset, 'well-known', host, preset.wellKnownPath);
  } catch (first) {
    if (first instanceof BridgeError && (first.code === 'upstream_auth_failed' || first.code === 'circuit_open' || first.code === 'disabled')) throw first;
    try {
      return await principalAt(port, preset, 'principal', host, rootPath);
    } catch (e) {
      // Each throw is of an error caught around it, never of a chosen value: the closed error scan reads these.
      if (first instanceof BridgeError && first.detail.reason === 'redirect_rejected') throw first;
      throw e;
    }
  }
}

/** One address book of a home: its path and its display name (else its last path segment), at most 200 characters. */
export interface DavAddressBook { readonly path: string; readonly name: string }

/**
 * The address books of a CardDAV home: the Depth-1 `home-list` PROPFIND, and every collection typed addressbook whose href
 * the preset admits and that lies strictly inside the home, in server order.
 */
export async function addressBooksVia(port: DavPort, preset: DavPreset, home: { readonly origin: string; readonly homePath: string }):
  Promise<readonly DavAddressBook[]> {
  const listing = await port.propfind('home-list', hostOf(home.origin), home.homePath, 1, HOME_LISTING_BODY);
  const out: DavAddressBook[] = [];
  for (const r of listing.responses) {
    if (!hasResourceType(r, `{${NS.CARDDAV}}addressbook`)) continue;
    let loc: { origin: string; path: string };
    try {
      loc = locate(r.href, home.origin + home.homePath, preset);
    } catch {
      continue;
    }
    if (loc.origin !== home.origin || !loc.path.endsWith('/') || !loc.path.startsWith(home.homePath) || loc.path === home.homePath) continue;
    const display = propOk(r, D('displayname'))?.text.trim() ?? '';
    const segment = loc.path.slice(0, -1).split('/').pop() ?? '';
    out.push({ path: loc.path, name: (display.length > 0 ? display : segment).slice(0, 200) });
  }
  return out;
}

/** discovery.ts discoverFresh over the port: the same requests, bodies, depths, validation and errors. */
async function discoverFresh(port: DavPort, preset: DavPreset): Promise<DavHome> {
  const service = preset.service;
  // The entry URL must be what the old client accepted as a request URL (an https URL without a port, a valid path); a
  // preset that breaks this is a wiring mistake, refused before any request as the old client refused it.
  const entry = splitAbsoluteHref(preset.rootUrl);
  if (entry === null || !isValidPath(entry.path) || entry.origin.includes(':', 6)) throw new BridgeError('internal');

  // 1. current-user-principal: on /.well-known first when the preset names it (S5a), else on the service root.
  const principal = await findPrincipal(port, preset, hostOf(entry.origin), entry.path);

  // 2. The home set on the principal.
  const homeProp = service === 'caldav' ? `{${NS.CALDAV}}calendar-home-set` : `{${NS.CARDDAV}}addressbook-home-set`;
  const homeBody = service === 'caldav' ? CALENDAR_HOME_BODY : ADDRESSBOOK_HOME_BODY;
  const p = await port.propfind('home-set', hostOf(principal.origin), principal.path, 0, homeBody);
  const homeHref = firstPropHref(p.responses, homeProp);
  if (homeHref === null) throw bad('home_missing');
  const home = locate(homeHref, p.finalUrl, preset);
  if (!home.path.endsWith('/')) throw bad('discovery_invalid');

  // 3. CardDAV: the address book collection inside the home.
  let collectionPath: string | null = null;
  if (service === 'carddav') {
    const candidates = (await addressBooksVia(port, preset, { origin: home.origin, homePath: home.path })).map((b) => b.path);
    collectionPath = candidates.find((x) => x.endsWith('/card/')) ?? candidates[0] ?? null;
    if (collectionPath === null) throw new BridgeError('not_found', { reason: 'addressbook_missing' });
  }
  return { origin: home.origin, principalPath: principal.path, homePath: home.path, collectionPath };
}

/**
 * The service's home (discovery.ts discoverHome over the port): the cache read (every failure counts as no entry); a valid
 * cached home is returned with no request; otherwise fresh discovery and then the cache write (every failure swallowed). Fresh discovery: current-user-principal
 * on the root URL (`principal`, Depth 0), the principal href resolved against the response's final URL
 * (upstream_unavailable{principal_missing} when absent, {discovery_invalid} when invalid or not admitted by originOk);
 * the calendar-home-set or addressbook-home-set on the principal (`home-set`, Depth 0; {home_missing}, {discovery_invalid},
 * a home path ending in '/'); CardDAV only: the Depth-1 listing of the home (`home-list`), the address book the first
 * candidate ending in '/card/' or else the first candidate (not_found{addressbook_missing} when none).
 */
export async function discoverHomeVia(port: DavPort, preset: DavPreset): Promise<DavHome> {
  if (preset.service !== 'caldav' && preset.service !== 'carddav') throw new BridgeError('internal');
  let cachedRaw: string | null = null;
  try {
    cachedRaw = await port.cacheGet();
  } catch {
    cachedRaw = null;   // a cache failure only costs a rediscovery
  }
  const cached = parseCachedHome(cachedRaw, preset);
  if (cached !== null) return cached;
  const home = await discoverFresh(port, preset);
  try {
    await port.cachePut(homeCacheValue(home));
  } catch {
    // swallowed, as today
  }
  return home;
}

/**
 * discovery.ts withHome over the port: the cache read (was the home cached?), the home (discoverHomeVia, which reads the
 * cache again), then `fn`; a not_found from `fn` while the home came from the cache deletes the cache entry (every failure
 * swallowed), acquires the home AGAIN with discoverHomeVia (which reads the cache once more: when the delete failed it finds
 * the stale home and reuses it WITHOUT discovery, as the old code did) and runs `fn` once more. Answers the home `fn` last
 * ran with, and its value. Only for operations on the home or a collection (listings), never for a write to a single
 * resource.
 */
export async function withHomeVia<T>(port: DavPort, preset: DavPreset, fn: (h: DavHome) => Promise<T>):
  Promise<{ readonly home: DavHome; readonly value: T }> {
  let fromCache = false;
  try {
    fromCache = parseCachedHome(await port.cacheGet(), preset) !== null;
  } catch {
    fromCache = false;
  }
  const home = await discoverHomeVia(port, preset);
  try {
    return { home, value: await fn(home) };
  } catch (e) {
    // D6b D-FIX-HOME: a cached home the SERVER refused (not_found, as before) or the CORE's route checker refused
    // (internal{route_refused}: a cached home of another shape, which the old code reached as a server 404) is dropped and
    // the home discovered once more. Before D6b only not_found did, so a cached home of another shape failed every call that
    // read it until the 24 h entry expired. A fresh home that is refused again is not retried (one rediscovery per call).
    const refused = e instanceof BridgeError && (e.code === 'not_found' || (e.code === 'internal' && e.detail.reason === 'route_refused'));
    if (!fromCache || !refused) throw e;
    try {
      await port.cacheDelete();
    } catch {
      // swallowed, as today
    }
    const again = await discoverHomeVia(port, preset);
    return { home: again, value: await fn(again) };
  }
}

/**
 * A multistatus body parsed with the unchanged parseMultistatusDetailed (src/protocols/dav/multistatus.ts) and a counting
 * logger local to the call: the responses, and how many hrefs the parser skipped (the count of its `href_skipped` line,
 * which the caller of this function, the one that parsed, reports as one `skip_malformed` event `{ route, count }` instead
 * of writing a log line: see DavPort). This function logs nothing and reports nothing itself. Parse errors are thrown
 * unchanged (upstream_unavailable{xml_unexpected} and every reason parseXml raises).
 */
export function multistatusCounted(body: string): { readonly responses: readonly DavResponse[]; readonly skipped: number } {
  let skipped = 0;
  const counting: Logger = {
    info: () => undefined,
    warn: (e, f) => {
      if (e === 'upstream' && f !== undefined && f.reason === 'href_skipped' && typeof f.count === 'number') skipped += f.count;
    },
    error: () => undefined,
  };
  const parsed = parseMultistatusDetailed(body, counting);
  return { responses: parsed.responses, skipped };
}
