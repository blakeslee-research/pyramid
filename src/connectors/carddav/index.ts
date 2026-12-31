// The generic CardDAV connector (GATEWAY-CONTRACTS C§24; the contacts connector interface of
// src/categories/contacts/dto.ts). The `icloud-contacts` preset (src/connectors/icloud-contacts/index.ts) runs this same
// code over its own declaration and its own discovery preset.
//
// WHAT IT IS. The DAV protocol work of the old contacts code (src/contacts/carddav.ts, src/contacts/card-index.ts and
// src/contacts/service.ts at commit 60195b3; the first is since deleted and all survive as the frozen copies
// test/oracle/contacts-carddav-head.ts, contacts-card-index-head.ts and contacts-service-head.ts): the home acquisition
// (discovery over ports, src/protocols/dav/connector-io.ts, with today's cache key, value and TTL), the address-book
// listing, the multiget REPORT, the snapshot GET, and the create, overwrite and delete of one card, each through h.http on
// its declared route and h.cache, with the old requests, order and error mappings.
//
// HOME ACQUISITION IS NOT MEMOISED (it differs from the CalDAV connector). The old code acquired the home at each call
// site and then passed that home to the requests that followed: `book()` is the old `CardDav.home()` (one cache read,
// discovery on a miss), `listCards()` is the old `withHome` (the cache read, the home, the listing, and on a not_found
// from a CACHED home the entry's deletion and one more acquisition), and every other method is a request that used the home
// its caller already held: it uses the home the LAST `book()` or `listCards()` of this instance acquired and reads the cache
// only when this instance has acquired none yet. So `book()` and `listCards()` read the cache on every call; the others
// never do after one of those two has run (the old call order, request for request and state call for state call).
//
// THE RULES IT MUST KEEP (stated in full in src/categories/contacts/dto.ts and src/protocols/dav/connector-io.ts):
//  - Skipped entries. The DavPort implementation that parses each PROPFIND (discovery included), and the code that parses
//    the REPORT or a lookup, reports the parser's skipped count once, synchronously, right after parsing and only when it is
//    at least 1: `h.log.event('skip_malformed', { route, count })`. The listing then reports the hrefs its own filter
//    skipped (foreign, invalid or repeated) once per response, only when there are any: `h.log.event('card_href_skipped',
//    { count })`, after the parser's event. A failed etag lookup after a write is `h.log.event('etag_lookup_failed')`.
//  - Cache. The port's three cache methods swallow every failure, a missing-state-method error included.
//  - Text and tags. A response body's text is davText(body), a tag read from a header is etagFromHeader(headers.etag), and
//    an If-Match value is ifMatchValue(tag) after the refusal of an empty or `*` tag.
//  - Ids. A path argument the category could not decode arrives as '' and fails with its invalid_input after the home
//    acquisition.
//  - Requests. Every request names its declared route, the route's method, the HOST explicitly (the host of the origin the
//    old code built its URL from) and the raw PATH, so the URL the handle sends is the old `origin + path` byte for byte.
//    Headers are the old client's, lowercase: Depth and Content-Type on PROPFIND and REPORT, If-None-Match or If-Match
//    with Content-Type on PUT, If-Match on DELETE, none on GET. XML bodies go as strings; a card body goes as its UTF-8
//    bytes. URLs found inside a card are never requested: only the book and its .vcf resources are.
//  - Statuses. The DAV transport below the handle answers 2xx only and throws today's error for every other status, which
//    passes through this code untouched; a non-2xx response reaching it would be a broken transport (the bare internal
//    error).
//
// WHAT IT IS NOT. No policy, quota, gate, backup, batching, index, presentation or id encoding; no retry. Functions and
// object literals only: no class, no module state, no accessor, nothing scheduled (connector rules C14 to C17).
import { BridgeError, defineConnector } from '../../gateway/kit';
import type { ConnectorHandles, ConnectorImpl, ContactsCapability, HttpResponse } from '../../gateway/contract';
import type {
  CardBatchDto, CardBookListDto, CardCreatedDto, CardEtagDto, CardListingDto, ContactsConnector,
} from '../../categories/contacts/dto';
import { davText, etagFromHeader, ifMatchValue } from '../../protocols/dav/caldav';
import { ETAG_BODY, isCardListed, LISTING_BODY, multigetBody, VCARD_CONTENT_TYPE } from '../../protocols/dav/carddav';
import {
  addressBooksVia, DAV_HOME_TTL_SEC, davHomeCacheKey, discoverHomeVia, isIcloudDavOrigin, multistatusCounted, withHomeVia, type DavHome,
  type DavPort, type DavPreset,
} from '../../protocols/dav/connector-io';
import { isValidPath, pathFromHref, resolveResourcePath, splitAbsoluteHref } from '../../protocols/dav/href';
import { getetagOf, propOk, type DavResponse } from '../../protocols/dav/multistatus';
import { carddav } from './manifest';

const internal = (): BridgeError => new BridgeError('internal');
/** The Content-Type of every PROPFIND and REPORT body (the old DAV client's XML_CONTENT_TYPE). */
const XML_CONTENT_TYPE = 'application/xml; charset=utf-8';
/** The Clark name of CardDAV's address-data property. */
const ADDRESS_DATA = '{urn:ietf:params:xml:ns:carddav}address-data';

/** What distinguishes one CardDAV preset from another (the generic connector, iCloud). */
export interface CarddavConnectorPreset {
  /** What ConnectorImpl.capabilities answers: the preset declaration's baseCapabilities (no probe). */
  readonly baseCapabilities: readonly ContactsCapability[];
  /**
   * The discovery preset of one connector instance (service 'carddav'), from the binding's validated settings (h.settings):
   * the entry URL and the rule a discovered principal's or home's origin must pass. Null when the settings cannot form
   * one; the method that needed the home then fails with the bare internal error before any request.
   */
  readonly davPreset: (settings: unknown) => DavPreset | null;
}

/**
 * The CardDAV connector's code over a preset: `capabilities` answers the preset's base capabilities; `create(h)` returns a
 * ContactsConnector (home acquisition as described above, over a DavPort built on h.http and h.cache). No I/O in create.
 */
export function carddavImpl(preset: CarddavConnectorPreset): ConnectorImpl<ContactsConnector, ContactsCapability, unknown> {
  return {
    capabilities: async (): Promise<readonly ContactsCapability[]> => preset.baseCapabilities.slice(),
    create: (h: ConnectorHandles<unknown>): ContactsConnector => createCarddav(h, preset),
  };
}

/** The host of an origin (`https://host` → `host`): what a request names, so that the URL sent is the origin's. */
function hostOf(origin: string): string {
  return origin.slice('https://'.length);
}

/** The DAV transport below the handle answers 2xx only (every other status is its own error, thrown); anything else
 *  reaching a connector is a broken transport: the bare internal error. */
function ok(res: HttpResponse): HttpResponse {
  if (!(res.status >= 200 && res.status <= 299)) throw internal();
  return res;
}

/** A card body as UTF-8 bytes: the bytes the old transport put on the wire for the same text. */
function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** The old client's Depth header value (depthHeader): 0 or 1, anything else the bare internal error. */
function depthValue(depth: 0 | 1): string {
  if (depth === 0) return '0';
  if (depth === 1) return '1';
  throw internal();
}

/** The old client's If-Match rules, before any request: a tag of length 0 (untrimmed) or `*` (trimmed) is the bare
 *  internal error; the value sent is the strong form (ifMatchValue). */
function ifMatchOf(etag: string): string {
  if (typeof etag !== 'string' || etag.length === 0) throw internal();
  if (etag.trim() === '*') throw internal();
  return ifMatchValue(etag);
}

/** The old address-book collection URL's path: the home's collection, else not_found{addressbook_missing}. */
function collectionOf(at: DavHome): string {
  if (at.collectionPath === null) throw new BridgeError('not_found', { reason: 'addressbook_missing' });
  return at.collectionPath;
}

/** A server href → a validated contact path (a .vcf directly inside the address book), or null (skipped). */
function contactPath(at: DavHome, href: string): string | null {
  try {
    const path = pathFromHref(at, href);
    resolveResourcePath(at, path, 'contact');
    return path;
  } catch {
    return null;
  }
}

/** S5a: the address book the owner chose for this account (the binding's `book` setting), or null. */
function chosenBookOf(settings: unknown): string | null {
  if (typeof settings !== 'object' || settings === null) return null;
  const { book } = settings as { readonly book?: unknown };
  return typeof book === 'string' && book.length > 0 ? book : null;
}

/** S5a: the most address books a listing answers (the DTO's cap). */
const MAX_BOOKS = 100;

/** One connector instance over the handles of one binding in one tool call (no I/O here). */
function createCarddav(h: ConnectorHandles<unknown>, preset: CarddavConnectorPreset): ContactsConnector {
  const key = davHomeCacheKey('carddav');
  /** The instance's discovery preset, formed from the binding's settings when first needed. */
  let dav: DavPreset | null = null;
  /** The home the last book() or listCards() of this instance acquired: what the requests after them use. */
  let held: DavHome | null = null;

  function davPreset(): DavPreset {
    if (dav !== null) return dav;
    const formed = preset.davPreset(h.settings);
    if (formed === null) throw internal();
    dav = formed;
    return formed;
  }

  /** One answer's multistatus, parsed; its skipped entries are reported once, right after parsing, when there are any. */
  function multistatusOf(route: string, res: HttpResponse): { readonly responses: readonly DavResponse[]; readonly skipped: number } {
    const parsed = multistatusCounted(davText(ok(res).body));
    if (parsed.skipped > 0) h.log.event('skip_malformed', { route, count: parsed.skipped });
    return parsed;
  }

  /** A PROPFIND or REPORT with the old client's Depth and Content-Type headers and an XML body. */
  function davXml(route: string, method: 'PROPFIND' | 'REPORT', host: string | null, path: string, depth: 0 | 1, body: string): Promise<HttpResponse> {
    return h.http({ route, method, path, ...(host === null ? {} : { host }), headers: { depth: depthValue(depth), 'content-type': XML_CONTENT_TYPE }, body });
  }

  /** Discovery's port: the PROPFINDs through h.http, the home cache through h.cache with every failure swallowed. */
  const port: DavPort = {
    propfind: async (route, host, path, depth, body) => {
      const res = await davXml(route, 'PROPFIND', host, path, depth, body);
      const parsed = multistatusOf(route, res);
      return { responses: parsed.responses, finalUrl: res.finalUrl, skipped: parsed.skipped };
    },
    cacheGet: async () => {
      try {
        const v = await h.cache.get(key);
        return typeof v === 'string' ? v : null;
      } catch {
        return null;   // a cache failure only costs a rediscovery
      }
    },
    cachePut: async (value) => {
      try {
        await h.cache.put(key, value, DAV_HOME_TTL_SEC);
      } catch {
        // swallowed, as today
      }
    },
    cacheDelete: async () => {
      try {
        await h.cache.delete(key);
      } catch {
        // swallowed, as today
      }
    },
  };

  /**
   * S5a: the home with the owner's chosen address book in place of the discovered one. The choice is applied after the
   * cache, so changing it needs no new discovery; it must be a collection strictly inside the home.
   */
  function withChosenBook(at: DavHome): DavHome {
    const wanted = chosenBookOf(h.settings);
    if (wanted === null) return at;
    if (!isValidPath(wanted) || !wanted.endsWith('/') || !wanted.startsWith(at.homePath) || wanted === at.homePath) {
      throw new BridgeError('not_found', { reason: 'addressbook_missing' });
    }
    return { origin: at.origin, principalPath: at.principalPath, homePath: at.homePath, collectionPath: wanted };
  }

  /** The old CardDav.home(): the home by discovery (one cache read), with a non-null address book. */
  async function acquire(): Promise<DavHome> {
    const at = withChosenBook(await discoverHomeVia(port, davPreset()));
    collectionOf(at);
    return at;
  }

  /** The home a request after book() or listCards() uses: the held one, else acquired (one cache read). */
  async function homeNow(): Promise<DavHome> {
    if (held !== null) return held;
    const at = await acquire();
    held = at;
    return at;
  }

  async function book(): Promise<string> {
    const at = await acquire();
    held = at;
    return collectionOf(at);
  }

  /** The old CardDav.list: the Depth-1 listing of the address book, cards in server order, a repeated path dropped. */
  async function listAt(at: DavHome): Promise<CardListingDto> {
    const collection = collectionOf(at);
    const res = await davXml('book-list', 'PROPFIND', hostOf(at.origin), collection, 1, LISTING_BODY);
    const cards: { path: string; etag: string | null }[] = [];
    const seen = new Set<string>();
    let skipped = 0;
    for (const r of multistatusOf('book-list', res).responses) {
      let path: string;
      try {
        path = pathFromHref(at, r.href);
      } catch {
        skipped++;
        continue;
      }
      if (path === collection) continue;
      if (!isCardListed(r, path)) continue;
      if (contactPath(at, path) === null || seen.has(path)) {
        skipped++;
        continue;
      }
      seen.add(path);
      cards.push({ path, etag: getetagOf(r) });
    }
    if (skipped > 0) h.log.event('card_href_skipped', { count: skipped });
    return { book: collection, cards };
  }

  async function listCards(): Promise<CardListingDto> {
    const r = await withHomeVia(port, davPreset(), (at) => listAt(withChosenBook(at)));
    held = withChosenBook(r.home);
    return r.value;
  }

  /** S5a: the address books of the account's home, for the owner's connection check: which there are, and which one is
   *  used (the chosen one, else the one discovery takes). One Depth-1 listing after the home; a repeated path is dropped. */
  async function listBooks(): Promise<CardBookListDto> {
    const at = await discoverHomeVia(port, davPreset());
    const used = chosenBookOf(h.settings) ?? at.collectionPath;
    const books: { path: string; name: string; chosen: boolean }[] = [];
    const seen = new Set<string>();
    for (const b of await addressBooksVia(port, davPreset(), at)) {
      if (seen.has(b.path) || books.length >= MAX_BOOKS) continue;
      seen.add(b.path);
      books.push({ path: b.path, name: b.name, chosen: b.path === used });
    }
    return { books };
  }

  async function multiget(bookPath: string, paths: readonly string[]): Promise<CardBatchDto> {
    const at = await homeNow();
    const collection = collectionOf(at);
    if (bookPath !== collection) throw new BridgeError('invalid_input', { field: 'id' });
    const res = await davXml('multiget', 'REPORT', hostOf(at.origin), collection, 1, multigetBody(paths));
    const wanted = new Set(paths);
    const cards: { path: string; etag: string | null; data: string }[] = [];
    const missing: string[] = [];
    const answered = new Set<string>();
    for (const r of multistatusOf('multiget', res).responses) {
      const path = contactPath(at, r.href);
      if (path === null || !wanted.has(path) || answered.has(path)) continue;
      answered.add(path);
      const data = propOk(r, ADDRESS_DATA);
      if (data === null) {
        if (r.status === 404 || r.propstats.some((p) => p.status === 404)) missing.push(path);
        continue;
      }
      cards.push({ path, etag: getetagOf(r), data: data.text });
    }
    // Cards the server did not answer for are neither updated nor removed (the next sync retries them).
    return { cards, missing };
  }

  async function snapshot(card: string): Promise<null> {
    const at = await homeNow();
    resolveResourcePath(at, card, 'contact');
    ok(await h.http({ route: 'card-get', method: 'GET', host: hostOf(at.origin), path: card }));
    return null;
  }

  /** After a successful write, never throws: a failed lookup only means the result carries no etag (event
   *  etag_lookup_failed). The old etagAfterWrite: a Depth-0 getetag PROPFIND, the first non-null tag of any response. */
  async function etagAfterWrite(at: DavHome, path: string): Promise<string | null> {
    try {
      const res = await davXml('card-etag', 'PROPFIND', hostOf(at.origin), path, 0, ETAG_BODY);
      for (const r of multistatusOf('card-etag', res).responses) {
        const t = getetagOf(r);
        if (t !== null) return t;
      }
      return null;
    } catch {
      h.log.event('etag_lookup_failed');
      return null;
    }
  }

  async function createCard(bookPath: string, uid: string, vcf: string): Promise<CardCreatedDto> {
    const at = await homeNow();
    const path = `${bookPath}${uid}.vcf`;
    resolveResourcePath(at, path, 'contact');
    const res = ok(await h.http({
      route: 'card-create', method: 'PUT', host: hostOf(at.origin), path,
      headers: { 'content-type': VCARD_CONTENT_TYPE, 'if-none-match': '*' }, body: utf8(vcf),
    }));
    return { local: path, etag: etagFromHeader(res.headers.etag) ?? (await etagAfterWrite(at, path)) };
  }

  async function putCard(card: string, vcf: string, etag: string): Promise<CardEtagDto> {
    const at = await homeNow();
    resolveResourcePath(at, card, 'contact');
    const ifMatch = ifMatchOf(etag);
    const res = ok(await h.http({
      route: 'card-put', method: 'PUT', host: hostOf(at.origin), path: card,
      headers: { 'content-type': VCARD_CONTENT_TYPE, 'if-match': ifMatch }, body: utf8(vcf),
    }));
    return { etag: etagFromHeader(res.headers.etag) ?? (await etagAfterWrite(at, card)) };
  }

  async function deleteCard(card: string, etag: string): Promise<null> {
    const at = await homeNow();
    resolveResourcePath(at, card, 'contact');
    const ifMatch = ifMatchOf(etag);
    ok(await h.http({ route: 'card-delete', method: 'DELETE', host: hostOf(at.origin), path: card, headers: { 'if-match': ifMatch } }));
    return null;
  }

  return Object.freeze({ book, listCards, listBooks, multiget, snapshot, createCard, putCard, deleteCard });
}

/**
 * The generic connector's discovery preset: service 'carddav', the entry URL from the binding's `root` setting (an https URL
 * on its declared host, without a port, whose path passes the path rules; `https://host` alone stands for `https://host/`;
 * anything else answers null), and an origin rule admitting that host and the binding's `extraHosts` only, exactly as
 * spelled (`https://` and the host, no port). S5a, the accounts at other providers: a root that is a host alone asks
 * `/.well-known/carddav` first. A root on Apple's own host is read as the iCloud preset reads it (the
 * panel refuses Apple's hosts for such an account; only the conformance suite binds one).
 */
function rootSettingDavPreset(settings: unknown): DavPreset | null {
  if (typeof settings !== 'object' || settings === null) return null;
  const { root, extraHosts } = settings as { readonly root?: unknown; readonly extraHosts?: unknown };
  if (typeof root !== 'string') return null;
  const at = splitAbsoluteHref(root) ?? splitAbsoluteHref(`${root}/`);
  if (at === null || at.origin.includes(':', 6) || !isValidPath(at.path)) return null;
  const hosts: string[] = [hostOf(at.origin)];
  if (extraHosts !== undefined) {
    if (!Array.isArray(extraHosts)) return null;
    for (const x of extraHosts) {
      if (typeof x !== 'string') return null;
      hosts.push(x);
    }
  }
  return {
    service: 'carddav',
    rootUrl: at.origin + at.path,
    originOk: (origin: string): boolean => typeof origin === 'string' && origin.startsWith('https://') && hosts.includes(hostOf(origin)),
    ...(at.path === '/' && !isIcloudDavOrigin('carddav', at.origin) ? { wellKnownPath: '/.well-known/carddav' } : {}),
  };
}

/** The generic CardDAV connector: its declaration (by identity) and this code. */
export const carddavConnector = defineConnector(carddav, carddavImpl({ baseCapabilities: carddav.baseCapabilities, davPreset: rootSettingDavPreset }));
