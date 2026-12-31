// The generic CalDAV connector (GATEWAY-CONTRACTS C§23.2; the calendar connector interface of
// src/categories/calendar/dto.ts). The `icloud-calendar` preset (src/connectors/icloud-calendar/index.ts) runs this same
// code over its own declaration and its own discovery preset.
//
// WHAT IT IS. The DAV protocol work of the old calendar service and the old CalDAV class (src/calendar/service.ts and
// src/calendar/caldav.ts at commit e06082c; the CalDAV module is since deleted, and both survive only as the frozen
// copies test/oracle/calendar-service-head.ts and test/oracle/calendar-caldav-head.ts):
// the home acquisition (discovery over ports, src/protocols/dav/connector-io.ts, with today's cache key, value and TTL),
// the home listing, the probe, the calendar query, the snapshot GET, and the create, overwrite and delete of one event,
// each through h.http on its declared route and h.cache, with the old requests, order and error mappings. The home lives
// in the create(h) closure: one connector instance per tool call, so the first method that needs the home acquires it and
// the later ones reuse it. listCalendars is the first call of the flows that call it, but no method requires it: whichever
// method runs first acquires the home on demand (listCalendars with withHomeVia, every other with discoverHomeVia).
//
// THE RULES IT MUST KEEP (stated in full in src/categories/calendar/dto.ts and src/protocols/dav/connector-io.ts):
//  - Skipped entries. The DavPort implementation that parses each PROPFIND (discovery included), and the code that parses
//    the REPORT or a probe, reports the skipped count once, synchronously, right after parsing and only when it is at least
//    1: `h.log.event('skip_malformed', { route, count })`. The core renders it as the old `href_skipped` line and does not
//    count it toward the per-call cap on log events.
//  - Cache. The port's three cache methods swallow every failure, a missing-state-method error included. After a not_found
//    on a home taken from the cache, withHomeVia deletes the entry and acquires the home again through discovery, which
//    reads the cache once more (a failed delete leaves the stale home to be reused without discovery).
//  - Text and tags. A response body's text is davText(body) (never a second byte-order-mark removal), a tag read from a
//    header is etagFromHeader(headers.etag) (an absent header is null, an empty one the empty string), and an If-Match value
//    is ifMatchValue(tag) after the refusal of an empty or `*` tag (src/protocols/dav/caldav.ts).
//  - Ids. A path argument the category could not decode arrives as '' and fails with its invalid_input after the home
//    acquisition.
//  - Requests. Every request names its declared route, the route's method, the HOST explicitly (the host of the origin the
//    old code built its URL from: the home's, the principal's, or the entry URL's for the first discovery request; the
//    handle checks it against the endpoint's declared hosts) and the raw PATH, so the URL the handle sends,
//    `https://<host><path>`, is the old `origin + path` byte for byte. Headers are the old client's, lowercase (the handle
//    restores today's spelling and order): Depth and Content-Type on PROPFIND and REPORT, If-None-Match or If-Match with
//    Content-Type on PUT, If-Match on DELETE, none on GET. XML bodies go as strings; an event body goes as its UTF-8 bytes,
//    which are exactly the bytes the old transport sent for the same text (fetch encoded a lone surrogate as U+FFFD, and
//    so does the encoder), where the handle would refuse a string holding one.
//  - Statuses. The DAV transport below the handle answers 2xx only and throws today's error for every other status, which
//    passes through this code untouched; a non-2xx response reaching it would be a broken transport (the bare internal
//    error).
//
// WHAT IT IS NOT. No policy, quota, gate, backup, expansion, presentation or id encoding; no retry (the DAV transport
// below the handle retries reads as today). Functions and object literals only: no class, no module state, no accessor,
// nothing scheduled (connector rules C14 to C17).
import { BridgeError, defineConnector } from '../../gateway/kit';
import type { CalendarCapability, ConnectorHandles, ConnectorImpl, HttpResponse } from '../../gateway/contract';
import type { CalCreatedDto, CalendarConnector, CalendarEntryDto, CalPutDto, EventResourceDto } from '../../categories/calendar/dto';
import {
  CALENDAR_CONTENT_TYPE, CALENDAR_OWNER_PROPFIND_BODY, CALENDAR_PROPFIND_BODY, calendarQueryBody, davText, etagFromHeader, GETETAG_BODY, ifMatchValue, parentCollection,
  toCalendarEntry, type CalendarEntry,
} from '../../protocols/dav/caldav';
import {
  DAV_HOME_TTL_SEC, davHomeCacheKey, discoverHomeVia, isIcloudDavOrigin, multistatusCounted, withHomeVia, type DavHome, type DavPort, type DavPreset,
} from '../../protocols/dav/connector-io';
import { isValidPath, pathFromHref, resolveResourcePath, splitAbsoluteHref } from '../../protocols/dav/href';
import { getetagOf, propOk, type DavResponse } from '../../protocols/dav/multistatus';
import { caldav } from './manifest';

const internal = (): BridgeError => new BridgeError('internal');
/** The Content-Type of every PROPFIND and REPORT body (the old DAV client's XML_CONTENT_TYPE). */
const XML_CONTENT_TYPE = 'application/xml; charset=utf-8';
/** The Clark name of CalDAV's calendar-data property. */
const CALENDAR_DATA = '{urn:ietf:params:xml:ns:caldav}calendar-data';

/** What distinguishes one CalDAV preset from another (the generic connector, iCloud). */
export interface CaldavConnectorPreset {
  /** What ConnectorImpl.capabilities answers: the preset declaration's baseCapabilities (no probe; as imapMailImpl's
   *  `base`). */
  readonly baseCapabilities: readonly CalendarCapability[];
  /**
   * The discovery preset of one connector instance (service 'caldav'), from the binding's validated settings (h.settings):
   * the entry URL and the rule a discovered principal's or home's origin must pass. Null when the settings cannot form
   * one; the method that needed the home then fails with the bare internal error before any request.
   */
  readonly davPreset: (settings: unknown) => DavPreset | null;
}

/**
 * The CalDAV connector's code over a preset: `capabilities` answers the preset's base capabilities; `create(h)` returns a
 * CalendarConnector whose methods share one per-instance home (acquired with withHomeVia by listCalendars, with
 * discoverHomeVia by every other method, over a DavPort built on h.http and h.cache) and implement the interface's
 * contract (src/categories/calendar/dto.ts). No I/O in create.
 */
export function caldavImpl(preset: CaldavConnectorPreset): ConnectorImpl<CalendarConnector, CalendarCapability, unknown> {
  return {
    capabilities: async (): Promise<readonly CalendarCapability[]> => preset.baseCapabilities.slice(),
    create: (h: ConnectorHandles<unknown>): CalendarConnector => createCaldav(h, preset),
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

/** An event body as UTF-8 bytes: the bytes the old transport put on the wire for the same text (a lone surrogate becomes
 *  U+FFFD, as fetch's string body did), which the handle checks, inspects and sends unchanged. */
function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** The old client's Depth header value (depthHeader): 0 or 1, anything else the bare internal error. */
function depthValue(depth: 0 | 1): string {
  if (depth === 0) return '0';
  if (depth === 1) return '1';
  throw internal();
}

/** The old createEvent's UID check (/^[A-F0-9-]{36}$/) as a character loop: exactly 36 characters of A-F, 0-9 and '-'. */
function isEventUid(uid: string): boolean {
  if (typeof uid !== 'string' || uid.length !== 36) return false;
  for (let i = 0; i < 36; i++) {
    const c = uid.charCodeAt(i);
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || c === 0x2d)) return false;
  }
  return true;
}

/** The old client's If-Match rules, before any request: a tag of length 0 (untrimmed) or `*` (trimmed) is the bare
 *  internal error; the value sent is the strong form (ifMatchValue). */
function ifMatchOf(etag: string): string {
  if (typeof etag !== 'string' || etag.length === 0) throw internal();
  if (etag.trim() === '*') throw internal();
  return ifMatchValue(etag);
}

/** A calendar entry as the connector-facing shape, under the given local. */
function entryDto(e: CalendarEntry, local: string): CalendarEntryDto {
  return { local, name: e.name, color: e.color, order: e.order, readOnly: e.readOnly, sharedByProps: e.sharedByProps };
}

/** True when the response's href names `path` exactly (an href failing the path rules names nothing). */
function hrefNames(home: DavHome, r: DavResponse, path: string): boolean {
  try {
    return pathFromHref(home, r.href) === path;
  } catch {
    return false;
  }
}

/** One connector instance over the handles of one binding in one tool call (no I/O here). */
function createCaldav(h: ConnectorHandles<unknown>, preset: CaldavConnectorPreset): CalendarConnector {
  const key = davHomeCacheKey('caldav');
  /** The instance's discovery preset, formed from the binding's settings when first needed. */
  let dav: DavPreset | null = null;
  /** The instance's home: acquired by the first method that needs it, reused by every later one with no cache read. */
  let home: DavHome | null = null;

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

  /** The old getHome: the instance's home, else acquired by discovery (one cache read; on a miss the two discovery
   *  PROPFINDs and the cache write). */
  async function getHome(): Promise<DavHome> {
    if (home !== null) return home;
    const acquired = await discoverHomeVia(port, davPreset());
    home = acquired;
    return acquired;
  }

  /** S5a: whether this preset marks a calendar of another principal as shared, and the listing body that asks for it. */
  function ownerMarks(): boolean {
    return davPreset().ownerMarksShared === true;
  }
  function calendarBody(): string {
    return ownerMarks() ? CALENDAR_OWNER_PROPFIND_BODY : CALENDAR_PROPFIND_BODY;
  }

  /** The old listCalendarsAt: the Depth-1 home listing, event calendars in server order, a repeated path dropped. */
  async function listAt(at: DavHome): Promise<CalendarEntryDto[]> {
    const res = await davXml('home-list', 'PROPFIND', hostOf(at.origin), at.homePath, 1, calendarBody());
    const out: CalendarEntryDto[] = [];
    const seen = new Set<string>();
    for (const r of multistatusOf('home-list', res).responses) {
      const e = toCalendarEntry(at, r, ownerMarks());
      if (e === null || seen.has(e.path)) continue;
      seen.add(e.path);
      out.push(entryDto(e, e.path));
    }
    return out;
  }

  /** The old fetchEtagQuietly: a Depth-0 getetag PROPFIND, the first non-null tag of any response; any failure → null. */
  async function etagAfterWrite(at: DavHome, path: string): Promise<string | null> {
    try {
      resolveResourcePath(at, path, 'event');
      const res = await davXml('event-etag', 'PROPFIND', hostOf(at.origin), path, 0, GETETAG_BODY);
      for (const r of multistatusOf('event-etag', res).responses) {
        const t = getetagOf(r);
        if (t !== null) return t;
      }
      return null;
    } catch {
      return null;
    }
  }

  /** withHome's semantics when it is the instance's first method (the flows that list always list first); on an instance
   *  that already has its home, the listing at that home, with no cache read and no retry (a later method never reads
   *  the cache again). */
  async function listCalendars(): Promise<readonly CalendarEntryDto[]> {
    const known = home;
    if (known !== null) return listAt(known);
    const r = await withHomeVia(port, davPreset(), (at) => listAt(at));
    home = r.home;
    return r.value;
  }

  async function containerOf(event: string): Promise<string> {
    const at = await getHome();
    resolveResourcePath(at, event, 'event');
    return parentCollection(event);
  }

  async function probeCalendar(calendar: string): Promise<CalendarEntryDto> {
    const at = await getHome();
    resolveResourcePath(at, calendar, 'calendar');
    const res = await davXml('calendar-probe', 'PROPFIND', hostOf(at.origin), calendar, 0, calendarBody());
    const rs = multistatusOf('calendar-probe', res).responses;
    // A Depth-0 answer describes only the requested collection; a lone response whose href is spelled differently
    // (e.g. '@' vs '%40') is still that collection. Its href must pass the same validation; our path is kept.
    const exact = rs.find((r) => hrefNames(at, r, calendar));
    const match = exact ?? (rs.length === 1 ? rs[0] : undefined);
    const e = match === undefined ? null : toCalendarEntry(at, match, ownerMarks());
    if (e === null) throw new BridgeError('not_found');
    return entryDto(e, calendar);
  }

  async function queryEvents(calendar: string, startMs: number, endMs: number): Promise<readonly EventResourceDto[]> {
    const at = await getHome();
    resolveResourcePath(at, calendar, 'calendar');
    const res = await davXml('events-query', 'REPORT', hostOf(at.origin), calendar, 1, calendarQueryBody(startMs, endMs));
    const out: EventResourceDto[] = [];
    for (const r of multistatusOf('events-query', res).responses) {
      let path: string;
      try {
        path = pathFromHref(at, r.href);
        resolveResourcePath(at, path, 'event');
      } catch {
        continue;
      }
      if (parentCollection(path) !== calendar) continue;
      const data = propOk(r, CALENDAR_DATA);
      if (data === null) continue;
      out.push({ local: path, etag: getetagOf(r), ics: data.text });
    }
    return out;
  }

  async function snapshot(event: string): Promise<null> {
    const at = await getHome();
    resolveResourcePath(at, event, 'event');
    ok(await h.http({ route: 'event-get', method: 'GET', host: hostOf(at.origin), path: event }));
    return null;
  }

  async function createEvent(calendar: string, uid: string, ics: string): Promise<CalCreatedDto> {
    const at = await getHome();
    if (!isEventUid(uid)) throw internal();
    const path = `${calendar}${uid}.ics`;
    resolveResourcePath(at, path, 'event');
    const res = ok(await h.http({
      route: 'event-create', method: 'PUT', host: hostOf(at.origin), path,
      headers: { 'content-type': CALENDAR_CONTENT_TYPE, 'if-none-match': '*' }, body: utf8(ics),
    }));
    return { local: path, etag: etagFromHeader(res.headers.etag) ?? (await etagAfterWrite(at, path)) };
  }

  async function putEvent(event: string, ics: string, etag: string): Promise<CalPutDto> {
    const at = await getHome();
    resolveResourcePath(at, event, 'event');
    const ifMatch = ifMatchOf(etag);
    const res = ok(await h.http({
      route: 'event-put', method: 'PUT', host: hostOf(at.origin), path: event,
      headers: { 'content-type': CALENDAR_CONTENT_TYPE, 'if-match': ifMatch }, body: utf8(ics),
    }));
    return { etag: etagFromHeader(res.headers.etag) ?? (await etagAfterWrite(at, event)) };
  }

  async function deleteEvent(event: string, etag: string): Promise<null> {
    const at = await getHome();
    resolveResourcePath(at, event, 'event');
    const ifMatch = ifMatchOf(etag);
    ok(await h.http({ route: 'event-delete', method: 'DELETE', host: hostOf(at.origin), path: event, headers: { 'if-match': ifMatch } }));
    return null;
  }

  return Object.freeze({ listCalendars, containerOf, probeCalendar, queryEvents, snapshot, createEvent, putEvent, deleteEvent });
}

/**
 * The generic connector's discovery preset: service 'caldav', the entry URL from the binding's `root` setting (an https URL
 * on its declared host, without a port, whose path passes the path rules; `https://host` alone stands for `https://host/`;
 * anything else answers null), and an origin rule admitting that host and the binding's `extraHosts` only, exactly as
 * spelled (`https://` and the host, no port). S5a, the accounts at other providers: a root that is a host alone asks
 * `/.well-known/caldav` first; a calendar of another {DAV:}owner counts as shared. A root on Apple's own host is read as
 * the iCloud preset reads it (the panel refuses Apple's hosts for such an account; only the conformance suite binds one).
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
    service: 'caldav',
    rootUrl: at.origin + at.path,
    originOk: (origin: string): boolean => typeof origin === 'string' && origin.startsWith('https://') && hosts.includes(hostOf(origin)),
    ...(isIcloudDavOrigin('caldav', at.origin) ? {} : { ownerMarksShared: true, ...(at.path === '/' ? { wellKnownPath: '/.well-known/caldav' } : {}) }),
  };
}

/** The generic CalDAV connector: its declaration (by identity) and this code. */
export const caldavConnector = defineConnector(caldav, caldavImpl({ baseCapabilities: caldav.baseCapabilities, davPreset: rootSettingDavPreset }));
