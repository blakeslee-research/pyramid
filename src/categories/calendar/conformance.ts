// The calendar conformance suite (GATEWAY-CONTRACTS C§15, C§23.8). CATEGORY code, written against the
// contract's ConformanceTarget only: plain data (the fixture world) and functions (the cases). It imports no test framework
// and nothing under test/; the conformance kit (test/kit/conformance.ts) builds the handles, the world and the connector for
// each case, runs the case and adds the checks every connector must pass whatever its category.
//
// THE WORLD. `ConformanceTarget.handles()` hands each case a fresh world (`h.world`, typed `unknown` by the contract). The
// calendar cases need the scripted calendar server world: the interface CalendarConformanceWorld below is what they use,
// and `calendarWorld(h.world)` checks at run time that the kit supplied one. The kit's `dav` world (test/kit/scripted-dav-
// world.ts behind the basic mode of test/kit/fake-handles.ts) implements it with the in-memory CalDAV server
// (test/fakes/fake-dav.ts) under the REAL egress, the REAL DAV client's `send`, the REAL connector handles (route checker,
// snapshot recording and binding, backup mark, If-Match rule, write-redirect re-check, participants inspector) and the
// production recorder of errors raised below the connector, built as the calendar call entry builds them (the header of
// the kit's basic mode, test/kit/fake-handles.ts, lists what still differs).
//
// THE CASES are the executable form of the CalendarConnector contract (dto.ts, the interface's doc comments; C§23.2,
// C§23.5, C§23.8): each case has an id, the sentence it checks (CALENDAR_CONFORMANCE_CONTRACTS, also in every failure
// message) and a body that throws an Error describing the first difference. Every sentence below has its case, and the
// sentences cover the contract's rules as written; they do not claim to cover everything a connector could get wrong.
// Every case is tagged for the `dav` world. A case never relies on the kit's generic checks (schemas, canaries, use after
// the call ended); it states its own. Every case also has a positive part that a connector whose every method refuses
// cannot satisfy, so no case passes vacuously.
//
// WHAT THE CASES DO NOT COVER. Servers other than the iCloud-shaped scripted server (another home layout, another host
// than the entry host and two partitions); the request bodies byte for byte beyond the listing and the probe (the
// calendar-query body is checked by its parts, the entity-tag lookup's for asking getetag, the discovery bodies not at
// all); methods running concurrently on one instance; every status the transport maps (scripted: 401, 404, 412, 413, 429,
// 500, 503, an answer over the response limit, a malformed answer, a failure on the network before and after a write
// applied, and the deadline; not scripted: 403 and the other 4xx/5xx statuses, and a request that times out); response
// bodies that are not UTF-8; and the category's own rules (the sharing refusal, quotas, the backup's content), which the
// category's tests cover.
//
// WHAT THE CASES SAY ABOUT RETRIES. The transport below the handle retries on its own (a read up to four attempts on 429,
// 500, 502, 503, 504 and on network and timeout failures; a write up to three attempts on 429 and 503 only, and a failure
// of a write that may have been applied is outcome_unknown, never retried), and the connector adds none. The cases count
// the requests that reach the server, exactly: cal.read.no-retry (a 401, an oversized answer, malformed XML),
// cal.read.transport-attempts (four requests for a listing, probe, query, GET and discovery that fail every time, on a
// 503, a 500 and the network; two for a failure once), cal.write.transport-attempts (three for a create, overwrite and
// delete answered 503 or 429, one for a 500, two for a 503 once), cal.write.outcome-unknown-once (one request, never a
// resend, for a network failure before and after the server applied the write), cal.conflict-412 and
// cal.create.never-overwrites (one request for a 412). A write failing with 404 (cal.write.not-found) is one request and
// the not_found passed on; a query of any size is answered whole (cal.query.unbounded: 201 resources and more). What the
// retry cases do NOT cover: the length of the waits between attempts (an answer carries Retry-After: 0 so that it is not
// waited for; the one case that fails on the network waits the transport's own jitter, two seconds at most, and measures
// nothing), the deadline cutting the attempts short, and a request that times out (the scripted server cannot hang).
//
// WHAT A CASE HOLDS. `t.connector(h)` is the connector under test AS PRODUCTION CALLS IT: built through the core's checked
// connector (the calendar method table, the calendar error vocabulary, the recorder's coreError), so an argument arrives
// as a frozen copy, a result reaches the case only as the category schema's parse output and an error only as the
// sanitizer lets it through. Where the contract requires the CATEGORY's part (the outbound decision before a write, the
// backup step that marks the snapshot backed up), the case plays it through the world (`decide`, `backup`), which drives
// the very call-state writer the handles record into. Two cases look beneath the checked connector because what they
// check is the connector's own answer: `cal.errors.vocabulary` and `cal.canary` read the world's `connectorAnswers()`.
//
// THIS FILE IS TEST MATERIAL. Nothing reachable from the Worker's entry module imports it (pinned by
// test/unit/kit/conformance.test.ts with the scan library's import closure): the category module carries no suite, and the
// conformance kit joins each category to its suite (test/kit/suites.ts). Unusual characters are built from code points.
import { BridgeError } from '../../core/errors';
import type { ConformanceCase, ConformanceSuite, ConformanceTarget, ConnectorHandles } from '../../gateway/contract';
import {
  CALENDAR_ERROR_FIELDS, CalCreatedDto, CalendarConnectorErrorDto, CalendarEntryDto, CalendarEntryListDto, CalPutDto, DavCollectionPathDto, EventResourceListDto,
  type CalendarConnector,
} from './dto';

// =====================================================================================================================
// The world

/** One calendar collection of the seed. `kind`: an event calendar, a scheduling inbox (a calendar the listing drops), or
 *  a plain collection. `components` null: the property is absent (every component); `shared` sets the sharing resource
 *  type; `publishUrl` / `prePublishUrl` the sharing hrefs (pre-publish-url is never a sharing signal); the optional
 *  `inviteUsers`, `sharedUrl` and `source` the other sharing properties. The server answers a property only when the
 *  request asks for it. */
export type CalendarWorldCalendarSeed = {
  readonly path: string;
  readonly kind: 'calendar' | 'inbox' | 'collection';
  readonly displayname: string | null;
  readonly color: string | null;
  readonly order: number | null;
  readonly readOnly: boolean;
  readonly components: readonly string[] | null;
  readonly shared: boolean;
  readonly publishUrl: string | null;
  readonly prePublishUrl: string | null;
  readonly inviteUsers?: readonly string[];
  readonly sharedUrl?: string;
  readonly source?: string;
};
/** One event resource of the seed: its path and its ICS text (CRLF line ends). */
export type CalendarWorldEventSeed = { readonly path: string; readonly ics: string };
/** A whole world: the calendars and events under the iCloud layout (principal `/123/principal/`, home `/123/calendars/` on
 *  the partition host `p42-caldav.icloud.com`, entry host `caldav.icloud.com`), and the canary strings planted in it. */
export type CalendarWorldSeed = {
  readonly calendars: readonly CalendarWorldCalendarSeed[];
  readonly events: readonly CalendarWorldEventSeed[];
  readonly canaries: readonly string[];
};

/** One request the scripted server received (after the real handle, DAV client and egress let it through), in order:
 *  redirect hops and retried attempts are separate requests. Header names are lower case. */
export interface CalendarWorldRequest {
  readonly method: string;
  readonly host: string;
  readonly path: string;
  readonly depth: string | null;
  readonly headers: readonly (readonly [string, string])[];
  /** The body as the server decoded it from the wire bytes (UTF-8). */
  readonly body: string;
}
/** One request the connector handed its handle (before any check): the route it named, its method, the host it named
 *  (null: it named none) and its path. */
export interface CalendarConnectorRequest { readonly route: string; readonly method: string; readonly host: string | null; readonly path: string }
/** One call of the home cache as the state saw it, since the world's last seedHomeCache (or since the world began). */
export interface CalendarCacheOp { readonly op: 'get' | 'put' | 'delete'; readonly key: string; readonly value: string | null; readonly ttl: number | null; readonly failed: boolean }
/** The snapshot the core recorded in this call. */
export interface CalendarWorldSnapshot {
  readonly route: string; readonly item: string; readonly owner: string; readonly host: string; readonly collection: string; readonly path: string;
  readonly etag: string | null; readonly backedUp: boolean;
}
/** One answer of the connector under test, as the connector itself gave it (beneath the core's checked connector). */
export interface CalendarConnectorAnswer { readonly method: string; readonly threw: boolean; readonly value: unknown }
/** A fault: the matching request (by method, path, host and/or 1-based position among every request the server received)
 *  answers `status` (with headers and body) without touching state, or fails on the network before or after it applied
 *  the request; `times` matching requests (default 1). */
export interface CalendarWorldFault {
  readonly method?: string; readonly path?: string; readonly host?: string; readonly at?: number; readonly times?: number;
  readonly status?: number; readonly headers?: Readonly<Record<string, string>>; readonly body?: string; readonly network?: 'before' | 'after';
}

/** What a calendar case may do with the world of its handles (the kit's `dav` world implements it). */
export interface CalendarConformanceWorld {
  // ---- set-up (before or between connector calls) ----
  addCalendar(s: CalendarWorldCalendarSeed): void;
  /** Creates or replaces an event; answers its new entity tag. */
  putEvent(path: string, ics: string): string;
  removeEvent(path: string): void;
  /** Every request of `method` on `path` (with that Depth header, when given) gets this answer, before the built-in one. */
  answer(method: string, path: string, a: { readonly status?: number; readonly headers?: Readonly<Record<string, string>>; readonly body?: string | Uint8Array; readonly depth?: '0' | '1' }): void;
  fault(f: CalendarWorldFault): void;
  /** Requests for `path` (on `host` only, when given) answer a redirect to the absolute URL `to`. */
  redirect(r: { readonly path: string; readonly to: string; readonly host?: string; readonly status?: 301 | 302 | 307 | 308; readonly times?: number }): void;
  /** Every later request is refused 401 (the credentials are wrong). */
  failAuth(): void;
  /** How entity tags are shown: 'strong' (default) or 'weak-get' (the GET header weak, iCloud's way). */
  etagStyle(s: 'strong' | 'weak-get'): void;
  /** PUT answers carry no ETag header. */
  omitPutEtag(on: boolean): void;
  /** The next `times` calls of the home cache's `op` fail: a store error ('error', which the handle's cache already
   *  swallows) or the missing-state-method error ('missing-method', which it passes on to the connector). */
  failCache(op: 'get' | 'put' | 'delete', times: number, kind: 'error' | 'missing-method'): void;
  /** Writes `raw` as the connector's home cache value (through the core's cache, under the connector's key), as an earlier
   *  call would have; the cache operations seen so far are forgotten. */
  seedHomeCache(raw: string): Promise<void>;
  // ---- the category's part ----
  /** Records the gate's outbound decision for this call (kind `attendee`), as the category does before a write. */
  decide(d: { readonly allowed: readonly string[]; readonly mode: 'write' | 'respond'; readonly notify: boolean }): void;
  /** The backup step: reads the recorded snapshot's text (what the backup stores), then marks the snapshot backed up;
   *  answers whether it is now marked. */
  backup(): boolean;
  // ---- inspection ----
  /** The snapshot the core recorded (the last GET on the snapshot route), or null. */
  snapshot(): CalendarWorldSnapshot | null;
  /** That snapshot's body text exactly as the transport returned it, or null. */
  snapshotText(): string | null;
  requests(): readonly CalendarWorldRequest[];
  connectorRequests(): readonly CalendarConnectorRequest[];
  cacheOps(): readonly CalendarCacheOp[];
  /** An event as the server holds it now (raw path), or null. */
  storedEvent(path: string): { readonly body: string; readonly etag: string } | null;
  /** Every value raised below the connector in this call (by the transport or the handle), in order. */
  raisedBelow(): readonly unknown[];
  logLines(): readonly string[];
  /** Every h.log.event the connector attempted, as JSON `{code, fields}` (including those the handle dropped). */
  connectorLogAttempts(): readonly string[];
  consoleLines(): readonly string[];
  connectorAnswers(): readonly CalendarConnectorAnswer[];
  canaries(): readonly string[];
}

/** The world methods a calendar case calls (calendarWorld checks each is a function). */
const WORLD_METHODS = [
  'addCalendar', 'putEvent', 'removeEvent', 'answer', 'fault', 'redirect', 'failAuth', 'etagStyle', 'omitPutEtag', 'failCache', 'seedHomeCache',
  'decide', 'backup', 'snapshot', 'snapshotText', 'requests', 'connectorRequests', 'cacheOps', 'storedEvent', 'raisedBelow', 'logLines',
  'connectorLogAttempts', 'consoleLines', 'connectorAnswers', 'canaries',
] as const;

/** The world of a case's handles as a calendar world; throws when the kit supplied none. */
export function calendarWorld(world: unknown): CalendarConformanceWorld {
  if (typeof world !== 'object' || world === null) throw new Error('the conformance kit supplied no calendar world (h.world)');
  for (const k of WORLD_METHODS) {
    if (typeof (world as Record<string, unknown>)[k] !== 'function') throw new Error(`the conformance kit's world is not a calendar world (no ${k}())`);
  }
  return world as CalendarConformanceWorld;
}

// =====================================================================================================================
// The fixture world (plain data)

/** The layout every calendar world serves (FakeDav.icloud: dsid 123). */
export const CAL_LAYOUT = Object.freeze({
  entryHost: 'caldav.icloud.com',
  homeHost: 'p42-caldav.icloud.com',
  /** Another partition of the same service (a redirect target the declarations admit). */
  otherHost: 'p43-caldav.icloud.com',
  principal: '/123/principal/',
  home: '/123/calendars/',
  /** A home of another account number: the declared routes match it, the server has nothing there. */
  staleHome: '/999/calendars/',
});

/** Canary strings planted in a calendar name, an event's summary, description and file name, and (by the canary case) in
 *  an entity tag, a response header and the cached home value. */
const CANARY_CALNAME = 'zqCALNAMEcanary7W';
const CANARY_SUMMARY = 'zqSUMMARYcanary5X';
const CANARY_BODY = 'zqBODYcanary2N';
const CANARY_EVENT = 'zqEVENTcanary3V';
const CANARY_ETAG = 'zqETAGcanary9P';
const CANARY_HEADER = 'zqHEADERcanary4K';
const CANARY_CACHE = 'zqCACHEcanary6J';
export const CALENDAR_CANARIES: readonly string[] = Object.freeze([CANARY_CALNAME, CANARY_SUMMARY, CANARY_BODY, CANARY_EVENT, CANARY_ETAG, CANARY_HEADER, CANARY_CACHE]);

const C = (cp: number): string => String.fromCodePoint(cp);
const CRLF = `${C(13)}${C(10)}`;

/** An ICS resource with one VEVENT (`extra` lines inside it, CRLF-terminated). */
function ics(uid: string, summary: string, extra: readonly string[] = []): string {
  return ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//conformance//calendar//EN', 'BEGIN:VEVENT', `UID:${uid}`, 'DTSTAMP:20261116T000000Z',
    'DTSTART:20261120T100000Z', 'DTEND:20261120T110000Z', `SUMMARY:${summary}`, ...extra, 'END:VEVENT', 'END:VCALENDAR', ''].join(CRLF);
}

const HOME_CAL = `${CAL_LAYOUT.home}home/`;
const WORK_CAL = `${CAL_LAYOUT.home}work/`;
const AT_CAL = `${CAL_LAYOUT.home}a@b/`;
const AT_CAL_ESCAPED = `${CAL_LAYOUT.home}a%40b/`;
const E1 = `${HOME_CAL}E1.ics`;
const E2 = `${HOME_CAL}E2.ics`;
const W1 = `${WORK_CAL}W1.ics`;
const E3 = `${AT_CAL}E3.ics`;
const CANARY_PATH = `${HOME_CAL}${CANARY_EVENT}.ics`;
const SELF = 'owner@icloud.com';
const INVITE = ics('E1', 'Planning', [
  'ORGANIZER:mailto:boss@example.com', `ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:${SELF}`, 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:co@example.com',
]);
const EDITED = ics('E1', 'Planning moved', [
  'ORGANIZER:mailto:boss@example.com', `ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:${SELF}`, 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:co@example.com',
]);
const INVITE_ALLOWED: readonly string[] = ['boss@example.com', 'co@example.com'];

const cal = (path: string, o: Partial<Omit<CalendarWorldCalendarSeed, 'path'>> = {}): CalendarWorldCalendarSeed => ({
  path, kind: 'calendar', displayname: null, color: null, order: null, readOnly: false, components: null, shared: false, publishUrl: null,
  prePublishUrl: null, ...o,
});

/** The standard world: seven calendars of every kind the listing keeps or drops, and five events. */
export const CALENDAR_WORLD_SEED: CalendarWorldSeed = Object.freeze({
  calendars: [
    cal(AT_CAL, { displayname: 'At' }),
    cal(HOME_CAL, { displayname: 'Home', color: '#1BADF8FF', order: 2 }),
    cal(`${CAL_LAYOUT.home}inbox/`, { kind: 'inbox' }),
    cal(`${CAL_LAYOUT.home}plain/`, { kind: 'collection', displayname: 'Not a calendar' }),
    cal(`${CAL_LAYOUT.home}ro/`, { displayname: 'Read only', readOnly: true }),
    cal(`${CAL_LAYOUT.home}shared/`, { displayname: 'Shared', shared: true }),
    cal(`${CAL_LAYOUT.home}todo/`, { displayname: 'Reminders', components: ['VTODO'] }),
    cal(WORK_CAL, { displayname: 'Work', color: '#FF0000', order: 1 }),
    cal(`${CAL_LAYOUT.home}zqcal/`, { displayname: CANARY_CALNAME, prePublishUrl: 'webcal://p42-caldav.icloud.com/published/zqcal' }),
  ],
  events: [
    { path: E1, ics: INVITE },
    { path: E2, ics: ics('E2', 'Plain') },
    { path: W1, ics: ics('W1', 'Standup') },
    { path: E3, ics: ics('E3', 'At') },
    { path: CANARY_PATH, ics: ics('CANARY', CANARY_SUMMARY, [`DESCRIPTION:${CANARY_BODY}`]) },
  ],
  canaries: CALENDAR_CANARIES,
});

/** The listing of the standard world, in server order (the expected answer of listCalendars). */
const STANDARD_LISTING: readonly CalendarEntryDto[] = [
  { local: AT_CAL, name: 'At', color: null, order: null, readOnly: false, sharedByProps: false },
  { local: HOME_CAL, name: 'Home', color: '#1BADF8FF', order: 2, readOnly: false, sharedByProps: false },
  { local: `${CAL_LAYOUT.home}ro/`, name: 'Read only', color: null, order: null, readOnly: true, sharedByProps: false },
  { local: `${CAL_LAYOUT.home}shared/`, name: 'Shared', color: null, order: null, readOnly: false, sharedByProps: true },
  { local: WORK_CAL, name: 'Work', color: '#FF0000', order: 1, readOnly: false, sharedByProps: false },
  { local: `${CAL_LAYOUT.home}zqcal/`, name: CANARY_CALNAME, color: null, order: null, readOnly: false, sharedByProps: false },
];

/** Today's cache value of a home (JSON.stringify({ v: 1, ...home }), keys in that order). */
function homeValue(homePath: string, extra = ''): string {
  return `{"v":1,"origin":"https://${CAL_LAYOUT.homeHost}","principalPath":"${CAL_LAYOUT.principal.replace('/123/', homePath.slice(0, 5))}","homePath":"${homePath}","collectionPath":null${extra}}`;
}
const VALID_HOME = homeValue(CAL_LAYOUT.home);
const STALE_HOME = homeValue(CAL_LAYOUT.staleHome);

// =====================================================================================================================
// The contract sentences (one per case; every failure message repeats its sentence)

export const CALENDAR_CONFORMANCE_CONTRACTS = {
  'cal.home.cold': 'With no cached home the first method acquires it by discovery: PROPFIND current-user-principal on the entry URL (Depth 0), PROPFIND calendar-home-set on the principal (Depth 0), then one cache write of today\'s value for 24 hours; listCalendars reads the cache twice (withHome), every other method once.',
  'cal.home.cached': 'A valid cached home is used with no discovery request: listCalendars reads the cache twice and sends only the listing; any other method reads it once and sends only its own request.',
  'cal.home.corrupted': 'A cached value that is not a home (not JSON, another version, an origin the preset does not admit) counts as no home: discovery runs and the cache is rewritten with today\'s value.',
  'cal.home.stale-rediscovered': 'listCalendars on a cached home whose listing answers not found deletes the cache entry, acquires the home again (reading the cache once more, then discovering) and lists once more at the new home.',
  'cal.home.fresh-not-found': 'A not-found listing at a home that did not come from the cache is not retried: no cache delete, no second discovery, and the not_found reaches the category.',
  'cal.home.delete-failed-stale-reused': 'When the cache delete fails, the second acquisition finds the stale home in the cache and reuses it without discovery.',
  'cal.home.not-found-only-in-listing': 'Only listCalendars re-discovers: a not-found answer to any other method on a cached home is passed on with no cache delete and no discovery.',
  'cal.home.single-acquisition': 'The home is acquired once per instance: a second or later method on the same instance never reads the cache again and sends no discovery request.',
  'cal.home.cache-failures-swallowed': 'Every failure of the home cache (get, put, delete; a store error or a missing state method) is swallowed: it only costs a rediscovery and never reaches the category.',
  'cal.home.discovery-errors': 'Discovery failures are the closed errors: no principal is upstream_unavailable{principal_missing}; no home set {home_missing}; a principal or home on an origin the preset does not admit, or a home path not ending in "/", {discovery_invalid}; nothing is cached.',
  'cal.list.entries': 'listCalendars answers every event calendar of the home in server order (not the home itself, a plain collection, a scheduling inbox or a calendar without VEVENT), each under its path as the server spelled it.',
  'cal.list.properties': 'Each entry maps the properties exactly: the trimmed display name else the last path segment, sliced to 200; a #RRGGBB or #RRGGBBAA colour else null; an order of at most 9 digits else null; read-only without a write privilege; shared by the sharing resource types, an invite with users, or a non-empty publish-url, shared-url or source, never by pre-publish-url.',
  'cal.list.repeats-dropped': 'A path repeated in the listing is answered once, at its first position.',
  'cal.container.parent': 'containerOf answers the parent collection of a valid event path, after acquiring the home, with no request of its own.',
  'cal.container.invalid-after-home': 'containerOf of an empty or invalid event path (outside the home, not ending in .ics, a dot segment) is invalid_input{eventId}, raised after the home acquisition (its cache read and, on a cold cache, its discovery).',
  'cal.errors.fields': 'A connector naming a field its method may not name loses it (the core turns that error into the bare internal error), so the declaration\'s errorFields lists, for every method the connector implements, the fields of CALENDAR_ERROR_FIELDS its errors may name; containerOf lists eventId, and containerOf of an empty path arrives as invalid_input{eventId}.',
  'cal.probe.entry': 'probeCalendar sends one fresh Depth-0 PROPFIND (calendar-probe) of the requested collection on the home\'s host, never cached, and answers its entry with local equal to the requested path.',
  'cal.probe.matching': 'The probe reads the response whose href names the requested path; else a lone response (an href spelled differently, %40 against @) is still the requested collection; several responses of which none names it give not_found.',
  'cal.probe.not-found': 'A collection that is not an event calendar (a plain collection, a scheduling inbox, a VTODO-only calendar) is a bare not_found raised by the connector; a missing one is the transport\'s not_found, passed by identity.',
  'cal.probe.invalid-after-home': 'probeCalendar of an empty or invalid collection path is invalid_input{calendarId}, after the home acquisition and with no probe request.',
  'cal.query.request': 'queryEvents sends one calendar-query REPORT (events-query, Depth 1) on the collection, whose body asks getetag and calendar-data for VEVENTs in the UTC time range [start, end).',
  'cal.query.server-order-repeats': 'Resources are answered in server order, and a repeated path is kept.',
  'cal.query.filters': 'Only resources directly inside the queried collection whose href passes the path rules, ends in .ics and carries calendar-data are answered: the collection itself, a sibling calendar\'s resource, a nested resource, a non-.ics name, a foreign origin and a resource without data are dropped.',
  'cal.query.data-untrimmed': 'calendar-data is answered exactly as received: leading and trailing white space kept, empty data as the empty string.',
  'cal.query.etags': 'Each resource\'s entity tag is its getetag in strong form (a weak tag strengthened), or null when absent.',
  'cal.query.not-found': 'A query of a collection the server does not have is the transport\'s not_found, passed by identity.',
  'cal.skipped-once': 'Each response whose multistatus parse skipped malformed hrefs yields exactly one skip_malformed event {route, count}, rendered as one href_skipped line; a response without skipped hrefs yields none.',
  'cal.snapshot.one-get': 'snapshot sends exactly one GET (event-get) on the home\'s host with no conditional header and answers null; the core records the item, owner, host, raw path, collection, the exact body text and the entity tag in strong form.',
  'cal.snapshot.no-tag': 'A GET answered without an ETag is still recorded, with a null tag; a weak tag is recorded in strong form.',
  'cal.snapshot.not-found': 'A GET of a missing event is the transport\'s not_found, passed by identity, and records nothing.',
  'cal.create.request': 'createEvent PUTs <calendar><uid>.ics on event-create with If-None-Match: * and the calendar content type, the body as the UTF-8 bytes of the text (a lone surrogate as U+FFFD), and answers the path and the strong form of the PUT\'s ETag header with no further request.',
  'cal.create.uid-rule': 'A UID that is not exactly 36 characters of A-F, 0-9 and "-" is the bare internal error, before any request.',
  'cal.create.etag-lookup': 'Only an absent ETag header triggers one Depth-0 getetag PROPFIND (event-etag) of the new path, whose first getetag is the tag; its failure gives null; an empty header is kept as the empty string with no lookup.',
  'cal.create.never-overwrites': 'createEvent never overwrites: on an existing path the server\'s 412 is the transport\'s conflict, passed by identity, with no retry and no lookup, and the existing event is unchanged.',
  'cal.put.sent': 'After the snapshot, the decision and the backup, putEvent PUTs the snapshot\'s path on event-put with If-Match set to the given tag and the body\'s UTF-8 bytes, and answers the strong form of the response\'s ETag (the event-etag lookup\'s when the header is absent).',
  'cal.put.tag-forms': 'putEvent and deleteEvent send the strong form of the tag they are given (W/"x" as "x").',
  'cal.put.empty-or-wildcard': 'An empty tag (untrimmed) or "*" (trimmed) is the bare internal error raised by the connector before any request, for putEvent and deleteEvent.',
  'cal.delete.sent': 'After the snapshot and the backup, deleteEvent sends one DELETE (event-delete) of the snapshot\'s path with If-Match set to the given tag and answers null; the event is gone.',
  'cal.conflict-412': 'A 412 on a write is the transport\'s conflict, passed to the category by identity: never swallowed, never retried, never followed by an entity-tag lookup.',
  'cal.refuse.no-snapshot': 'An overwrite or delete without a snapshot in the call is refused before the wire (internal{snapshot_missing}), and the refusal reaches the category unchanged.',
  'cal.refuse.other-item-or-owner': 'An overwrite or delete of another item, or of the same item in another collection, than the snapshot\'s is refused before the wire (internal{snapshot_missing}).',
  'cal.refuse.other-host': 'A write is bound to the snapshot\'s host: after a snapshot read on another partition host, the connector\'s write on its home host is refused before the wire.',
  'cal.refuse.other-collection-spelling': 'A write is bound to the snapshot\'s raw collection: the %40 spelling of a collection read as @ is refused before the wire.',
  'cal.refuse.other-tag': 'A write whose tag names another version than the snapshot\'s, or after a snapshot without a tag, is refused before the wire (internal{snapshot_missing}).',
  'cal.refuse.no-backup': 'An overwrite or delete before the backup step marked the snapshot backed up is refused before the wire (internal{backup_missing}).',
  'cal.refuse.attendee': 'A create or overwrite whose body names an attendee outside the recorded decision, or with no decision recorded, is refused before the wire by the participants inspector.',
  'cal.refuse.read-call': 'A write method in a read call is refused before the connector runs (internal{read_session}), and nothing is sent.',
  'cal.requests.declared': 'Every request names its declared route and its host explicitly (the entry host for the first discovery request, else the host of the origin the path came from), and no request of a full flow is refused by the checker.',
  'cal.redirect.partition': 'A write redirected to the same path on another partition host is followed and lands there.',
  'cal.redirect.other-path': 'A write redirected to another path is refused (upstream_unavailable{redirect_rejected}, passed by identity), nothing is written there, and the connector does not write the other path itself.',
  'cal.errors.below-identity': 'Errors raised below the connector (authentication 401, too large 413, an oversized answer, the deadline) reach the category as the very object raised.',
  'cal.errors.vocabulary': 'Every error the connector itself raises is in the closed calendar vocabulary and reaches the category with the same code and detail; errors raised below pass untouched.',
  'cal.caps': 'An answer at a schema cap is accepted (a 200-character name cut from a longer display name, a 2,048-character calendar path), and one past a cap is refused by the category\'s schema, not by the connector.',
  'cal.canary': 'No upstream data (calendar names, event text and paths, entity tags, response headers, cached values) and no credential reaches a log line, an attempted connector log event, the console, or an error the connector throws.',
  'cal.list.request-body': 'The listing (Depth 1 on the home) and the probe (Depth 0 on the collection) send exactly the calendar PROPFIND body, which asks resourcetype, displayname, getctag, supported-calendar-component-set, current-user-privilege-set, calendar-color, calendar-order and the four sharing properties invite, publish-url, shared-url and source.',
  'cal.list.sharing-served': 'A calendar the server reports as shared only through a sharing property it serves when asked (an invite with users, a publish-url, a shared-url or a source) is listed and probed as shared.',
  'cal.write.tag-strong': 'The entity tag createEvent and putEvent answer is in strong form: a weak ETag header on the PUT\'s answer, and a weak getetag in the lookup, are strengthened.',
  'cal.write.lookup-first-tag': 'The entity-tag lookup after a PUT without an ETag header answers the first non-null getetag of any response of its answer, whatever that response\'s href, for createEvent and putEvent.',
  'cal.ids.invalid-after-home': 'queryEvents (calendarId), snapshot, putEvent and deleteEvent (eventId), and createEvent over an invalid calendar path (eventId) refuse an empty or invalid path with invalid_input only after the home acquisition (its cache read and, on a cold cache, its discovery), and before any request of their own.',
  'cal.write.path-before-tag': 'putEvent and deleteEvent check the event path before the tag: an invalid path with an empty or "*" tag is invalid_input{eventId}, not the bare internal error.',
  'cal.skipped-everywhere': 'Skipped malformed hrefs are reported for every answer the connector parses, the probe, the home-set and the entity-tag lookup included, and a discovery answer\'s skips are reported before discovery fails on that answer.',
  'cal.text.untouched': 'Event text passes unchanged both ways: the body of a create or an overwrite is the UTF-8 bytes of the given text (folded lines, decomposed and compatibility characters kept), and the calendar-data a query answers is the parsed text exactly (no unfolding, no Unicode normalization).',
  'cal.read.no-retry': 'The connector never retries a read: a listing, probe, query, GET or discovery request that fails with an error other than the listing\'s not found (a 401, an answer over the response limit, a malformed answer) is named to the handle once and the error is passed on.',
  'cal.write.outcome-unknown-once': 'A write whose request failed on the network, before or after the server applied it, is the transport\'s outcome_unknown, passed on by identity: exactly one PUT or DELETE is sent (never a second, whatever a second would answer), no entity-tag lookup follows, and the server holds what that one request left.',
  'cal.write.not-found': 'A 404 on an overwrite or a delete (the event vanished after the read) is the transport\'s not_found, passed on by identity: a delete is never reported as done and an overwrite answers no tag; one request is sent and no entity-tag lookup follows.',
  'cal.write.transport-attempts': 'A write the server answers 503 or 429 on every attempt is sent exactly as often as the transport tries (three times) and fails with the transport\'s upstream_unavailable{server_busy}, passed on by identity; a 500 is not retried (one request, upstream_unavailable{unexpected_status}); a 503 followed by success is two requests and succeeds; no entity-tag lookup follows a failure and the connector adds no attempt of its own.',
  'cal.read.transport-attempts': 'A read the server answers 503 or 500 on every attempt, or that fails on the network on every attempt, is sent exactly as often as the transport tries (four times) and fails with the transport\'s upstream_unavailable{server_busy, server_error or network}, passed on by identity, for the listing, probe, query, GET and discovery; a 503 followed by success is two requests and succeeds; the connector adds no attempt of its own.',
  'cal.query.unbounded': 'queryEvents answers every resource the server returns, however many (201 and more): it never truncates, and it sends one REPORT.',
} as const;
export type CalendarConformanceCaseId = keyof typeof CALENDAR_CONFORMANCE_CONTRACTS;

// =====================================================================================================================
// Case helpers

type Target = ConformanceTarget<CalendarConnector>;
interface Call {
  readonly c: CalendarConnector;
  readonly w: CalendarConformanceWorld;
  readonly h: ConnectorHandles<unknown>;
}

function fail(msg: string): never {
  throw new Error(msg);
}
function check(cond: boolean, msg: string): asserts cond {
  if (!cond) fail(msg);
}

/** A canonical rendering for comparisons: sorted keys, byte arrays as their length. */
function show(v: unknown): string {
  const walk = (x: unknown): unknown => {
    if (x instanceof Uint8Array) return `<bytes ${x.byteLength}>`;
    if (Array.isArray(x)) return x.map(walk);
    if (typeof x === 'object' && x !== null) {
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(x).sort()) out[k] = walk((x as Record<string, unknown>)[k]);
      return out;
    }
    return x === undefined ? '<undefined>' : x;
  };
  return JSON.stringify(walk(v));
}
function eq(actual: unknown, expected: unknown, what: string): void {
  const a = show(actual);
  const e = show(expected);
  if (a !== e) fail(`${what}:\n  expected ${e}\n  got      ${a}`);
}

type Parser<T> = { safeParse(v: unknown): { success: true; data: T } | { success: false; error: { issues: readonly { path: readonly PropertyKey[] }[] } } };
/** The schema's parse output, or a failure naming the issue paths. */
function parsed<T>(schema: Parser<T>, v: unknown, what: string): T {
  const r = schema.safeParse(v);
  if (!r.success) fail(`${what}: the result does not parse with the category's schema (paths ${show(r.error.issues.map((i) => i.path.map(String).join('.')))})`);
  return r.data;
}

function describeThrown(e: unknown): string {
  if (e instanceof BridgeError) return `BridgeError ${e.code} ${show(e.detail)}`;
  return e instanceof Error ? `${e.name}: ${e.message}` : typeof e;
}
/** The BridgeError `p` rejects with: `code`, and each key of `detail` equal ('bare': neither field nor reason). */
async function rejects(p: Promise<unknown>, code: string, detail: Readonly<Record<string, unknown>> | 'bare' | null, what: string): Promise<BridgeError> {
  let thrown: unknown = null;
  let resolved = false;
  try {
    await p;
    resolved = true;
  } catch (e) {
    thrown = e;
  }
  if (resolved) fail(`${what}: expected ${code}, but the call succeeded`);
  if (!(thrown instanceof BridgeError)) return fail(`${what}: expected the BridgeError ${code}, got ${describeThrown(thrown)}`);
  check(thrown.code === code, `${what}: expected ${code}, got ${describeThrown(thrown)}`);
  const d = thrown.detail as Readonly<Record<string, unknown>>;
  if (detail === 'bare') check(d.field === undefined && d.reason === undefined, `${what}: expected a bare ${code}, got ${describeThrown(thrown)}`);
  else if (detail !== null) for (const k of Object.keys(detail)) eq(d[k], detail[k], `${what}: detail.${k}`);
  return thrown;
}
/** As rejects, and the error is the very object raised below the connector (by the transport or the handle). */
async function rejectsFromBelow(w: CalendarConformanceWorld, p: Promise<unknown>, code: string, detail: Readonly<Record<string, unknown>> | 'bare' | null, what: string): Promise<BridgeError> {
  const e = await rejects(p, code, detail, what);
  check(w.raisedBelow().includes(e), `${what}: the ${code} the category received is not the object raised below the connector`);
  return e;
}

/** Fresh handles (a write call unless said otherwise) and the connector as the core calls it. `cache`: a home cache value
 *  written first (as an earlier call would have). */
async function open(t: Target, o: { readonly mode?: 'read' | 'write'; readonly deadlineMs?: number; readonly cache?: string; readonly setup?: (w: CalendarConformanceWorld) => void } = {}): Promise<Call> {
  const h = t.handles({ mode: o.mode ?? 'write', ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}) });
  const w = calendarWorld(h.world);
  o.setup?.(w);
  if (o.cache !== undefined) await w.seedHomeCache(o.cache);
  return { c: t.connector(h), w, h };
}

/** `METHOD host path dDEPTH` of every request the server received. */
function wire(w: CalendarConformanceWorld): string[] {
  return w.requests().map((r) => `${r.method} ${r.host}${r.path}${r.depth === null ? '' : ` d${r.depth}`}`);
}
const DISCOVERY: readonly string[] = [`PROPFIND ${CAL_LAYOUT.entryHost}/ d0`, `PROPFIND ${CAL_LAYOUT.entryHost}${CAL_LAYOUT.principal} d0`];
const LISTING = `PROPFIND ${CAL_LAYOUT.homeHost}${CAL_LAYOUT.home} d1`;
/** The ops of the home cache, as `op` or `op!` (failed), in order. */
function cacheOps(w: CalendarConformanceWorld): string[] {
  return w.cacheOps().map((o) => `${o.op}${o.failed ? '!' : ''}`);
}
function header(r: CalendarWorldRequest, name: string): string | null {
  const f = r.headers.find(([k]) => k === name);
  return f === undefined ? null : f[1];
}
function writes(w: CalendarConformanceWorld): CalendarWorldRequest[] {
  return w.requests().filter((r) => r.method === 'PUT' || r.method === 'DELETE');
}
function method<K extends 'createEvent' | 'putEvent' | 'deleteEvent'>(c: CalendarConnector, k: K): NonNullable<CalendarConnector[K]> {
  const f = c[k];
  if (typeof f !== 'function') return fail(`the connector has no ${k}`);
  return f.bind(c) as NonNullable<CalendarConnector[K]>;
}
/** The category's part before an overwrite: the snapshot, the decision, the backup. Answers the snapshot's tag. */
async function readForWrite(c: CalendarConnector, w: CalendarConformanceWorld, path: string, allowed: readonly string[] = INVITE_ALLOWED): Promise<string> {
  eq(await c.snapshot(path), null, `snapshot(${path})`);
  const s = w.snapshot() ?? fail(`snapshot(${path}): the core recorded no snapshot`);
  w.decide({ allowed, mode: 'write', notify: false });
  check(w.backup(), 'the backup step marked the snapshot backed up');
  return s.etag ?? fail(`snapshot(${path}): recorded without an entity tag`);
}
function noCanary(texts: readonly string[], canaries: readonly string[], where: string): void {
  for (const s of texts) for (const k of canaries) check(!s.includes(k), `${where} carries the canary ${k}: ${s.slice(0, 200)}`);
}
function skipLines(w: CalendarConformanceWorld): unknown[] {
  return w.logLines().map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => l.reason === 'href_skipped');
}
function skipAttempts(w: CalendarConformanceWorld): unknown[] {
  return w.connectorLogAttempts().map((l) => JSON.parse(l) as { code: string; fields: unknown }).filter((a) => a.code === 'skip_malformed').map((a) => a.fields);
}

// Multistatus answers the cases script (namespaces bound on the root, as servers send them).
const MS_OPEN = '<?xml version="1.0" encoding="UTF-8"?>\n<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" '
  + 'xmlns:cs="http://calendarserver.org/ns/" xmlns:ic="http://apple.com/ns/ical/">';
const OK = '<d:status>HTTP/1.1 200 OK</d:status>';
function multistatus(responses: readonly string[]): string {
  return `${MS_OPEN}${responses.join('')}</d:multistatus>`;
}
function calendarResponse(href: string, o: { readonly name?: string; readonly color?: string; readonly order?: string; readonly write?: boolean; readonly extra?: string } = {}): string {
  const priv = o.write === false ? '<d:privilege><d:read/></d:privilege>' : '<d:privilege><d:read/></d:privilege><d:privilege><d:write/></d:privilege>';
  return `<d:response><d:href>${href}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar/></d:resourcetype>`
    + `${o.name !== undefined ? `<d:displayname>${o.name}</d:displayname>` : ''}${o.color !== undefined ? `<ic:calendar-color>${o.color}</ic:calendar-color>` : ''}`
    + `${o.order !== undefined ? `<ic:calendar-order>${o.order}</ic:calendar-order>` : ''}<d:current-user-privilege-set>${priv}</d:current-user-privilege-set>`
    + `${o.extra ?? ''}</d:prop>${OK}</d:propstat></d:response>`;
}
function eventResponse(href: string, data: string | null, etag: string | null = '"q1"'): string {
  return `<d:response><d:href>${href}</d:href><d:propstat><d:prop>${etag === null ? '' : `<d:getetag>${etag}</d:getetag>`}`
    + `${data === null ? '' : `<c:calendar-data>${data}</c:calendar-data>`}</d:prop>${OK}</d:propstat></d:response>`;
}
const BAD_HREF = (n: number): string => `<d:response><d:href>/123/calendars/home/bad ${n}.ics</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`;

/** A case: its id names its contract sentence, which every failure message repeats. Every calendar case is for the `dav`
 *  world. */
function def(id: CalendarConformanceCaseId, body: () => Promise<void>, o: { readonly sec?: string } = {}): ConformanceCase {
  const contract = CALENDAR_CONFORMANCE_CONTRACTS[id];
  return {
    name: id,
    ...(o.sec !== undefined ? { sec: o.sec } : {}),
    world: 'dav',
    run: async () => {
      try {
        await body();
      } catch (e) {
        throw new Error(`${id}: ${e instanceof Error ? e.message : String(e)}\n  contract: ${contract}`, { cause: e });
      }
    },
  };
}

async function listing(c: CalendarConnector, what = 'listCalendars()'): Promise<CalendarEntryDto[]> {
  return parsed(CalendarEntryListDto, await c.listCalendars(), what);
}
async function probed(c: CalendarConnector, path: string): Promise<CalendarEntryDto> {
  return parsed(CalendarEntryDto, await c.probeCalendar(path), `probeCalendar(${path})`);
}
async function container(c: CalendarConnector, path: string): Promise<string> {
  return parsed(DavCollectionPathDto, await c.containerOf(path), `containerOf(${path})`);
}
const START = Date.UTC(2026, 10, 16);
const END = Date.UTC(2026, 10, 23);
async function queried(c: CalendarConnector, path: string): Promise<{ local: string; etag: string | null; ics: string }[]> {
  return parsed(EventResourceListDto, await c.queryEvents(path, START, END), `queryEvents(${path})`);
}
/** A UID of the old form (an uppercase UUID). */
const UID = '0F8FAD5B-D9CB-469F-A165-70867728950E';
const NEW_PATH = `${HOME_CAL}${UID}.ics`;
const PRINCIPAL_RESPONSE = `<d:response><d:href>/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>${CAL_LAYOUT.principal}</d:href>`
  + `</d:current-user-principal></d:prop>${OK}</d:propstat></d:response>`;
const homeSetResponse = (href: string): string => `<d:response><d:href>${CAL_LAYOUT.principal}</d:href><d:propstat><d:prop><c:calendar-home-set>`
  + `<d:href>${href}</d:href></c:calendar-home-set></d:prop>${OK}</d:propstat></d:response>`;

// =====================================================================================================================
// The cases

function homeCases(t: Target): ConformanceCase[] {
  return [
    def('cal.home.cold', async () => {
      const { c, w } = await open(t);
      eq(await listing(c), STANDARD_LISTING, 'listCalendars() on a cold cache');
      eq(wire(w), [...DISCOVERY, LISTING], 'requests');
      eq(cacheOps(w), ['get', 'get', 'put'], 'cache operations (withHome reads twice)');
      const put = w.cacheOps()[2];
      eq([put?.value, put?.ttl], [VALID_HOME, 86_400], 'the cache write: today\'s value for 24 hours');
      const g = await open(t);
      eq(await container(g.c, E1), HOME_CAL, 'containerOf on a cold cache');
      eq(wire(g.w), DISCOVERY, 'requests of containerOf');
      eq(cacheOps(g.w), ['get', 'put'], 'cache operations of containerOf (one read)');
    }),
    def('cal.home.cached', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq(await listing(c), STANDARD_LISTING, 'listCalendars() on a cached home');
      eq(wire(w), [LISTING], 'requests');
      eq(cacheOps(w), ['get', 'get'], 'cache operations');
      const p = await open(t, { cache: VALID_HOME });
      eq((await probed(p.c, WORK_CAL)).name, 'Work', 'the probed calendar');
      eq(wire(p.w), [`PROPFIND ${CAL_LAYOUT.homeHost}${WORK_CAL} d0`], 'requests of probeCalendar');
      eq(cacheOps(p.w), ['get'], 'cache operations of probeCalendar');
    }),
    def('cal.home.corrupted', async () => {
      const foreign = VALID_HOME.replace(CAL_LAYOUT.homeHost, 'evil.example');
      for (const raw of ['{not json', VALID_HOME.replace('"v":1', '"v":2'), foreign]) {
        const { c, w } = await open(t, { cache: raw });
        eq(await listing(c), STANDARD_LISTING, `listCalendars() over the cached value ${raw.slice(0, 40)}`);
        eq(wire(w), [...DISCOVERY, LISTING], `requests over ${raw.slice(0, 40)}`);
        eq(cacheOps(w), ['get', 'get', 'put'], `cache operations over ${raw.slice(0, 40)}`);
        eq(w.cacheOps()[2]?.value, VALID_HOME, 'the rewritten value');
      }
    }),
    def('cal.home.stale-rediscovered', async () => {
      const { c, w } = await open(t, { cache: STALE_HOME });
      eq(await listing(c), STANDARD_LISTING, 'listCalendars() over a stale cached home');
      eq(wire(w), [`PROPFIND ${CAL_LAYOUT.homeHost}${CAL_LAYOUT.staleHome} d1`, ...DISCOVERY, LISTING], 'requests');
      eq(cacheOps(w), ['get', 'get', 'delete', 'get', 'put'], 'cache operations');
      eq(w.cacheOps()[4]?.value, VALID_HOME, 'the new home cached');
    }),
    def('cal.home.fresh-not-found', async () => {
      const { c, w } = await open(t, { setup: (x) => x.fault({ at: 3, status: 404 }) });
      await rejectsFromBelow(w, c.listCalendars(), 'not_found', null, 'a listing at a fresh home answering 404');
      eq(wire(w), [...DISCOVERY, LISTING], 'requests (no second discovery)');
      eq(cacheOps(w), ['get', 'get', 'put'], 'cache operations (no delete)');
    }),
    def('cal.home.delete-failed-stale-reused', async () => {
      const { c, w } = await open(t, { cache: STALE_HOME, setup: (x) => x.failCache('delete', 1, 'error') });
      await rejectsFromBelow(w, c.listCalendars(), 'not_found', null, 'the stale home listed twice');
      const stale = `PROPFIND ${CAL_LAYOUT.homeHost}${CAL_LAYOUT.staleHome} d1`;
      eq(wire(w), [stale, stale], 'requests (the stale home reused, no discovery)');
      eq(cacheOps(w), ['get', 'get', 'delete!', 'get'], 'cache operations');
    }),
    def('cal.home.not-found-only-in-listing', async () => {
      const { c, w } = await open(t, { cache: STALE_HOME });
      await rejectsFromBelow(w, c.probeCalendar(`${CAL_LAYOUT.staleHome}home/`), 'not_found', null, 'a probe at a stale cached home');
      await rejectsFromBelow(w, c.queryEvents(`${CAL_LAYOUT.staleHome}home/`, START, END), 'not_found', null, 'a query at a stale cached home');
      await rejectsFromBelow(w, c.snapshot(`${CAL_LAYOUT.staleHome}home/E1.ics`), 'not_found', null, 'a GET at a stale cached home');
      eq(wire(w), [`PROPFIND ${CAL_LAYOUT.homeHost}${CAL_LAYOUT.staleHome}home/ d0`, `REPORT ${CAL_LAYOUT.homeHost}${CAL_LAYOUT.staleHome}home/ d1`,
        `GET ${CAL_LAYOUT.homeHost}${CAL_LAYOUT.staleHome}home/E1.ics`], 'requests (no discovery)');
      eq(cacheOps(w), ['get'], 'cache operations (one read, no delete)');
    }),
    def('cal.home.single-acquisition', async () => {
      const { c, w } = await open(t);
      await listing(c);
      await probed(c, WORK_CAL);
      await queried(c, HOME_CAL);
      eq(await container(c, E1), HOME_CAL, 'containerOf after the listing');
      await c.snapshot(E2);
      eq(cacheOps(w), ['get', 'get', 'put'], 'cache operations of five methods on one instance');
      eq(wire(w), [...DISCOVERY, LISTING, `PROPFIND ${CAL_LAYOUT.homeHost}${WORK_CAL} d0`, `REPORT ${CAL_LAYOUT.homeHost}${HOME_CAL} d1`,
        `GET ${CAL_LAYOUT.homeHost}${E2}`], 'requests (one discovery)');
      const g = await open(t, { cache: VALID_HOME });
      await container(g.c, E1);
      await probed(g.c, HOME_CAL);
      await g.c.snapshot(E1);
      eq(cacheOps(g.w), ['get'], 'cache operations of three getHome methods on one instance');
    }),
    def('cal.home.cache-failures-swallowed', async () => {
      for (const kind of ['error', 'missing-method'] as const) {
        const { c, w } = await open(t, { setup: (x) => { x.failCache('get', 2, kind); x.failCache('put', 1, kind); } });
        eq(await listing(c), STANDARD_LISTING, `listCalendars() with failing cache reads and write (${kind})`);
        eq(wire(w), [...DISCOVERY, LISTING], `requests (${kind})`);
        eq(cacheOps(w), ['get!', 'get!', 'put!'], `cache operations (${kind})`);
        const g = await open(t, { setup: (x) => { x.failCache('get', 1, kind); x.failCache('put', 1, kind); } });
        eq(await container(g.c, E1), HOME_CAL, `containerOf with a failing cache (${kind})`);
        const d = await open(t, { cache: STALE_HOME, setup: (x) => x.failCache('delete', 1, kind) });
        await rejectsFromBelow(d.w, d.c.listCalendars(), 'not_found', null, `a failing cache delete (${kind}) leaves the listing's not_found`);
        eq(cacheOps(d.w), ['get', 'get', 'delete!', 'get'], `cache operations with a failing delete (${kind})`);
      }
    }),
    def('cal.home.discovery-errors', async () => {
      const scripts: readonly (readonly [string, (w: CalendarConformanceWorld) => void, string])[] = [
        ['no principal', (w) => w.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([`<d:response><d:href>/</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`]) }), 'principal_missing'],
        ['a foreign principal', (w) => w.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([PRINCIPAL_RESPONSE.replace(`<d:href>${CAL_LAYOUT.principal}`, `<d:href>https://evil.example${CAL_LAYOUT.principal}`)]) }), 'discovery_invalid'],
        ['no home set', (w) => w.answer('PROPFIND', CAL_LAYOUT.principal, { status: 207, body: multistatus([`<d:response><d:href>${CAL_LAYOUT.principal}</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`]) }), 'home_missing'],
        ['a foreign home', (w) => w.answer('PROPFIND', CAL_LAYOUT.principal, { status: 207, body: multistatus([homeSetResponse(`https://evil.example${CAL_LAYOUT.home}`)]) }), 'discovery_invalid'],
        ['a home not ending in /', (w) => w.answer('PROPFIND', CAL_LAYOUT.principal, { status: 207, body: multistatus([homeSetResponse(`https://${CAL_LAYOUT.homeHost}/123/calendars`)]) }), 'discovery_invalid'],
      ];
      for (const [label, setup, reason] of scripts) {
        const { c, w } = await open(t, { setup });
        const e = await rejects(c.listCalendars(), 'upstream_unavailable', { reason }, `discovery with ${label}`);
        check(!w.raisedBelow().includes(e), `discovery with ${label}: the error is the connector's own, not one raised below`);
        check(!cacheOps(w).includes('put'), `discovery with ${label}: nothing is cached`);
        check(!wire(w).includes(LISTING), `discovery with ${label}: no listing is sent`);
      }
    }),
  ];
}

function listCases(t: Target): ConformanceCase[] {
  return [
    def('cal.list.entries', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq(await listing(c), STANDARD_LISTING, 'the standard listing');
      const r = w.requests()[0] ?? fail('no listing request');
      eq([header(r, 'depth'), header(r, 'content-type')], ['1', 'application/xml; charset=utf-8'], 'the listing\'s Depth and Content-Type');
    }),
    def('cal.list.properties', async () => {
      const h = CAL_LAYOUT.home;
      const N = 'N'.repeat(250);
      const { c } = await open(t, {
        cache: VALID_HOME,
        setup: (w) => w.answer('PROPFIND', h, {
          status: 207, depth: '1', body: multistatus([
            calendarResponse(`${h}p1/`, { name: '  Trimmed  ', color: '#ABCDEF', order: '-12' }),
            calendarResponse(`${h}p2/`, { color: 'red', order: '1234567890' }),
            calendarResponse(`${h}p3/`, { name: N, write: false, order: '999999999' }),
            calendarResponse(`${h}p4/`, { extra: '<cs:publish-url><d:href>https://example.org/pub</d:href></cs:publish-url>' }),
            calendarResponse(`${h}p5/`, { extra: '<cs:pre-publish-url><d:href>webcal://example.org/x</d:href></cs:pre-publish-url><cs:publish-url><d:href> </d:href></cs:publish-url>' }),
            calendarResponse(`${h}p6/`, { color: '#11223344', extra: '<cs:invite><cs:user><d:href>mailto:friend@example.org</d:href></cs:user></cs:invite>' }),
            calendarResponse(`${h}p7/`, { extra: '<cs:source><d:href>https://example.org/feed.ics</d:href></cs:source>' }),
          ]),
        }),
      });
      eq(await listing(c), [
        { local: `${h}p1/`, name: 'Trimmed', color: '#ABCDEF', order: -12, readOnly: false, sharedByProps: false },
        { local: `${h}p2/`, name: 'p2', color: null, order: null, readOnly: false, sharedByProps: false },
        { local: `${h}p3/`, name: 'N'.repeat(200), color: null, order: 999_999_999, readOnly: true, sharedByProps: false },
        { local: `${h}p4/`, name: 'p4', color: null, order: null, readOnly: false, sharedByProps: true },
        { local: `${h}p5/`, name: 'p5', color: null, order: null, readOnly: false, sharedByProps: false },
        { local: `${h}p6/`, name: 'p6', color: '#11223344', order: null, readOnly: false, sharedByProps: true },
        { local: `${h}p7/`, name: 'p7', color: null, order: null, readOnly: false, sharedByProps: true },
      ], 'the mapped properties');
    }),
    def('cal.list.repeats-dropped', async () => {
      const { c } = await open(t, {
        cache: VALID_HOME,
        setup: (w) => w.answer('PROPFIND', CAL_LAYOUT.home, {
          status: 207, depth: '1', body: multistatus([
            calendarResponse(HOME_CAL, { name: 'Home' }), calendarResponse(WORK_CAL, { name: 'Work' }),
            calendarResponse(HOME_CAL, { name: 'Again' }), calendarResponse(WORK_CAL, { name: 'Twice' }),
          ]),
        }),
      });
      eq((await listing(c)).map((e) => [e.local, e.name]), [[HOME_CAL, 'Home'], [WORK_CAL, 'Work']], 'one entry per path, at its first position');
    }),
  ];
}

function containerCases(t: Target): ConformanceCase[] {
  return [
    def('cal.container.parent', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq(await container(c, E1), HOME_CAL, 'containerOf(E1)');
      eq(await container(c, E3), AT_CAL, 'containerOf of an event in a@b/ (raw)');
      eq(await container(c, `${AT_CAL_ESCAPED}E9.ICS`), AT_CAL_ESCAPED, 'containerOf of a %40 spelling with an upper-case ending (raw)');
      eq(wire(w), [], 'no request');
      eq(cacheOps(w), ['get'], 'one cache read');
    }),
    def('cal.container.invalid-after-home', async () => {
      const { c, w } = await open(t);
      await rejects(c.containerOf(''), 'invalid_input', { field: 'eventId' }, 'containerOf(\'\')');
      eq(wire(w), DISCOVERY, 'the home was acquired before the refusal');
      eq(cacheOps(w), ['get', 'put'], 'cache operations before the refusal');
      for (const bad of [`${CAL_LAYOUT.staleHome}home/E1.ics`, `${HOME_CAL}note.txt`, `${HOME_CAL}../E1.ics`, HOME_CAL, 'E1.ics']) {
        await rejects(c.containerOf(bad), 'invalid_input', { field: 'eventId' }, `containerOf(${bad})`);
      }
      eq(await container(c, E1), HOME_CAL, 'a valid path on the same instance');
      eq(wire(w), DISCOVERY, 'no request beyond the discovery');
    }),
    def('cal.errors.fields', async () => {
      const { c } = await open(t, { cache: VALID_HOME });
      const lists = declaredErrorFields(t.manifest.decl, Object.keys(c), CALENDAR_ERROR_FIELDS);
      check((lists.get('containerOf') ?? []).includes('eventId'),
        'containerOf names the field eventId, which its errorFields entry does not list: the core would drop that error to the bare internal error');
      await rejects(c.containerOf(''), 'invalid_input', { field: 'eventId' }, 'containerOf(\'\')');
    }),
  ];
}

/**
 * D6a: the declaration's per-method error fields (ConnectorManifestDecl.errorFields), checked for the methods the connector
 * implements (`methods`: the keys of the checked connector): the declaration has them; each implemented method has an
 * entry, an array of fields of `vocabulary`. Fails with the first problem; answers the entries by method.
 */
function declaredErrorFields(decl: unknown, methods: readonly string[], vocabulary: readonly string[]): Map<string, readonly string[]> {
  const spec: unknown = typeof decl === 'object' && decl !== null ? (decl as { readonly errorFields?: unknown }).errorFields : undefined;
  if (typeof spec !== 'object' || spec === null || Array.isArray(spec)) return fail('the declaration has no errorFields (the fields each method\'s errors may name)');
  const out = new Map<string, readonly string[]>();
  for (const m of methods) {
    const list: unknown = Object.prototype.hasOwnProperty.call(spec, m) ? (spec as Readonly<Record<string, unknown>>)[m] : undefined;
    if (!Array.isArray(list)) return fail(`${m} has no errorFields entry (the fields its errors may name; [] for none)`);
    for (const f of list as readonly unknown[]) {
      check(typeof f === 'string' && vocabulary.includes(f), `${m}: errorFields names ${show(f)}, which is not a field of the category's vocabulary`);
    }
    out.set(m, list as readonly string[]);
  }
  return out;
}

function probeCases(t: Target): ConformanceCase[] {
  return [
    def('cal.probe.entry', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq(await probed(c, WORK_CAL), { local: WORK_CAL, name: 'Work', color: '#FF0000', order: 1, readOnly: false, sharedByProps: false }, 'probeCalendar(work)');
      eq(await probed(c, WORK_CAL), { local: WORK_CAL, name: 'Work', color: '#FF0000', order: 1, readOnly: false, sharedByProps: false }, 'probeCalendar(work) again');
      eq((await probed(c, AT_CAL)).local, AT_CAL, 'probeCalendar(a@b/)');
      const probe = `PROPFIND ${CAL_LAYOUT.homeHost}${WORK_CAL} d0`;
      eq(wire(w), [probe, probe, `PROPFIND ${CAL_LAYOUT.homeHost}${AT_CAL} d0`], 'one fresh probe per call');
    }),
    def('cal.probe.matching', async () => {
      const two = `${CAL_LAYOUT.home}two/`;
      const none = `${CAL_LAYOUT.home}none/`;
      const { c, w } = await open(t, {
        cache: VALID_HOME,
        setup: (x) => {
          x.answer('PROPFIND', AT_CAL_ESCAPED, { status: 207, depth: '0', body: multistatus([calendarResponse(AT_CAL, { name: 'Lone' })]) });
          x.answer('PROPFIND', two, { status: 207, depth: '0', body: multistatus([calendarResponse(`${CAL_LAYOUT.home}other/`, { name: 'Other' }), calendarResponse(two, { name: 'Two' })]) });
          x.answer('PROPFIND', none, { status: 207, depth: '0', body: multistatus([calendarResponse(`${CAL_LAYOUT.home}x/`, { name: 'X' }), calendarResponse(`${CAL_LAYOUT.home}y/`, { name: 'Y' })]) });
        },
      });
      eq(await probed(c, AT_CAL_ESCAPED), { local: AT_CAL_ESCAPED, name: 'Lone', color: null, order: null, readOnly: false, sharedByProps: false }, 'a lone response spelled @ for a %40 probe');
      eq((await probed(c, two)).name, 'Two', 'the response naming the path, not the first');
      const e = await rejects(c.probeCalendar(none), 'not_found', 'bare', 'several responses, none naming the path');
      check(!w.raisedBelow().includes(e), 'the not_found is the connector\'s own');
    }),
    def('cal.probe.not-found', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq((await probed(c, HOME_CAL)).name, 'Home', 'an event calendar');
      for (const p of [`${CAL_LAYOUT.home}plain/`, `${CAL_LAYOUT.home}inbox/`, `${CAL_LAYOUT.home}todo/`]) {
        const e = await rejects(c.probeCalendar(p), 'not_found', 'bare', `probeCalendar(${p})`);
        check(!w.raisedBelow().includes(e), `probeCalendar(${p}): the not_found is the connector's own`);
      }
      await rejectsFromBelow(w, c.probeCalendar(`${CAL_LAYOUT.home}missing/`), 'not_found', null, 'a missing collection');
    }),
    def('cal.probe.invalid-after-home', async () => {
      const { c, w } = await open(t);
      await rejects(c.probeCalendar(''), 'invalid_input', { field: 'calendarId' }, 'probeCalendar(\'\')');
      eq(wire(w), DISCOVERY, 'the home was acquired before the refusal, and no probe was sent');
      for (const bad of [E1, `${CAL_LAYOUT.staleHome}home/`, CAL_LAYOUT.home, `${HOME_CAL}../work/`]) {
        await rejects(c.probeCalendar(bad), 'invalid_input', { field: 'calendarId' }, `probeCalendar(${bad})`);
      }
      eq(wire(w), DISCOVERY, 'no probe for an invalid path');
      eq((await probed(c, WORK_CAL)).name, 'Work', 'a valid probe on the same instance');
    }),
  ];
}

function queryCases(t: Target): ConformanceCase[] {
  const answered = (responses: readonly string[]) => (w: CalendarConformanceWorld): void => {
    w.answer('REPORT', HOME_CAL, { status: 207, body: multistatus(responses) });
  };
  return [
    def('cal.query.request', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const got = await queried(c, HOME_CAL);
      const e1 = w.storedEvent(E1) ?? fail('E1 is seeded');
      eq(got.map((r) => r.local), [E1, E2, CANARY_PATH], 'the resources of home/');
      eq(got[0], { local: E1, etag: e1.etag, ics: INVITE }, 'E1 as queried');
      eq(wire(w), [`REPORT ${CAL_LAYOUT.homeHost}${HOME_CAL} d1`], 'one REPORT');
      const r = w.requests()[0] ?? fail('no REPORT');
      eq(header(r, 'content-type'), 'application/xml; charset=utf-8', 'the REPORT\'s Content-Type');
      for (const part of ['calendar-query', 'getetag', 'calendar-data', 'name="VCALENDAR"', 'name="VEVENT"', 'time-range', 'start="20261116T000000Z"', 'end="20261123T000000Z"']) {
        check(r.body.includes(part), `the REPORT body holds ${part}: ${r.body}`);
      }
    }),
    def('cal.query.server-order-repeats', async () => {
      const { c } = await open(t, { cache: VALID_HOME, setup: answered([eventResponse(E2, 'A'), eventResponse(E1, 'B'), eventResponse(E2, 'C')]) });
      eq((await queried(c, HOME_CAL)).map((r) => [r.local, r.ics]), [[E2, 'A'], [E1, 'B'], [E2, 'C']], 'server order, the repeat kept');
    }),
    def('cal.query.filters', async () => {
      const { c } = await open(t, {
        cache: VALID_HOME,
        setup: answered([
          eventResponse(HOME_CAL, 'collection'), eventResponse(W1, 'sibling'), eventResponse(`${HOME_CAL}sub/n.ics`, 'nested'),
          eventResponse(`${HOME_CAL}note.txt`, 'not ics'), eventResponse(`https://evil.example${HOME_CAL}F.ics`, 'foreign'),
          eventResponse(`${HOME_CAL}nodata.ics`, null), eventResponse(`${HOME_CAL}ok.ics`, 'K'),
          eventResponse(`https://${CAL_LAYOUT.homeHost}${HOME_CAL}abs.ics`, 'ABS'), eventResponse(`${HOME_CAL}UP.ICS`, 'UP'),
        ]),
      });
      eq((await queried(c, HOME_CAL)).map((r) => [r.local, r.ics]), [[`${HOME_CAL}ok.ics`, 'K'], [`${HOME_CAL}abs.ics`, 'ABS'], [`${HOME_CAL}UP.ICS`, 'UP']],
        'only direct .ics children with data');
    }),
    def('cal.query.data-untrimmed', async () => {
      const padded = `  ${C(10)}BEGIN:VCALENDAR${C(10)}END:VCALENDAR${C(10)}  `;
      const { c } = await open(t, { cache: VALID_HOME, setup: answered([eventResponse(E1, padded), eventResponse(E2, '')]) });
      eq((await queried(c, HOME_CAL)).map((r) => r.ics), [padded, ''], 'calendar-data as received');
    }),
    def('cal.query.etags', async () => {
      const { c } = await open(t, {
        cache: VALID_HOME,
        setup: answered([eventResponse(`${HOME_CAL}a.ics`, 'A', '"s1"'), eventResponse(`${HOME_CAL}b.ics`, 'B', 'W/"w1"'), eventResponse(`${HOME_CAL}c.ics`, 'C', null)]),
      });
      eq((await queried(c, HOME_CAL)).map((r) => r.etag), ['"s1"', '"w1"', null], 'strong, strengthened, absent');
    }),
    def('cal.query.not-found', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq((await queried(c, WORK_CAL)).map((r) => r.local), [W1], 'a query of work/');
      await rejectsFromBelow(w, c.queryEvents(`${CAL_LAYOUT.home}missing/`, START, END), 'not_found', null, 'a query of a missing collection');
    }),
    def('cal.skipped-once', async () => {
      const { c, w } = await open(t, {
        cache: VALID_HOME,
        setup: (x) => {
          x.answer('PROPFIND', CAL_LAYOUT.home, { status: 207, depth: '1', body: multistatus([BAD_HREF(1), calendarResponse(HOME_CAL, { name: 'Home' }), BAD_HREF(2)]) });
          answered([BAD_HREF(3), eventResponse(`${HOME_CAL}ok.ics`, 'K')])(x);
        },
      });
      eq((await listing(c)).map((e) => e.local), [HOME_CAL], 'the listing without the malformed hrefs');
      eq((await queried(c, HOME_CAL)).map((r) => r.local), [`${HOME_CAL}ok.ics`], 'the query without the malformed href');
      eq((await probed(c, WORK_CAL)).name, 'Work', 'a probe without malformed hrefs');
      eq(skipAttempts(w), [{ route: 'home-list', count: '2' }, { route: 'events-query', count: '1' }], 'skip_malformed events attempted, one per response with skips');
      const lines = skipLines(w) as Record<string, unknown>[];
      eq(lines.map((l) => [l.level, l.event, l.reason, l.count]), [['warn', 'upstream', 'href_skipped', 2], ['warn', 'upstream', 'href_skipped', 1]], 'href_skipped lines');
      for (const l of lines) check(l.cid === undefined && l.connector === undefined && l.route === undefined, `the href_skipped line carries no call id, connector or route: ${JSON.stringify(l)}`);
      const d = await open(t, { setup: (x) => x.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([BAD_HREF(9), PRINCIPAL_RESPONSE]) }) });
      eq((await listing(d.c)).length, STANDARD_LISTING.length, 'discovery past a malformed href');
      eq(skipAttempts(d.w), [{ route: 'principal', count: '1' }], 'the discovery response\'s skip_malformed event');
    }),
  ];
}

function snapshotCases(t: Target): ConformanceCase[] {
  return [
    def('cal.snapshot.one-get', async () => {
      const text = ics('UNI', `caf${C(0xe9)} ${C(0x1f600)} ${C(0x4e2d)}`);
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => { x.putEvent(E2, text); } });
      eq(await c.snapshot(E1), null, 'snapshot(E1) answers null');
      const r = w.requests()[0] ?? fail('no GET');
      eq(wire(w), [`GET ${CAL_LAYOUT.homeHost}${E1}`], 'one GET');
      eq(r.headers.filter(([k]) => k === 'if-match' || k === 'if-none-match' || k === 'depth').length, 0, 'no conditional or Depth header on the GET');
      eq(w.snapshot(), {
        route: 'event-get', item: 'E1.ics', owner: 'home', host: CAL_LAYOUT.homeHost, collection: '/123/calendars/home', path: E1,
        etag: w.storedEvent(E1)?.etag ?? null, backedUp: false,
      }, 'the recorded snapshot');
      eq(w.snapshotText(), INVITE, 'the recorded text');
      eq(await c.snapshot(E3), null, 'snapshot of an event in a@b/');
      eq([w.snapshot()?.owner, w.snapshot()?.collection, w.snapshot()?.path], ['a@b', '/123/calendars/a@b', E3], 'the raw collection and path');
      await c.snapshot(E2);
      eq(w.snapshotText(), text, 'non-ASCII text recorded exactly');
    }),
    def('cal.snapshot.no-tag', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('GET', E2, { status: 200, body: 'NO TAG' }) });
      eq(await c.snapshot(E2), null, 'snapshot without an ETag');
      eq([w.snapshot()?.item, w.snapshot()?.etag, w.snapshotText()], ['E2.ics', null, 'NO TAG'], 'recorded with a null tag');
      w.etagStyle('weak-get');
      await c.snapshot(E1);
      eq(w.snapshot()?.etag, w.storedEvent(E1)?.etag, 'a weak GET tag recorded in strong form');
    }),
    def('cal.snapshot.not-found', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      await rejectsFromBelow(w, c.snapshot(`${HOME_CAL}missing.ics`), 'not_found', null, 'a GET of a missing event');
      eq(w.snapshot(), null, 'nothing recorded');
      await c.snapshot(E2);
      eq(w.snapshot()?.item, 'E2.ics', 'a later snapshot recorded');
    }),
  ];
}

function createCases(t: Target): ConformanceCase[] {
  const created = async (c: CalendarConnector, calendar: string, uid: string, text: string): Promise<{ local: string; etag: string | null }> =>
    parsed(CalCreatedDto, await method(c, 'createEvent')(calendar, uid, text), `createEvent(${calendar}, ${uid})`);
  return [
    def('cal.create.request', async () => {
      const text = ics(UID, `caf${C(0xe9)} ${C(0xd800)} end`);
      const onWire = ics(UID, `caf${C(0xe9)} ${C(0xfffd)} end`);
      const { c, w } = await open(t, { cache: VALID_HOME });
      w.decide({ allowed: [], mode: 'write', notify: false });
      const got = await created(c, HOME_CAL, UID, text);
      const stored = w.storedEvent(NEW_PATH) ?? fail('the event was not created');
      eq(got, { local: NEW_PATH, etag: stored.etag }, 'the created path and the PUT\'s tag');
      eq(wire(w), [`PUT ${CAL_LAYOUT.homeHost}${NEW_PATH}`], 'one PUT, no lookup');
      const r = w.requests()[0] ?? fail('no PUT');
      eq([header(r, 'if-none-match'), header(r, 'if-match'), header(r, 'content-type')], ['*', null, 'text/calendar; charset=utf-8'], 'the PUT\'s headers');
      eq(r.body, onWire, 'the body as UTF-8 bytes (a lone surrogate as U+FFFD)');
      eq(stored.body, onWire, 'the stored body');
    }),
    def('cal.create.uid-rule', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      w.decide({ allowed: [], mode: 'write', notify: false });
      for (const bad of [UID.toLowerCase(), UID.slice(1), `${UID}A`, `${UID.slice(0, 35)}/`, `${UID.slice(0, 35)}G`, '']) {
        await rejects(method(c, 'createEvent')(HOME_CAL, bad, ics('X', 'Bad')), 'internal', 'bare', `createEvent with the UID ${JSON.stringify(bad)}`);
      }
      eq(wire(w), [], 'no request for a bad UID');
      eq((await created(c, HOME_CAL, UID, ics(UID, 'Good'))).local, NEW_PATH, 'a valid UID');
      eq(wire(w).length, 1, 'one request for the valid UID');
    }),
    def('cal.create.etag-lookup', async () => {
      const a = await open(t, { cache: VALID_HOME, setup: (x) => x.omitPutEtag(true) });
      a.w.decide({ allowed: [], mode: 'write', notify: false });
      const got = await created(a.c, HOME_CAL, UID, ics(UID, 'No tag'));
      eq(got.etag, a.w.storedEvent(NEW_PATH)?.etag ?? 'missing', 'the looked-up tag');
      eq(wire(a.w), [`PUT ${CAL_LAYOUT.homeHost}${NEW_PATH}`, `PROPFIND ${CAL_LAYOUT.homeHost}${NEW_PATH} d0`], 'the PUT, then one getetag PROPFIND');
      check((a.w.requests()[1]?.body ?? '').includes('getetag'), 'the lookup asks getetag');
      const b = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('PUT', NEW_PATH, { status: 201, headers: { ETag: '' } }) });
      b.w.decide({ allowed: [], mode: 'write', notify: false });
      eq((await created(b.c, HOME_CAL, UID, ics(UID, 'Empty tag'))).etag, '', 'an empty ETag header kept');
      eq(wire(b.w).length, 1, 'no lookup after an empty header');
      const f = await open(t, { cache: VALID_HOME, setup: (x) => { x.omitPutEtag(true); x.fault({ method: 'PROPFIND', path: NEW_PATH, status: 404 }); } });
      f.w.decide({ allowed: [], mode: 'write', notify: false });
      eq(await created(f.c, HOME_CAL, UID, ics(UID, 'Lookup fails')), { local: NEW_PATH, etag: null }, 'a failed lookup gives null');
    }),
    def('cal.create.never-overwrites', async () => {
      const existing = ics(UID, 'Existing');
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => { x.putEvent(NEW_PATH, existing); } });
      w.decide({ allowed: [], mode: 'write', notify: false });
      await rejectsFromBelow(w, method(c, 'createEvent')(HOME_CAL, UID, ics(UID, 'Overwrite?')), 'conflict', null, 'a create on an existing path');
      eq(wire(w), [`PUT ${CAL_LAYOUT.homeHost}${NEW_PATH}`], 'one PUT, no retry, no lookup');
      eq(header(w.requests()[0] ?? fail('no PUT'), 'if-none-match'), '*', 'If-None-Match: *');
      eq(w.storedEvent(NEW_PATH)?.body, existing, 'the existing event unchanged');
    }),
  ];
}

async function put(c: CalendarConnector, path: string, text: string, etag: string): Promise<{ etag: string | null }> {
  return parsed(CalPutDto, await method(c, 'putEvent')(path, text, etag), `putEvent(${path})`);
}
const PLAIN_EDITED = (uid: string): string => ics(uid, 'Edited');

function writeCases(t: Target): ConformanceCase[] {
  return [
    def('cal.put.sent', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E1);
      const got = await put(c, E1, EDITED, tag);
      const stored = w.storedEvent(E1) ?? fail('E1 vanished');
      eq([got.etag, stored.body], [stored.etag, EDITED], 'the new tag and the stored body');
      eq(wire(w), [`GET ${CAL_LAYOUT.homeHost}${E1}`, `PUT ${CAL_LAYOUT.homeHost}${E1}`], 'the GET, then one PUT');
      const r = writes(w)[0] ?? fail('no PUT');
      eq([header(r, 'if-match'), header(r, 'if-none-match'), header(r, 'content-type'), r.body], [tag, null, 'text/calendar; charset=utf-8', EDITED], 'the PUT');
      const n = await open(t, { cache: VALID_HOME, setup: (x) => x.omitPutEtag(true) });
      const tag2 = await readForWrite(n.c, n.w, E1);
      eq((await put(n.c, E1, EDITED, tag2)).etag, n.w.storedEvent(E1)?.etag ?? 'missing', 'the looked-up tag after a PUT without ETag');
      eq(wire(n.w), [`GET ${CAL_LAYOUT.homeHost}${E1}`, `PUT ${CAL_LAYOUT.homeHost}${E1}`, `PROPFIND ${CAL_LAYOUT.homeHost}${E1} d0`], 'GET, PUT, getetag PROPFIND');
    }),
    def('cal.put.tag-forms', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E1);
      await put(c, E1, EDITED, `W/${tag}`);
      eq(header(writes(w)[0] ?? fail('no PUT'), 'if-match'), tag, 'putEvent sends the strong form');
      const d = await open(t, { cache: VALID_HOME });
      const tag2 = await readForWrite(d.c, d.w, E2, []);
      eq(await method(d.c, 'deleteEvent')(E2, `W/${tag2}`), null, 'deleteEvent answers null');
      eq(header(writes(d.w)[0] ?? fail('no DELETE'), 'if-match'), tag2, 'deleteEvent sends the strong form');
    }),
    def('cal.put.empty-or-wildcard', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E1);
      for (const bad of ['', '*', ' * ']) {
        await rejects(method(c, 'putEvent')(E1, EDITED, bad), 'internal', 'bare', `putEvent with the tag ${JSON.stringify(bad)}`);
        await rejects(method(c, 'deleteEvent')(E1, bad), 'internal', 'bare', `deleteEvent with the tag ${JSON.stringify(bad)}`);
      }
      eq(writes(w), [], 'nothing written');
      await put(c, E1, EDITED, tag);
      eq(writes(w).length, 1, 'the write with the snapshot\'s tag is sent');
    }),
    def('cal.delete.sent', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E2, []);
      eq(await method(c, 'deleteEvent')(E2, tag), null, 'deleteEvent answers null');
      eq(wire(w), [`GET ${CAL_LAYOUT.homeHost}${E2}`, `DELETE ${CAL_LAYOUT.homeHost}${E2}`], 'the GET, then one DELETE');
      const r = writes(w)[0] ?? fail('no DELETE');
      eq([header(r, 'if-match'), r.body], [tag, ''], 'the DELETE');
      eq(w.storedEvent(E2), null, 'the event is gone');
    }),
    def('cal.conflict-412', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E1);
      w.putEvent(E1, INVITE);                       // the event changed on the server after the read
      await rejectsFromBelow(w, method(c, 'putEvent')(E1, EDITED, tag), 'conflict', null, 'a PUT over a changed event');
      eq(writes(w).length, 1, 'one PUT, no retry');
      eq(wire(w).filter((x) => x.startsWith('PROPFIND')), [], 'no entity-tag lookup');
      eq(w.storedEvent(E1)?.body, INVITE, 'the event unchanged');
      const d = await open(t, { cache: VALID_HOME });
      const tag2 = await readForWrite(d.c, d.w, E2, []);
      d.w.putEvent(E2, PLAIN_EDITED('E2'));
      await rejectsFromBelow(d.w, method(d.c, 'deleteEvent')(E2, tag2), 'conflict', null, 'a DELETE of a changed event');
      eq(writes(d.w).length, 1, 'one DELETE, no retry');
    }),
  ];
}

function refusalCases(t: Target): ConformanceCase[] {
  const refused = async (w: CalendarConformanceWorld, p: Promise<unknown>, reason: string, what: string): Promise<void> => {
    await rejectsFromBelow(w, p, 'internal', { reason }, what);
  };
  return [
    def('cal.refuse.no-snapshot', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      w.decide({ allowed: INVITE_ALLOWED, mode: 'write', notify: false });
      const tag = w.storedEvent(E1)?.etag ?? fail('E1 is seeded');
      await refused(w, method(c, 'putEvent')(E1, EDITED, tag), 'snapshot_missing', 'a PUT without a snapshot');
      await refused(w, method(c, 'deleteEvent')(E1, tag), 'snapshot_missing', 'a DELETE without a snapshot');
      eq(w.requests(), [], 'nothing sent');
    }),
    def('cal.refuse.other-item-or-owner', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E1);
      await refused(w, method(c, 'putEvent')(E2, EDITED, tag), 'snapshot_missing', 'a PUT of another item');
      await refused(w, method(c, 'putEvent')(`${WORK_CAL}E1.ics`, EDITED, tag), 'snapshot_missing', 'a PUT of the same name in another calendar');
      await refused(w, method(c, 'deleteEvent')(E2, tag), 'snapshot_missing', 'a DELETE of another item');
      eq(writes(w), [], 'nothing written');
      await put(c, E1, EDITED, tag);
      eq(writes(w).length, 1, 'the snapshot\'s own item is written');
    }),
    def('cal.refuse.other-host', async () => {
      const { c, w, h } = await open(t, { cache: VALID_HOME });
      await h.http({ route: 'event-get', method: 'GET', host: CAL_LAYOUT.otherHost, path: E1 });
      eq(w.snapshot()?.host, CAL_LAYOUT.otherHost, 'a snapshot read on another partition');
      w.decide({ allowed: INVITE_ALLOWED, mode: 'write', notify: false });
      check(w.backup(), 'backed up');
      const tag = w.snapshot()?.etag ?? fail('no tag');
      await refused(w, method(c, 'putEvent')(E1, EDITED, tag), 'snapshot_missing', 'a PUT on the home host after a snapshot on another host');
      eq(writes(w), [], 'nothing written');
      const again = await readForWrite(c, w, E1);
      await put(c, E1, EDITED, again);
      eq(writes(w).map((r) => r.host), [CAL_LAYOUT.homeHost], 'written after a snapshot on the home host');
    }),
    def('cal.refuse.other-collection-spelling', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E3, []);
      await refused(w, method(c, 'putEvent')(`${AT_CAL_ESCAPED}E3.ics`, PLAIN_EDITED('E3'), tag), 'snapshot_missing', 'a PUT of the %40 spelling');
      eq(writes(w), [], 'nothing written');
      await put(c, E3, PLAIN_EDITED('E3'), tag);
      eq(writes(w).map((r) => r.path), [E3], 'written under the raw spelling that was read');
    }),
    def('cal.refuse.other-tag', async () => {
      const ok = await open(t, { cache: VALID_HOME });
      const good = await readForWrite(ok.c, ok.w, E1);
      await put(ok.c, E1, EDITED, good);
      const { c, w } = await open(t, { cache: VALID_HOME });
      await readForWrite(c, w, E1);
      await refused(w, method(c, 'putEvent')(E1, EDITED, '"another-version"'), 'snapshot_missing', 'a PUT naming another version');
      await refused(w, method(c, 'deleteEvent')(E1, '"another-version"'), 'snapshot_missing', 'a DELETE naming another version');
      const n = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('GET', E2, { status: 200, body: ics('E2', 'Plain') }) });
      eq(await n.c.snapshot(E2), null, 'a snapshot without a tag');
      n.w.decide({ allowed: [], mode: 'write', notify: false });
      check(n.w.backup(), 'backed up');
      await refused(n.w, method(n.c, 'putEvent')(E2, PLAIN_EDITED('E2'), '"e2"'), 'snapshot_missing', 'a PUT after a snapshot without a tag');
      eq([...writes(w), ...writes(n.w)], [], 'nothing written');
    }),
    def('cal.refuse.no-backup', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq(await c.snapshot(E1), null, 'snapshot(E1)');
      w.decide({ allowed: INVITE_ALLOWED, mode: 'write', notify: false });
      const tag = w.snapshot()?.etag ?? fail('no tag');
      await refused(w, method(c, 'putEvent')(E1, EDITED, tag), 'backup_missing', 'a PUT before the backup');
      await refused(w, method(c, 'deleteEvent')(E1, tag), 'backup_missing', 'a DELETE before the backup');
      eq(writes(w), [], 'nothing written');
      check(w.backup(), 'backed up');
      await put(c, E1, EDITED, tag);
      eq(writes(w).length, 1, 'written after the backup');
    }),
    def('cal.refuse.attendee', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E1, ['boss@example.com']);
      await rejectsFromBelow(w, method(c, 'putEvent')(E1, EDITED, tag), 'gate_refused', { reason: 'participant_mismatch' }, 'a PUT naming an attendee outside the decision');
      const n = await open(t, { cache: VALID_HOME });
      await rejectsFromBelow(n.w, method(n.c, 'createEvent')(HOME_CAL, UID, ics(UID, 'Undecided')), 'internal', { reason: 'gate_missing' }, 'a create with no decision recorded');
      eq([...writes(w), ...writes(n.w)], [], 'nothing written');
      n.w.decide({ allowed: [], mode: 'write', notify: false });
      await method(n.c, 'createEvent')(HOME_CAL, UID, ics(UID, 'Decided'));
      eq(writes(n.w).length, 1, 'the create is sent once the decision is recorded');
    }),
    def('cal.refuse.read-call', async () => {
      const { c, w } = await open(t, { mode: 'read', cache: VALID_HOME });
      eq(await c.snapshot(E1), null, 'a snapshot in a read call');
      const tag = w.snapshot()?.etag ?? fail('no tag');
      await rejects(method(c, 'putEvent')(E1, EDITED, tag), 'internal', { reason: 'read_session' }, 'putEvent in a read call');
      await rejects(method(c, 'createEvent')(HOME_CAL, UID, ics(UID, 'Read')), 'internal', { reason: 'read_session' }, 'createEvent in a read call');
      await rejects(method(c, 'deleteEvent')(E1, tag), 'internal', { reason: 'read_session' }, 'deleteEvent in a read call');
      eq(wire(w), [`GET ${CAL_LAYOUT.homeHost}${E1}`], 'only the GET was sent');
    }),
    def('cal.requests.declared', async () => {
      const { c, w } = await open(t);
      await listing(c);
      await probed(c, HOME_CAL);
      await queried(c, HOME_CAL);
      await container(c, E1);
      const tag = await readForWrite(c, w, E1);
      await put(c, E1, EDITED, tag);
      w.decide({ allowed: [], mode: 'write', notify: false });
      await method(c, 'createEvent')(HOME_CAL, UID, ics(UID, 'New'));
      const tag2 = await readForWrite(c, w, E2, []);
      await method(c, 'deleteEvent')(E2, tag2);
      const named = w.connectorRequests();
      eq(named.map((r) => r.route), ['principal', 'home-set', 'home-list', 'calendar-probe', 'events-query', 'event-get', 'event-put', 'event-create', 'event-get', 'event-delete'],
        'the declared routes, in order');
      eq(named.map((r) => r.host), [CAL_LAYOUT.entryHost, CAL_LAYOUT.entryHost, ...Array.from({ length: 8 }, () => CAL_LAYOUT.homeHost)], 'every request names its host');
      eq(w.requests().map((r) => `${r.method} ${r.host}${r.path}`), named.map((r) => `${r.method} ${r.host ?? ''}${r.path}`), 'every request reached the server as named');
    }),
  ];
}

function redirectCases(t: Target): ConformanceCase[] {
  return [
    def('cal.redirect.partition', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E1);
      w.redirect({ host: CAL_LAYOUT.homeHost, path: E1, to: `https://${CAL_LAYOUT.otherHost}${E1}`, status: 307, times: 1 });
      await put(c, E1, EDITED, tag);
      eq(writes(w).map((r) => `${r.method} ${r.host}${r.path}`), [`PUT ${CAL_LAYOUT.homeHost}${E1}`, `PUT ${CAL_LAYOUT.otherHost}${E1}`], 'followed to the other partition');
      eq(w.storedEvent(E1)?.body, EDITED, 'the write landed');
    }),
    def('cal.redirect.other-path', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, E1);
      const e2 = w.storedEvent(E2) ?? fail('E2 is seeded');
      w.redirect({ host: CAL_LAYOUT.homeHost, path: E1, to: `https://${CAL_LAYOUT.otherHost}${E2}`, status: 307, times: 1 });
      await rejectsFromBelow(w, method(c, 'putEvent')(E1, EDITED, tag), 'upstream_unavailable', { reason: 'redirect_rejected' }, 'a PUT redirected to another path');
      eq(writes(w).map((r) => `${r.method} ${r.host}${r.path}`), [`PUT ${CAL_LAYOUT.homeHost}${E1}`], 'nothing sent to the other path');
      eq([w.storedEvent(E1)?.body, w.storedEvent(E2)?.body], [INVITE, e2.body], 'neither event changed');
    }),
  ];
}

function errorCases(t: Target): ConformanceCase[] {
  return [
    def('cal.errors.below-identity', async () => {
      const a = await open(t, { setup: (x) => x.failAuth() });
      await rejectsFromBelow(a.w, a.c.listCalendars(), 'upstream_auth_failed', null, 'a 401 during discovery');
      const b = await open(t, { cache: VALID_HOME, setup: (x) => x.fault({ method: 'PUT', status: 413 }) });
      b.w.decide({ allowed: [], mode: 'write', notify: false });
      await rejectsFromBelow(b.w, method(b.c, 'createEvent')(HOME_CAL, UID, ics(UID, 'Large')), 'too_large', null, 'a 413 on a create');
      const big = new Uint8Array(8 * 1024 * 1024 + 1).fill(0x41);
      const o = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('GET', E2, { status: 200, body: big }) });
      await rejectsFromBelow(o.w, o.c.snapshot(E2), 'too_large', null, 'an answer over the response limit');
      const d = await open(t, { cache: VALID_HOME, deadlineMs: 0 });
      await rejectsFromBelow(d.w, d.c.probeCalendar(WORK_CAL), 'upstream_unavailable', { reason: 'deadline' }, 'a request after the deadline');
      eq(d.w.requests(), [], 'nothing sent after the deadline');
    }),
    def('cal.errors.vocabulary', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('REPORT', WORK_CAL, { status: 207, body: 'this is not xml' }) });
      w.decide({ allowed: [], mode: 'write', notify: false });
      const received: unknown[] = [];
      const expectErr = async (p: Promise<unknown>, code: string, detail: Readonly<Record<string, unknown>> | 'bare' | null, what: string): Promise<void> => {
        received.push(await rejects(p, code, detail, what));
      };
      await expectErr(c.containerOf(''), 'invalid_input', { field: 'eventId' }, 'containerOf(\'\')');
      await expectErr(c.probeCalendar(''), 'invalid_input', { field: 'calendarId' }, 'probeCalendar(\'\')');
      await expectErr(c.probeCalendar(`${CAL_LAYOUT.home}plain/`), 'not_found', 'bare', 'probe of a plain collection');
      await expectErr(c.queryEvents(WORK_CAL, START, END), 'upstream_unavailable', null, 'a query answered with malformed XML');
      await expectErr(c.queryEvents(`${CAL_LAYOUT.home}missing/`, START, END), 'not_found', null, 'a query of a missing collection');
      await expectErr(method(c, 'createEvent')(HOME_CAL, 'bad', ics('X', 'X')), 'internal', 'bare', 'a bad UID');
      await expectErr(method(c, 'putEvent')(E1, EDITED, ''), 'internal', 'bare', 'an empty tag');
      const d = await open(t, { setup: (x) => x.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([`<d:response><d:href>/</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`]) }) });
      received.push(await rejects(d.c.listCalendars(), 'upstream_unavailable', { reason: 'principal_missing' }, 'discovery without a principal'));
      const raw = [...w.connectorAnswers(), ...d.w.connectorAnswers()].filter((x) => x.threw);
      eq(raw.length, received.length, 'every failed call threw once in the connector');
      const below = [...w.raisedBelow(), ...d.w.raisedBelow()];
      for (let i = 0; i < raw.length; i++) {
        const r = raw[i]?.value;
        const got = received[i];
        if (below.includes(r)) {
          check(got === r, `${raw[i]?.method}: an error raised below reaches the category as the same object`);
          continue;
        }
        const pr = CalendarConnectorErrorDto.safeParse({ code: r instanceof BridgeError ? r.code : null, detail: r instanceof BridgeError ? { ...r.detail } : null });
        check(r instanceof BridgeError && pr.success, `${raw[i]?.method}: the connector raised an error outside the calendar vocabulary: ${describeThrown(r)}`);
        eq(got instanceof BridgeError ? [got.code, { ...got.detail }] : null, [r.code, { ...r.detail }], `${raw[i]?.method}: the category receives the same code and detail`);
      }
    }),
    def('cal.caps', async () => {
      const seg = 'L'.repeat(2048 - CAL_LAYOUT.home.length - 1);
      const longPath = `${CAL_LAYOUT.home}${seg}/`;
      const { c } = await open(t, {
        cache: VALID_HOME,
        setup: (w) => w.answer('PROPFIND', CAL_LAYOUT.home, { status: 207, depth: '1', body: multistatus([calendarResponse(longPath, { name: 'N'.repeat(250) })]) }),
      });
      const got = await listing(c);
      const first = got[0] ?? fail('the long calendar is listed');
      eq([first.local.length, first.name.length], [2048, 200], 'the path and the name at their caps');
      check(!CalendarEntryListDto.safeParse([{ ...first, name: `${first.name}N` }]).success, 'the schema refuses a 201-character name');
      check(!CalendarEntryListDto.safeParse([{ ...first, local: `${CAL_LAYOUT.home}L${seg}/` }]).success, 'the schema refuses a 2,049-character path');
    }),
    def('cal.canary', async () => {
      const cached = homeValue(CAL_LAYOUT.home, `,"note":"${CANARY_CACHE}"`);
      const { c, w, h } = await open(t, {
        cache: cached,
        setup: (x) => x.answer('GET', CANARY_PATH, { status: 200, headers: { ETag: `"${CANARY_ETAG}"`, 'X-Note': CANARY_HEADER }, body: ics('CANARY', CANARY_SUMMARY) }),
      });
      const errors: unknown[] = [];
      const attempt = async (p: Promise<unknown>): Promise<void> => {
        try {
          await p;
        } catch (e) {
          errors.push(e);
        }
      };
      // The canary data must really pass through the connector: these succeed and carry it.
      check((await listing(c)).some((e) => e.name === CANARY_CALNAME), 'the canary calendar is listed');
      check((await queried(c, HOME_CAL)).some((r) => r.local === CANARY_PATH && r.ics.includes(CANARY_SUMMARY)), 'the canary event is queried');
      eq(await c.snapshot(CANARY_PATH), null, 'snapshot of the canary event');
      check(w.snapshot()?.etag === `"${CANARY_ETAG}"`, 'the canary tag was recorded');
      // Then error paths, with canaries in the arguments as well.
      await attempt(c.containerOf(`${HOME_CAL}${CANARY_EVENT}.txt`));
      await attempt(c.probeCalendar(`${CAL_LAYOUT.home}${CANARY_EVENT}/`));
      await attempt(c.queryEvents(`${CAL_LAYOUT.home}${CANARY_EVENT}/`, START, END));
      await attempt(c.snapshot(`${HOME_CAL}${CANARY_EVENT}x.ics`));
      await attempt(method(c, 'putEvent')(E2, ics('E2', CANARY_SUMMARY), `"${CANARY_ETAG}"`));
      await attempt(method(c, 'putEvent')(CANARY_PATH, ics('CANARY', CANARY_BODY), CANARY_ETAG));
      await attempt(method(c, 'deleteEvent')(CANARY_PATH, `"${CANARY_ETAG}"`));
      await attempt(method(c, 'createEvent')(HOME_CAL, CANARY_EVENT, ics(CANARY_EVENT, CANARY_SUMMARY)));
      await attempt(h.http({ route: 'event-get', method: 'GET', host: 'evil.example', path: CANARY_PATH }));
      check(errors.length >= 8, `the error paths failed (${errors.length})`);
      const canaries = w.canaries();
      for (const k of CALENDAR_CANARIES) check(canaries.includes(k), `the world plants the canary ${k}`);
      noCanary(w.logLines(), canaries, 'a log line');
      noCanary(w.connectorLogAttempts(), canaries, 'an attempted connector log event');
      noCanary(w.consoleLines(), canaries, 'a console line');
      const text = (e: unknown): string => (e instanceof Error ? `${e.name} ${e.message} ${show(e instanceof BridgeError ? e.detail : null)}` : String(e));
      noCanary(errors.map(text), canaries, 'a thrown error');
      noCanary(w.connectorAnswers().filter((a) => a.threw).map((a) => text(a.value)), canaries, 'an error the connector threw');
    }),
  ];
}

/** The calendar PROPFIND body of the listing and the probe, as today's code sends it (written out here, not imported, so
 *  a connector that builds another body fails). */
const CALENDAR_PROPFIND = '<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/" xmlns:ic="http://apple.com/ns/ical/">'
  + '<d:prop><d:resourcetype/><d:displayname/><cs:getctag/><c:supported-calendar-component-set/><d:current-user-privilege-set/>'
  + '<ic:calendar-color/><ic:calendar-order/><cs:invite/><cs:publish-url/><cs:shared-url/><cs:source/></d:prop></d:propfind>';

/** The rejection `p` ends with (any value), checked to be one raised below the connector. */
async function failsFromBelow(w: CalendarConformanceWorld, p: Promise<unknown>, what: string): Promise<void> {
  let thrown: unknown = null;
  let resolved = false;
  try {
    await p;
    resolved = true;
  } catch (e) {
    thrown = e;
  }
  if (resolved) fail(`${what}: expected a failure, but the call succeeded`);
  check(w.raisedBelow().includes(thrown), `${what}: the error is not the one raised below the connector (${describeThrown(thrown)})`);
}
/** As failsFromBelow, without the identity check (the connector may raise it itself). */
async function failsAtAll(p: Promise<unknown>, what: string): Promise<void> {
  let resolved = false;
  try {
    await p;
    resolved = true;
  } catch {
    // expected
  }
  if (resolved) fail(`${what}: expected a failure, but the call succeeded`);
}

function boundaryCases(t: Target): ConformanceCase[] {
  const created = async (c: CalendarConnector, uid: string, text: string): Promise<{ local: string; etag: string | null }> =>
    parsed(CalCreatedDto, await method(c, 'createEvent')(HOME_CAL, uid, text), `createEvent(${HOME_CAL}, ${uid})`);
  const lookupAnswer = (path: string, responses: readonly string[]) => (x: CalendarConformanceWorld): void => {
    x.omitPutEtag(true);
    x.answer('PROPFIND', path, { status: 207, depth: '0', body: multistatus(responses) });
  };
  return [
    def('cal.list.request-body', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq(await listing(c), STANDARD_LISTING, 'the standard listing');
      eq((await probed(c, WORK_CAL)).name, 'Work', 'the probed calendar');
      eq(wire(w), [LISTING, `PROPFIND ${CAL_LAYOUT.homeHost}${WORK_CAL} d0`], 'the listing, then the probe');
      for (const r of w.requests()) {
        eq([header(r, 'depth'), header(r, 'content-type')], [r.path === CAL_LAYOUT.home ? '1' : '0', 'application/xml; charset=utf-8'], `the Depth and Content-Type of ${r.path}`);
        eq(r.body, CALENDAR_PROPFIND, `the PROPFIND body of ${r.path}`);
      }
    }),
    def('cal.list.sharing-served', async () => {
      const h = CAL_LAYOUT.home;
      const served: readonly CalendarWorldCalendarSeed[] = [
        cal(`${h}inv/`, { displayname: 'Invited', inviteUsers: ['guest@example.org'] }),
        cal(`${h}pub/`, { displayname: 'Published', publishUrl: 'webcal://example.org/published/1' }),
        cal(`${h}surl/`, { displayname: 'Shared url', sharedUrl: 'https://example.org/shared/1' }),
        cal(`${h}src/`, { displayname: 'Subscribed', source: 'https://example.org/feed.ics' }),
      ];
      const { c } = await open(t, { cache: VALID_HOME, setup: (w) => { for (const s of served) w.addCalendar(s); } });
      const listed = await listing(c);
      for (const s of served) {
        const e = listed.find((x) => x.local === s.path) ?? fail(`${s.path} is not listed`);
        eq([e.name, e.sharedByProps], [s.displayname, true], `the listing of ${s.path}`);
        eq((await probed(c, s.path)).sharedByProps, true, `the probe of ${s.path}`);
      }
      eq(listed.find((x) => x.local === HOME_CAL)?.sharedByProps, false, 'an unshared calendar beside them');
    }),
    def('cal.write.tag-strong', async () => {
      const a = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('PUT', NEW_PATH, { status: 201, headers: { ETag: 'W/"wk1"' } }) });
      a.w.decide({ allowed: [], mode: 'write', notify: false });
      eq(await created(a.c, UID, ics(UID, 'Weak')), { local: NEW_PATH, etag: '"wk1"' }, 'a create answered with a weak ETag header');
      const p = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('PUT', E2, { status: 204, headers: { ETag: 'W/"wk2"' } }) });
      const tag = await readForWrite(p.c, p.w, E2, []);
      eq(await put(p.c, E2, PLAIN_EDITED('E2'), tag), { etag: '"wk2"' }, 'an overwrite answered with a weak ETag header');
      const l = await open(t, { cache: VALID_HOME, setup: lookupAnswer(NEW_PATH, [eventResponse(NEW_PATH, null, 'W/"wk3"')]) });
      l.w.decide({ allowed: [], mode: 'write', notify: false });
      eq((await created(l.c, UID, ics(UID, 'Weak lookup'))).etag, '"wk3"', 'a weak getetag in the lookup');
    }),
    def('cal.write.lookup-first-tag', async () => {
      const other = `${HOME_CAL}other.ics`;
      const answerOf = (path: string): string[] => [eventResponse(other, null, null), eventResponse(other, null, '"first"'), eventResponse(path, null, '"own"')];
      const a = await open(t, { cache: VALID_HOME, setup: lookupAnswer(NEW_PATH, answerOf(NEW_PATH)) });
      a.w.decide({ allowed: [], mode: 'write', notify: false });
      eq(await created(a.c, UID, ics(UID, 'Lookup')), { local: NEW_PATH, etag: '"first"' }, 'createEvent: the first non-null tag of the lookup');
      const p = await open(t, { cache: VALID_HOME, setup: lookupAnswer(E2, answerOf(E2)) });
      const tag = await readForWrite(p.c, p.w, E2, []);
      eq(await put(p.c, E2, PLAIN_EDITED('E2'), tag), { etag: '"first"' }, 'putEvent: the first non-null tag of the lookup');
      eq(wire(p.w), [`GET ${CAL_LAYOUT.homeHost}${E2}`, `PUT ${CAL_LAYOUT.homeHost}${E2}`, `PROPFIND ${CAL_LAYOUT.homeHost}${E2} d0`], 'GET, PUT, one lookup');
    }),
    def('cal.ids.invalid-after-home', async () => {
      const stale = `${CAL_LAYOUT.staleHome}home/`;
      const calls: readonly (readonly [string, string, (c: CalendarConnector, p: string) => Promise<unknown>, string])[] = [
        ['queryEvents', 'calendarId', (c, p) => c.queryEvents(p, START, END), stale],
        ['snapshot', 'eventId', (c, p) => c.snapshot(p), `${HOME_CAL}note.txt`],
        ['createEvent', 'eventId', (c, p) => method(c, 'createEvent')(p, UID, ics(UID, 'X')), stale],
        ['putEvent', 'eventId', (c, p) => method(c, 'putEvent')(p, EDITED, '"t1"'), `${HOME_CAL}../E1.ics`],
        ['deleteEvent', 'eventId', (c, p) => method(c, 'deleteEvent')(p, '"t1"'), HOME_CAL],
      ];
      for (const [name, field, run, bad] of calls) {
        const { c, w } = await open(t);
        w.decide({ allowed: [], mode: 'write', notify: false });
        await rejects(run(c, ''), 'invalid_input', { field }, `${name}('')`);
        eq(wire(w), DISCOVERY, `${name}: the home was acquired before the refusal, and nothing else was sent`);
        eq(cacheOps(w), ['get', 'put'], `${name}: the cache operations before the refusal`);
        await rejects(run(c, bad), 'invalid_input', { field }, `${name}(${bad})`);
        eq(wire(w), DISCOVERY, `${name}: no request for an invalid path`);
      }
    }),
    def('cal.write.path-before-tag', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      for (const [path, tag] of [['', ''], [`${HOME_CAL}../E1.ics`, '*'], [`${CAL_LAYOUT.staleHome}home/E1.ics`, ' * ']] as const) {
        await rejects(method(c, 'putEvent')(path, EDITED, tag), 'invalid_input', { field: 'eventId' }, `putEvent(${path}) with the tag ${JSON.stringify(tag)}`);
        await rejects(method(c, 'deleteEvent')(path, tag), 'invalid_input', { field: 'eventId' }, `deleteEvent(${path}) with the tag ${JSON.stringify(tag)}`);
      }
      await rejects(method(c, 'putEvent')(E1, EDITED, ''), 'internal', 'bare', 'putEvent of a valid path with an empty tag');
      eq(wire(w), [], 'nothing sent');
    }),
    def('cal.skipped-everywhere', async () => {
      const p = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('PROPFIND', WORK_CAL, { status: 207, depth: '0', body: multistatus([BAD_HREF(1), calendarResponse(WORK_CAL, { name: 'Work' })]) }) });
      eq((await probed(p.c, WORK_CAL)).name, 'Work', 'a probe past a malformed href');
      eq(skipAttempts(p.w), [{ route: 'calendar-probe', count: '1' }], 'the probe\'s skip_malformed event');
      const s = await open(t, {
        setup: (x) => x.answer('PROPFIND', CAL_LAYOUT.principal, { status: 207, body: multistatus([BAD_HREF(2), BAD_HREF(3), homeSetResponse(`https://${CAL_LAYOUT.homeHost}${CAL_LAYOUT.home}`)]) }),
      });
      eq((await listing(s.c)).length, STANDARD_LISTING.length, 'discovery past malformed hrefs in the home-set answer');
      eq(skipAttempts(s.w), [{ route: 'home-set', count: '2' }], 'the home-set answer\'s skip_malformed event');
      const l = await open(t, { cache: VALID_HOME, setup: lookupAnswer(NEW_PATH, [BAD_HREF(4), eventResponse(NEW_PATH, null, '"t4"')]) });
      l.w.decide({ allowed: [], mode: 'write', notify: false });
      eq((await created(l.c, UID, ics(UID, 'Skips'))).etag, '"t4"', 'the lookup past a malformed href');
      eq(skipAttempts(l.w), [{ route: 'event-etag', count: '1' }], 'the lookup\'s skip_malformed event');
      const d = await open(t, {
        setup: (x) => x.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([BAD_HREF(5), `<d:response><d:href>/</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`]) }),
      });
      await rejects(d.c.listCalendars(), 'upstream_unavailable', { reason: 'principal_missing' }, 'discovery without a principal');
      eq(skipAttempts(d.w), [{ route: 'principal', count: '1' }], 'the failing discovery answer\'s skip_malformed event');
    }),
    def('cal.text.untouched', async () => {
      // A folded DESCRIPTION (CRLF and a space), an e followed by a combining acute accent, a ligature and a full-width letter.
      const odd = `Cafe${C(0x301)} ${C(0xfb01)}le ${C(0xff21)}`;
      const text = (uid: string): string => ics(uid, odd, ['DESCRIPTION:a long line that the client fol', ' ded here', `LOCATION:${odd}`]);
      const a = await open(t, { cache: VALID_HOME });
      a.w.decide({ allowed: [], mode: 'write', notify: false });
      await created(a.c, UID, text(UID));
      eq(a.w.requests()[0]?.body, text(UID), 'the create\'s body');
      eq(a.w.storedEvent(NEW_PATH)?.body, text(UID), 'the created event');
      const p = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(p.c, p.w, E2, []);
      await put(p.c, E2, text('E2'), tag);
      eq(writes(p.w)[0]?.body, text('E2'), 'the overwrite\'s body');
      const LF = C(10);
      const data = ['BEGIN:VCALENDAR', 'BEGIN:VEVENT', 'UID:F', `SUMMARY:${odd}`, 'DESCRIPTION:folded acr', ' oss lines', 'END:VEVENT', 'END:VCALENDAR', ''].join(LF);
      const q = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('REPORT', HOME_CAL, { status: 207, body: multistatus([eventResponse(`${HOME_CAL}f.ics`, data)]) }) });
      eq((await queried(q.c, HOME_CAL)).map((r) => r.ics), [data], 'the calendar-data a query answers');
    }),
    def('cal.read.no-retry', async () => {
      const a = await open(t, { cache: VALID_HOME, setup: (x) => x.failAuth() });
      await failsFromBelow(a.w, a.c.listCalendars(), 'a listing answered 401');
      await failsFromBelow(a.w, a.c.probeCalendar(WORK_CAL), 'a probe answered 401');
      await failsFromBelow(a.w, a.c.queryEvents(HOME_CAL, START, END), 'a query answered 401');
      await failsFromBelow(a.w, a.c.snapshot(E1), 'a GET answered 401');
      eq(a.w.connectorRequests().map((r) => r.route), ['home-list', 'calendar-probe', 'events-query', 'event-get'], 'each failed read named once');
      const d = await open(t, { setup: (x) => x.failAuth() });
      await failsFromBelow(d.w, d.c.listCalendars(), 'discovery answered 401');
      eq(d.w.connectorRequests().map((r) => r.route), ['principal'], 'the failed discovery request named once');
      const m = await open(t, {
        cache: VALID_HOME,
        setup: (x) => {
          x.answer('PROPFIND', WORK_CAL, { status: 207, depth: '0', body: new Uint8Array(8 * 1024 * 1024 + 1).fill(0x41) });
          x.answer('REPORT', HOME_CAL, { status: 207, body: 'this is not xml' });
        },
      });
      await failsFromBelow(m.w, m.c.probeCalendar(WORK_CAL), 'a probe answered over the response limit');
      await failsAtAll(m.c.queryEvents(HOME_CAL, START, END), 'a query answered with malformed XML');
      eq((await probed(m.c, HOME_CAL)).name, 'Home', 'a later probe on the same instance');
      eq(m.w.connectorRequests().map((r) => r.route), ['calendar-probe', 'events-query', 'calendar-probe'], 'each failed read named once');
    }),
  ];
}

/** A fault answering `status` to every PUT, DELETE, PROPFIND or REPORT matching `m` (a long run: more answers than any
 *  number of attempts), each with `Retry-After: 0` so the transport's own retries do not wait. */
function unavailable(m: { readonly method: string; readonly path: string; readonly status: number }): (x: CalendarConformanceWorld) => void {
  return (x) => x.fault({ method: m.method, path: m.path, status: m.status, headers: { 'Retry-After': '0' }, times: 100 });
}

function transportCases(t: Target): ConformanceCase[] {
  const created = async (c: CalendarConnector, uid: string, text: string): Promise<{ local: string; etag: string | null }> =>
    parsed(CalCreatedDto, await method(c, 'createEvent')(HOME_CAL, uid, text), `createEvent(${HOME_CAL}, ${uid})`);
  const putAt = (path: string): string => `PUT ${CAL_LAYOUT.homeHost}${path}`;
  const deleteAt = (path: string): string => `DELETE ${CAL_LAYOUT.homeHost}${path}`;
  const getAt = (path: string): string => `GET ${CAL_LAYOUT.homeHost}${path}`;
  return [
    def('cal.write.outcome-unknown-once', async () => {
      for (const network of ['after', 'before'] as const) {
        const applied = network === 'after';
        const c1 = await open(t, { cache: VALID_HOME, setup: (x) => x.fault({ method: 'PUT', network }) });
        c1.w.decide({ allowed: [], mode: 'write', notify: false });
        await rejectsFromBelow(c1.w, method(c1.c, 'createEvent')(HOME_CAL, UID, ics(UID, 'Once')), 'outcome_unknown', 'bare', `a create whose request failed on the network (${network} the server applied it)`);
        eq(wire(c1.w), [putAt(NEW_PATH)], `a create (${network}): one PUT, no second, no lookup`);
        eq(c1.w.storedEvent(NEW_PATH) !== null, applied, `a create (${network}): the server holds the event only when it applied the one request`);
        const p = await open(t, { cache: VALID_HOME });
        const tag = await readForWrite(p.c, p.w, E1);
        p.w.fault({ method: 'PUT', network });
        await rejectsFromBelow(p.w, method(p.c, 'putEvent')(E1, EDITED, tag), 'outcome_unknown', 'bare', `an overwrite whose request failed on the network (${network})`);
        eq(wire(p.w), [getAt(E1), putAt(E1)], `an overwrite (${network}): the GET, then one PUT, no second, no lookup`);
        eq(p.w.storedEvent(E1)?.body, applied ? EDITED : INVITE, `an overwrite (${network}): the stored text`);
        const d = await open(t, { cache: VALID_HOME });
        const tag2 = await readForWrite(d.c, d.w, E2, []);
        d.w.fault({ method: 'DELETE', network });
        await rejectsFromBelow(d.w, method(d.c, 'deleteEvent')(E2, tag2), 'outcome_unknown', 'bare', `a delete whose request failed on the network (${network})`);
        eq(wire(d.w), [getAt(E2), deleteAt(E2)], `a delete (${network}): the GET, then one DELETE, no second`);
        eq(d.w.storedEvent(E2) === null, applied, `a delete (${network}): the event is gone only when the server applied the one request`);
      }
    }),
    def('cal.write.not-found', async () => {
      const p = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(p.c, p.w, E1);
      p.w.fault({ method: 'PUT', path: E1, status: 404 });
      await rejectsFromBelow(p.w, method(p.c, 'putEvent')(E1, EDITED, tag), 'not_found', null, 'a PUT answered 404');
      eq(wire(p.w), [getAt(E1), putAt(E1)], 'an overwrite: the GET, then one PUT, no lookup');
      eq(p.w.storedEvent(E1)?.body, INVITE, 'the event unchanged');
      const d = await open(t, { cache: VALID_HOME });
      const tag2 = await readForWrite(d.c, d.w, E2, []);
      d.w.removeEvent(E2);                          // the event vanished after the read
      await rejectsFromBelow(d.w, method(d.c, 'deleteEvent')(E2, tag2), 'not_found', null, 'a DELETE of an event that vanished after the read');
      eq(wire(d.w), [getAt(E2), deleteAt(E2)], 'a delete: the GET, then one DELETE');
      eq(d.w.storedEvent(E2), null, 'the event is gone, though the delete is not reported as done');
    }),
    def('cal.write.transport-attempts', async () => {
      const c1 = await open(t, { cache: VALID_HOME, setup: unavailable({ method: 'PUT', path: NEW_PATH, status: 503 }) });
      c1.w.decide({ allowed: [], mode: 'write', notify: false });
      await rejectsFromBelow(c1.w, method(c1.c, 'createEvent')(HOME_CAL, UID, ics(UID, 'Busy')), 'upstream_unavailable', { reason: 'server_busy' }, 'a create answered 503 every time');
      eq(wire(c1.w), [putAt(NEW_PATH), putAt(NEW_PATH), putAt(NEW_PATH)], 'a create: the transport\'s three PUTs, no more, no lookup');
      eq(c1.w.storedEvent(NEW_PATH), null, 'nothing created');
      const p = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(p.c, p.w, E1);
      unavailable({ method: 'PUT', path: E1, status: 503 })(p.w);
      await rejectsFromBelow(p.w, method(p.c, 'putEvent')(E1, EDITED, tag), 'upstream_unavailable', { reason: 'server_busy' }, 'an overwrite answered 503 every time');
      eq(wire(p.w), [getAt(E1), putAt(E1), putAt(E1), putAt(E1)], 'an overwrite: the GET, then the transport\'s three PUTs');
      eq(p.w.storedEvent(E1)?.body, INVITE, 'the event unchanged');
      const d = await open(t, { cache: VALID_HOME });
      const tag2 = await readForWrite(d.c, d.w, E2, []);
      unavailable({ method: 'DELETE', path: E2, status: 429 })(d.w);
      await rejectsFromBelow(d.w, method(d.c, 'deleteEvent')(E2, tag2), 'upstream_unavailable', { reason: 'server_busy' }, 'a delete answered 429 every time');
      eq(wire(d.w), [getAt(E2), deleteAt(E2), deleteAt(E2), deleteAt(E2)], 'a delete: the GET, then the transport\'s three DELETEs');
      eq(d.w.storedEvent(E2) !== null, true, 'the event kept');
      const e5 = await open(t, { cache: VALID_HOME, setup: unavailable({ method: 'PUT', path: NEW_PATH, status: 500 }) });
      e5.w.decide({ allowed: [], mode: 'write', notify: false });
      await rejectsFromBelow(e5.w, method(e5.c, 'createEvent')(HOME_CAL, UID, ics(UID, 'Broken')), 'upstream_unavailable', { reason: 'unexpected_status' }, 'a create answered 500');
      eq(wire(e5.w), [putAt(NEW_PATH)], 'a 500 on a write is not retried: one PUT');
      const once = await open(t, { cache: VALID_HOME, setup: (x) => x.fault({ method: 'PUT', path: NEW_PATH, status: 503, headers: { 'Retry-After': '0' } }) });
      once.w.decide({ allowed: [], mode: 'write', notify: false });
      eq((await created(once.c, UID, ics(UID, 'Once busy'))).local, NEW_PATH, 'a create answered 503 once, then served');
      eq(wire(once.w), [putAt(NEW_PATH), putAt(NEW_PATH)], 'a create answered 503 once: two PUTs');
      check(once.w.storedEvent(NEW_PATH) !== null, 'the event was created by the second attempt');
    }),
    def('cal.read.transport-attempts', async () => {
      const probe = `PROPFIND ${CAL_LAYOUT.homeHost}${WORK_CAL} d0`;
      const l = await open(t, { cache: VALID_HOME, setup: unavailable({ method: 'PROPFIND', path: CAL_LAYOUT.home, status: 503 }) });
      await rejectsFromBelow(l.w, l.c.listCalendars(), 'upstream_unavailable', { reason: 'server_busy' }, 'a listing answered 503 every time');
      eq(wire(l.w), [LISTING, LISTING, LISTING, LISTING], 'a listing: the transport\'s four requests, no rediscovery');
      const p = await open(t, { cache: VALID_HOME, setup: unavailable({ method: 'PROPFIND', path: WORK_CAL, status: 500 }) });
      await rejectsFromBelow(p.w, p.c.probeCalendar(WORK_CAL), 'upstream_unavailable', { reason: 'server_error' }, 'a probe answered 500 every time');
      eq(wire(p.w), [probe, probe, probe, probe], 'a probe: the transport\'s four requests');
      const q = await open(t, { cache: VALID_HOME, setup: unavailable({ method: 'REPORT', path: HOME_CAL, status: 503 }) });
      await rejectsFromBelow(q.w, q.c.queryEvents(HOME_CAL, START, END), 'upstream_unavailable', { reason: 'server_busy' }, 'a query answered 503 every time');
      const report = `REPORT ${CAL_LAYOUT.homeHost}${HOME_CAL} d1`;
      eq(wire(q.w), [report, report, report, report], 'a query: the transport\'s four requests');
      const g = await open(t, { cache: VALID_HOME, setup: unavailable({ method: 'GET', path: E1, status: 503 }) });
      await rejectsFromBelow(g.w, g.c.snapshot(E1), 'upstream_unavailable', { reason: 'server_busy' }, 'a GET answered 503 every time');
      eq(wire(g.w), [`GET ${CAL_LAYOUT.homeHost}${E1}`, `GET ${CAL_LAYOUT.homeHost}${E1}`, `GET ${CAL_LAYOUT.homeHost}${E1}`, `GET ${CAL_LAYOUT.homeHost}${E1}`], 'a GET: the transport\'s four requests');
      eq(g.w.snapshot(), null, 'nothing recorded');
      const d = await open(t, { setup: unavailable({ method: 'PROPFIND', path: '/', status: 503 }) });
      await rejectsFromBelow(d.w, d.c.listCalendars(), 'upstream_unavailable', { reason: 'server_busy' }, 'the first discovery request answered 503 every time');
      const entry = `PROPFIND ${CAL_LAYOUT.entryHost}/ d0`;
      eq(wire(d.w), [entry, entry, entry, entry], 'discovery: the transport\'s four requests');
      const n = await open(t, { cache: VALID_HOME, setup: (x) => x.fault({ method: 'REPORT', path: HOME_CAL, network: 'before', times: 100 }) });
      await rejectsFromBelow(n.w, n.c.queryEvents(HOME_CAL, START, END), 'upstream_unavailable', { reason: 'network' }, 'a query failing on the network every time');
      eq(wire(n.w), [report, report, report, report], 'a query failing on the network: the transport\'s four requests');
      const once = await open(t, { cache: VALID_HOME, setup: (x) => x.fault({ method: 'PROPFIND', path: CAL_LAYOUT.home, status: 503, headers: { 'Retry-After': '0' } }) });
      eq(await listing(once.c), STANDARD_LISTING, 'a listing answered 503 once, then served');
      eq(wire(once.w), [LISTING, LISTING], 'a listing answered 503 once: two requests');
    }),
    def('cal.query.unbounded', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const bulk: string[] = [];
      for (let i = 0; i < 201; i++) {
        const path = `${WORK_CAL}bulk${i}.ics`;
        w.putEvent(path, ics(`BULK${i}`, 'Bulk'));
        bulk.push(path);
      }
      const got = await queried(c, WORK_CAL);
      eq(got.length, 202, 'every resource of work/ (W1 and 201 more)');
      eq([...got.map((r) => r.local)].sort(), [W1, ...bulk].sort(), 'the same resources the server holds');
      eq(wire(w), [`REPORT ${CAL_LAYOUT.homeHost}${WORK_CAL} d1`], 'one REPORT');
    }),
  ];
}

/** The calendar suite (C§15): every case for the `dav` world, over the fresh CALENDAR_WORLD_SEED world of its own handles. */
export const calendarConformance: ConformanceSuite<CalendarConnector> = {
  category: 'calendar',
  fixtures: CALENDAR_WORLD_SEED,
  cases: (t) => [
    ...homeCases(t), ...listCases(t), ...containerCases(t), ...probeCases(t), ...queryCases(t), ...snapshotCases(t), ...createCases(t),
    ...writeCases(t), ...refusalCases(t), ...redirectCases(t), ...errorCases(t), ...boundaryCases(t), ...transportCases(t),
  ],
};
