// The calendar data model and the calendar connector interface (D4c-calendar; GATEWAY-CONTRACTS C§7 with the CalDAV
// amendments A-C1 and A-C2, recorded as built in C§23.2). CATEGORY code: a connector may import this module with
// `import type` only (rule C1), so everything a connector needs from it is a type; the value lists it holds are
// deep-frozen plain data all the same.
//
// The CalDAV resource form (A-C1). The connector interface is derived from what the old calendar service asked of CalDAV
// (src/calendar/service.ts and the old CalDAV class in src/calendar/caldav.ts, deleted since, both at commit e06082c and
// preserved byte for byte except their import specifiers as the frozen copies test/oracle/calendar-service-head.ts and
// test/oracle/calendar-caldav-head.ts), not from
// the protocol: whole resources cross the connector boundary (the raw ICS text and the server's entity tag, as mail's raw
// message form does), while recurrence expansion, the gates, the edits, the participant assertion, quotas and backups stay
// in category code, in the old order. The Google and Graph connectors (P9) add a normalized form beside it.
//
// Locals are DAV paths (A-C2), exactly as the server spelled them: never decoded, normalized or re-encoded. A path passes
// isValidPath (src/protocols/dav/href.ts) and is at most 2,048 characters; a calendar local ends with '/', an event local
// with '.ics' in any letter case. Today's ids hold paths of up to 1,050 bytes (src/core/ids.ts ID_PATTERNS, `k1.` and
// `e1.`), which a kit LocalId (at most 1,000 characters) could not, so the category encodes ids from these paths with
// encodePathId exactly as the old service did.
//
// What the schemas guarantee (SEC-79, SEC-111), as in the mail data model (src/categories/mail/dto.ts): every result a
// connector method returns is parsed by its schema in the category's method table (module.ts) before category code sees
// it, and category code only ever sees the PARSE OUTPUT. Each exported schema first takes a snapshot that reads own
// property descriptors only, through the captured built-ins of src/core/intrinsics (the own, enumerable, string-keyed
// DATA properties of plain objects and the elements of genuine arrays; an accessor, a function, a symbol, bigint or
// non-finite number, a hole, an object of any other kind, a `__proto__` key, a cycle or nesting deeper than 16 is refused,
// and no code of the value runs); unknown keys are refused with the fixed message 'unknown key' and the object's path
// only; the output is a fresh copy. No field holds untrusted text: every text field is a string, and only the category's
// presenter builds untrusted text from these strings (SEC-111). The snapshot helpers below are a copy of the mail data
// model's private ones (the authoring kit, P5, is to share one implementation).
//
// Caps: today's bounds, never tighter (a cap below what the old code accepts would turn a working call into
// connector_output_invalid). CALENDAR_DTO_CAPS lists each with its arithmetic.
import { z } from 'zod';
import type { ErrorCode } from '../../core/errors';
import {
  defineProperty, freeze, hasOwn, isArray, isFiniteNumber, keys, newSet, objectPrototype, ownDescriptor, protoOf, setAdd, setHas,
} from '../../core/intrinsics';
import { LIMITS } from '../../core/limits';
import type { CalendarCapability } from '../../gateway/contract';
import { isValidPath } from '../../protocols/dav/href';

export type { CalendarCapability } from '../../gateway/contract';

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
/** Mutual assignability (readonly modifiers aside): what a schema's output must be to stand for a declared type. */
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

// =====================================================================================================================
// Value lists (deep-frozen plain data)

/** The closed calendar capability vocabulary (C§9): every fixed member of the contract's CalendarCapability, once. The
 *  parameterised member `cal.recurrence.subset:<rules>` has no fixed spelling, and no connector of this step reports it. */
export const CALENDAR_CAPABILITIES = freeze([
  'cal.list.clientExpand', 'cal.list.serverExpand', 'cal.search.text', 'cal.recurrence.full', 'cal.scope.instance',
  'cal.concurrency.strong', 'cal.concurrency.weak', 'cal.respond', 'cal.alarms', 'cal.transparency',
] as const satisfies readonly CalendarCapability[]);
/** Compile time: the list holds every fixed member of CalendarCapability (only the parameterised family is left out). */
export type CalendarCapabilitiesAreComplete = Assert<Equal<
  Exclude<CalendarCapability, (typeof CALENDAR_CAPABILITIES)[number] | `cal.recurrence.subset:${string}`>, never>>;

/** Every error code (src/core/errors.ts ErrorCode, every member once), in ErrorCode order. */
export const CALENDAR_ERROR_CODES = freeze([
  'invalid_input', 'not_found', 'stale_id', 'conflict', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'busy',
  'rate_limited', 'too_large', 'unsupported', 'upstream_unavailable', 'upstream_auth_failed', 'circuit_open', 'disabled',
  'outcome_unknown', 'in_progress', 'internal',
] as const satisfies readonly ErrorCode[]);
/** Compile time: the list holds every ErrorCode. */
export type CalendarErrorCodesAreComplete = Assert<Equal<Exclude<ErrorCode, (typeof CALENDAR_ERROR_CODES)[number]>, never>>;

// =====================================================================================================================
// Caps

/**
 * The smallest multistatus `response` element, in bytes, that yields one calendar entry (the old toCalendarEntry, over
 * the Depth-1 home listing; the listing drops a repeated path, so every entry needs its own href). With DAV: as the
 * answer's default namespace and the CalDAV namespace bound to the prefix `C` once on its root, the entry needs an href
 * (the shortest valid calendar path: one character between two slashes under the shortest home, '/'), a propstat with a
 * 2xx status (the shortest status line parseStatusLine accepts is `HTTP/1 200`) and a resourcetype holding the calendar
 * type, and nothing else:
 *   <response><href>/a/</href><propstat><prop><resourcetype><C:calendar/></resourcetype></prop><status>HTTP/1 200</status></propstat></response>
 * = 140 bytes (test/unit/categories/calendar/interfaces.test.ts builds it, and shows each part necessary).
 */
export const CALENDAR_ENTRY_MIN_RESPONSE_BYTES = 140;
/**
 * The smallest multistatus `response` element, in bytes, that yields one event resource (the old CalDav.queryEvents, over
 * the calendar-query REPORT; the query keeps a repeated path, so every resource may repeat the shortest href). It needs
 * an href (the shortest event path directly inside the shortest calendar under the shortest home: '/c/.ics') and a 2xx
 * propstat holding calendar-data (which may be empty; the entity tag is optional):
 *   <response><href>/c/.ics</href><propstat><prop><C:calendar-data/></prop><status>HTTP/1 200</status></propstat></response>
 * = 120 bytes.
 */
export const EVENT_RESOURCE_MIN_RESPONSE_BYTES = 120;

/** The caps, each with where the old code bounds the value. */
export const CALENDAR_DTO_CAPS = freeze({
  /** A local (a calendar or event path), characters: isValidPath's MAX_HREF_CHARS (src/protocols/dav/href.ts). */
  pathChars: 2_048,
  /** A calendar's name, UTF-16 units: toCalendarEntry slices the display name (or the last path segment) to 200. */
  nameChars: 200,
  /** A calendar's order: toCalendarEntry keeps calendar-order only when it matches /^-?\d{1,9}$/, so |order| is at most
   *  999,999,999. */
  orderMax: 999_999_999,
  /** An event resource's ICS text and every entity tag, UTF-16 units: the text comes from a response of at most
   *  LIMITS.davMaxResponseBytes (8 MiB = 8,388,608) bytes, and a decoded UTF-8 text never has more UTF-16 units than its
   *  bytes (an invalid byte becomes one U+FFFD). Tags are passed through at any length today (strongEtag only shortens),
   *  and the tool input cap of 256 applies to what a client sends back, as today. */
  textChars: LIMITS.davMaxResponseBytes,
  /** Calendar entries in one listing. No 8 MiB answer can reach it: at least CALENDAR_ENTRY_MIN_RESPONSE_BYTES (140) per
   *  entry gives at most 8,388,608 / 140 = 59,918.6, so 59,918 entries; reaching 100,000 would need 83.9 bytes per entry. */
  calendarEntries: 100_000,
  /** Event resources in one query. No 8 MiB answer can reach it: at least EVENT_RESOURCE_MIN_RESPONSE_BYTES (120) per
   *  resource gives at most 8,388,608 / 120 = 69,905.1, so 69,905 resources; reaching 100,000 would need 83.9 bytes each. */
  eventResources: 100_000,
} as const);

// =====================================================================================================================
// The snapshot: plain data only, read through descriptors, so that no code of the value ever runs (a copy of the mail
// data model's: the same rules, without byte arrays, which no calendar schema holds)

const NOT_PLAIN = Symbol('not plain data');
/** The realm's own Array.prototype (an array literal's prototype is the intrinsic, whatever the global `Array` holds). */
const ARRAY_PROTOTYPE: object = protoOf([]) as object;
const MAX_COPY_DEPTH = 16;
/** No connector-facing object has more than 6 keys. */
const MAX_COPY_KEYS = 64;
/** At least every array cap above. */
const MAX_COPY_ELEMENTS: number = CALENDAR_DTO_CAPS.calendarEntries >= CALENDAR_DTO_CAPS.eventResources
  ? CALENDAR_DTO_CAPS.calendarEntries : CALENDAR_DTO_CAPS.eventResources;

function own(v: object, key: string | number, value: unknown): void {
  defineProperty(v, key, { value, writable: true, enumerable: true, configurable: true });
}

function copyValue(v: unknown, depth: number, ancestors: unknown[]): unknown {
  if (v === null || typeof v === 'string' || typeof v === 'boolean') return v;
  if (typeof v === 'number') return isFiniteNumber(v) ? v : NOT_PLAIN;
  if (typeof v !== 'object') return NOT_PLAIN;
  if (depth >= MAX_COPY_DEPTH) return NOT_PLAIN;
  for (let i = 0; i < depth; i++) if (ancestors[i] === v) return NOT_PLAIN;
  ancestors[depth] = v;
  return isArray(v) ? copyArray(v, depth, ancestors) : copyObject(v, depth, ancestors);
}

function copyArray(v: readonly unknown[], depth: number, ancestors: unknown[]): unknown {
  if (protoOf(v) !== ARRAY_PROTOTYPE) return NOT_PLAIN;
  const lengthDescriptor = ownDescriptor(v, 'length');
  const length: unknown = lengthDescriptor === undefined ? undefined : lengthDescriptor.value;
  if (typeof length !== 'number' || length > MAX_COPY_ELEMENTS) return NOT_PLAIN;
  // Exactly the indices are enumerable own keys: a hole, or an extra enumerable key, is refused.
  if (keys(v).length !== length) return NOT_PLAIN;
  const out: unknown[] = [];
  for (let i = 0; i < length; i++) {
    const d = ownDescriptor(v, i);
    if (d === undefined || !hasOwn(d, 'value') || d.value === undefined) return NOT_PLAIN;
    const c = copyValue(d.value, depth + 1, ancestors);
    if (c === NOT_PLAIN) return NOT_PLAIN;
    own(out, i, c);
  }
  return out;
}

function copyObject(v: object, depth: number, ancestors: unknown[]): unknown {
  const proto = protoOf(v);
  if (proto !== objectPrototype && proto !== null) return NOT_PLAIN;
  // Own enumerable string keys only: symbol-keyed and non-enumerable properties are never read.
  const names = keys(v);
  if (names.length > MAX_COPY_KEYS) return NOT_PLAIN;
  const out = {};
  for (let i = 0; i < names.length; i++) {
    const k = names[i] as string;
    if (k === '__proto__') return NOT_PLAIN;
    const d = ownDescriptor(v, k);
    // An accessor is refused without being run; a key that vanished between two reads (only a proxy does that) too.
    if (d === undefined || !hasOwn(d, 'value')) return NOT_PLAIN;
    if (d.value === undefined) continue;
    const c = copyValue(d.value, depth + 1, ancestors);
    if (c === NOT_PLAIN) return NOT_PLAIN;
    own(out, k, c);
  }
  return out;
}

/** An exported schema: the snapshot, then `inner` on the snapshot (whose output is zod's fresh copy of it). */
function plain<T extends z.ZodType>(inner: T) {
  return z.preprocess((v: unknown, ctx) => {
    const c = copyValue(v, 0, []);
    if (c === NOT_PLAIN) {
      ctx.addIssue({ code: 'custom', message: 'not plain data' });
      return z.NEVER;
    }
    return c;
  }, inner);
}

/** A strict object: a key outside `shape` is refused with a fixed message and the object's path only (zod's own strict
 *  mode would name the key in its message). The output holds exactly the declared keys that were present. */
function strict<S extends z.core.$ZodLooseShape>(shape: S) {
  const declared = newSet<string>();
  const names = keys(shape);
  for (let i = 0; i < names.length; i++) setAdd(declared, names[i] as string);
  return z.preprocess((v: unknown, ctx) => {
    if (typeof v === 'object' && v !== null && protoOf(v) === objectPrototype) {
      const present = keys(v);
      for (let i = 0; i < present.length; i++) {
        if (!setHas(declared, present[i] as string)) {
          ctx.addIssue({ code: 'custom', message: 'unknown key' });
          return z.NEVER;
        }
      }
    }
    return v;
  }, z.object(shape));
}

// =====================================================================================================================
// Primitives of this model

/** A DAV path as the old code validates every server path (isValidPath), at most CALENDAR_DTO_CAPS.pathChars long. */
const PathZ = z.string().max(CALENDAR_DTO_CAPS.pathChars).refine((p) => isValidPath(p), { message: 'invalid path' });
/** A collection path: the old code's calendar paths (resolveResourcePath 'calendar', parentCollection) end with '/'. */
const CollectionPathZ = PathZ.refine((p) => p.endsWith('/'), { message: 'not a collection path' });
/** An event path: the old code's event paths (resolveResourcePath 'event') end with '.ics' in any letter case. */
const EventPathZ = PathZ.refine((p) => p.toLowerCase().endsWith('.ics'), { message: 'not an event path' });
/** An entity tag as the old code passes it on (strong form when well-formed, else verbatim; empty when the server sent
 *  an empty ETag header), or null. */
const EtagZ = z.string().max(CALENDAR_DTO_CAPS.textChars).nullable();

// =====================================================================================================================
// The connector-facing shapes (C§23.2)

const calendarEntryShape = strict({
  /** The collection's path exactly as the server's href spelled it (probeCalendar: the requested path). */
  local: CollectionPathZ,
  /** The trimmed display name, else the last path segment, sliced to 200 UTF-16 units (toCalendarEntry). */
  name: z.string().max(CALENDAR_DTO_CAPS.nameChars),
  /** calendar-color when it matches today's COLOR_RE (`#RRGGBB` or `#RRGGBBAA`), else null. */
  color: z.string().regex(/^#[0-9A-Fa-f]{6}(?:[0-9A-Fa-f]{2})?$/).nullable(),
  /** calendar-order when it matches /^-?\d{1,9}$/, as a number, else null. */
  order: z.number().int().min(-CALENDAR_DTO_CAPS.orderMax).max(CALENDAR_DTO_CAPS.orderMax).nullable(),
  /** No write, write-content or all privilege in current-user-privilege-set (or no privilege set at all). */
  readOnly: z.boolean(),
  /** Shared, shared-owner, an invite with users or sharees, or a non-empty publish-url, shared-url or source href. */
  sharedByProps: z.boolean(),
});
const eventResourceShape = strict({
  /** The resource's path exactly as the server's href spelled it, directly inside the queried calendar. */
  local: EventPathZ,
  /** getetag of the response, in strong form when well-formed (getetagOf), or null. */
  etag: EtagZ,
  /** calendar-data's text, unparsed (it may be empty). */
  ics: z.string().max(CALENDAR_DTO_CAPS.textChars),
});

/** One calendar collection as the server reports it, before configuration is applied. */
export interface CalendarEntryDto {
  readonly local: string; readonly name: string; readonly color: string | null; readonly order: number | null;
  readonly readOnly: boolean; readonly sharedByProps: boolean;
}
/** One event resource of a calendar-query answer: whole, unparsed. */
export interface EventResourceDto { readonly local: string; readonly etag: string | null; readonly ics: string }
/** A created event: its path (`<calendar><UID>.ics`) and the entity tag the PUT answered with, else the event-etag
 *  PROPFIND's, else null. */
export interface CalCreatedDto { readonly local: string; readonly etag: string | null }
/** An overwritten event's new entity tag (as for CalCreatedDto), or null. */
export interface CalPutDto { readonly etag: string | null }

export const CalendarEntryDto = plain(calendarEntryShape);
/** A home listing, in server order, a repeated path dropped. */
export const CalendarEntryListDto = plain(z.array(calendarEntryShape).max(CALENDAR_DTO_CAPS.calendarEntries));
export const EventResourceDto = plain(eventResourceShape);
/** A calendar-query answer, in server order (a repeated path is kept, as today). */
export const EventResourceListDto = plain(z.array(eventResourceShape).max(CALENDAR_DTO_CAPS.eventResources));
export const CalCreatedDto = plain(strict({ local: EventPathZ, etag: EtagZ }));
export const CalPutDto = plain(strict({ etag: EtagZ }));
/** A collection path (containerOf's answer: the event's parent collection). */
export const DavCollectionPathDto = plain(CollectionPathZ);
/** Methods that answer nothing (snapshot: the core records the response; deleteEvent). A `z.null()`, behind
 *  the same snapshot as every other schema. */
export const CalNullDto = plain(z.null());

/** Compile time: each schema parses to exactly its declared type (readonly modifiers aside). */
export type CalendarSchemasMatchTypes = [
  Assert<Same<z.output<typeof CalendarEntryDto>, CalendarEntryDto>>,
  Assert<Same<z.output<typeof CalendarEntryListDto>, CalendarEntryDto[]>>,
  Assert<Same<z.output<typeof EventResourceDto>, EventResourceDto>>,
  Assert<Same<z.output<typeof EventResourceListDto>, EventResourceDto[]>>,
  Assert<Same<z.output<typeof CalCreatedDto>, CalCreatedDto>>,
  Assert<Same<z.output<typeof CalPutDto>, CalPutDto>>,
  Assert<Same<z.output<typeof DavCollectionPathDto>, string>>,
  Assert<Same<z.output<typeof CalNullDto>, null>>,
];

/** Every connector-facing schema, by name (the module's `dto`). */
export const CALENDAR_DTO = freeze({
  CalendarEntryDto, CalendarEntryListDto, EventResourceDto, EventResourceListDto, CalCreatedDto, CalPutDto, DavCollectionPathDto,
  CalNullDto,
});

// =====================================================================================================================
// The closed vocabulary of errors calendar connector code may raise (C§23.3)
//
// An error raised BELOW the connector (DavClient, the egress, the handle) is recorded by identity and passes the checked
// connector's sanitizer unchanged; an error raised in the category is never sanitized. What connector code itself raises
// (the connector files and the protocol functions they call) is rebuilt from this table by the generalized sanitizer
// (src/gateway/call-context.ts, `errorDto`), its detail copied as field, reason, limit, retryAfterSec in that order; any
// other value thrown is the bare internal error plus one `connector_error` line. No calendar connector raises a hint, so
// the detail has no `hint` key at all.

/** The detail keys a calendar connector error may carry (SafeDetail without `ids`, which only the category attaches, and
 *  without `hint`). */
export type CalendarConnectorDetailKey = 'field' | 'reason' | 'limit' | 'retryAfterSec';
/** The input fields a calendar connector error may name: resolveResourcePath's (src/protocols/dav/href.ts). */
export const CALENDAR_ERROR_FIELDS = freeze(['calendarId', 'eventId'] as const);
export type CalendarErrorField = (typeof CALENDAR_ERROR_FIELDS)[number];
/** One row: the detail keys the code may carry, and the closed lists of its reasons and fields (each optional; when
 *  present, one of these). */
export interface CalendarConnectorErrorRow {
  readonly keys: readonly CalendarConnectorDetailKey[];
  readonly reasons: readonly string[];
  readonly fields: readonly CalendarErrorField[];
}
/** The table: at most one row per code; a code without a row is outside the vocabulary. */
export type CalendarConnectorErrorTable = { readonly [C in ErrorCode]?: CalendarConnectorErrorRow };

const errorRow = (keysAllowed: readonly CalendarConnectorDetailKey[], reasons: readonly string[], fields: readonly CalendarErrorField[]): CalendarConnectorErrorRow =>
  freeze({ keys: freeze([...keysAllowed]), reasons: freeze([...reasons]), fields: freeze([...fields]) });

export const CALENDAR_CONNECTOR_ERRORS: CalendarConnectorErrorTable = freeze({
  // calendar connector errors: begin
  // The entries are the calendar category's: exactly what the source scan of the CalDAV connectors' import closure finds
  // (test/unit/categories/calendar/errors-scan.test.ts: src/connectors/{caldav,icloud-calendar}/{index,manifest}.ts and
  // src/protocols/dav/{caldav,connector-io,href,multistatus,xml}.ts; the kit is imported for module-load helpers only), in
  // ErrorCode order. Each row says where the code is constructed.
  /** resolveResourcePath (src/protocols/dav/href.ts), on a calendar or an event path: a path that fails the path rules,
   *  lies outside the home or has the wrong ending, '' included (the category passes '' for an id it could not decode). */
  invalid_input: errorRow(['field'], [], ['calendarId', 'eventId']),
  /** Bare: probeCalendar, when no response describes the requested collection or it is not an event calendar
   *  (src/connectors/caldav/index.ts). addressbook_missing: discoverHomeVia's CardDAV branch, no address book in the home
   *  (src/protocols/dav/connector-io.ts; never for the CalDAV service). */
  not_found: errorRow(['reason'], ['addressbook_missing'], []),
  /** pathFromHref (href.ts): href_invalid, href_foreign. parseXml (src/protocols/dav/xml.ts): xml_rejected, xml_invalid. The
   *  multistatus reader (src/protocols/dav/multistatus.ts): xml_unexpected. discoverHomeVia (connector-io.ts):
   *  discovery_invalid, principal_missing, home_missing. */
  upstream_unavailable: errorRow(['reason'], [
    'href_invalid', 'href_foreign', 'xml_rejected', 'xml_invalid', 'xml_unexpected', 'discovery_invalid', 'principal_missing', 'home_missing',
  ], []),
  /** Bare only: parentCollection (src/protocols/dav/caldav.ts), the UID check, an empty or `*` If-Match tag, a non-2xx
   *  response reaching the connector, a depth other than 0 or 1, a preset the settings cannot form
   *  (src/connectors/caldav/index.ts), renderXml's refusals (xml.ts), resolveResourcePath's invalid home (href.ts), and
   *  connector-io.ts's unknown service and unusable entry URL. */
  internal: errorRow([], [], []),
  // calendar connector errors: end
});

/** The vocabulary's rules: each present key allowed for the code, the reason and the field each in the code's list. */
function withinCalendarVocabulary(e: { readonly code: string; readonly detail: Readonly<Partial<Record<CalendarConnectorDetailKey, unknown>>> }): boolean {
  if (!hasOwn(CALENDAR_CONNECTOR_ERRORS, e.code)) return false;
  const row = (CALENDAR_CONNECTOR_ERRORS as Readonly<Record<string, CalendarConnectorErrorRow | undefined>>)[e.code];
  if (row === undefined) return false;
  const listed = (list: readonly string[], v: unknown): boolean => {
    for (let i = 0; i < list.length; i++) if (list[i] === v) return true;
    return false;
  };
  const present = keys(e.detail);
  for (let i = 0; i < present.length; i++) {
    const k = present[i] as CalendarConnectorDetailKey;
    if (e.detail[k] !== undefined && !listed(row.keys, k)) return false;
  }
  const reason = e.detail.reason;
  if (reason !== undefined && !listed(row.reasons, reason)) return false;
  const field = e.detail.field;
  return field === undefined || listed(row.fields, field);
}

const errorDetailShape = strict({
  field: z.enum(CALENDAR_ERROR_FIELDS).optional(),
  reason: z.string().regex(/^[a-z][a-z0-9_]{0,40}$/).optional(),
  /** The limits the code reports are at most LIMITS.backupMaxTotalBytes. */
  limit: z.number().int().min(0).max(LIMITS.backupMaxTotalBytes).optional(),
  /** Retry-After values are clamped to 1..3600 (src/gateway/kit.ts). */
  retryAfterSec: z.number().int().min(1).max(3600).optional(),
});
/** One calendar connector error, as the checked connector's sanitizer parses what connector code throws: a code and a
 *  detail within that code's row of CALENDAR_CONNECTOR_ERRORS (every other ErrorCode is refused; the type stays ErrorCode
 *  so category code can build any error from it). */
export const CalendarConnectorErrorDto = plain(strict({ code: z.enum(CALENDAR_ERROR_CODES), detail: errorDetailShape })
  .refine(withinCalendarVocabulary, { message: 'outside the connector error vocabulary' }));
export type CalendarConnectorErrorDto = z.output<typeof CalendarConnectorErrorDto>;

// =====================================================================================================================
// The connector interface (C§23.2, A-C1). Every argument is plain data the category built; every result is parsed by
// the schema of the module's method table before category code sees it. A connector does DAV protocol work only, through
// its handles: no policy, quota, gate, backup, expansion, presentation or id encoding, and no retry (the DAV transport
// below the handle retries reads as today). The HOME is per connector instance (one instance per tool call): the first
// method that needs it acquires it with the old method's semantics (listCalendars with withHome, every other method with
// getHome: the cache read, then on a miss the `principal` and `home-set` PROPFINDs and the 24 h cache write, exactly as
// src/protocols/dav/discovery.ts at the base, deleted in D6c), and every later method of the instance reuses it without reading the
// cache again, which is the old code's single home acquisition per call. A method that validates a path does so against
// the home AFTER acquiring it, as the old code did. An id is decoded (decodePathId) BEFORE containerOf, probeCalendar or
// any other path method is called, and the category passes '' for an id it could not decode, so the invalid-id error
// (invalid_input{eventId} or {calendarId}) is raised by the CONNECTOR, after the home acquisition, exactly as the old code
// raised it: the category never raises it itself.
//
// Which method runs first. In every flow listCalendars is the instance's first call when it is called at all; no method
// REQUIRES a call before it. The home is acquired on demand by whichever method runs first (with the semantics of its own
// kind, above), so a connector never assumes listCalendars came first and never fails for want of it.
//
// The skipped-entries line. In the old code every multistatus parse that skipped malformed entries wrote, right after the
// response and before the caller's next step (so before discovery could throw), one warn line: event `upstream`, fields
// `reason: 'href_skipped'` and `count`, in that order, and NO call id, connector or route. Whoever parses a response,
// including the connector's DavPort implementation that discovery uses, reports the skipped count once, synchronously,
// immediately after parsing and only when the count is at least 1, through the handle's log:
// `h.log.event('skip_malformed', { route, count })`. The core renders that event EXACTLY as the old line (`warn`, event
// `upstream`, `reason: 'href_skipped'`, `count`, keys in that order, nothing else), it does not count toward the per-call
// cap on log events (MAX_LOG_EVENTS, src/gateway/handles.ts), and at most one is allowed per accepted response.
//
// Cache failures. The home cache's three operations (h.cache get, put and delete) swallow EVERY failure, including the
// error a handle's cache raises for a state that has no such method; a failure only costs a rediscovery.
//
// The snapshot's coordinates. The core records every snapshot GET with the checked request's own host (lower case), its
// raw pathname without the query (`path`), and the raw pathname up to the end of the owner capture without a trailing
// slash (`collection`). The category checks the recorded `collection` followed by '/' against the collection path
// containerOf returned and probeCalendar was given (ops/write.ts), and the call context's backup checks the path decoded
// from the backup target against the recorded `path` (src/gateway/calendar-call.ts).

export interface CalendarConnector {
  /**
   * Every event calendar of the home, in server order, a repeated path dropped (the old CalDav.listCalendarsAt over the
   * Depth-1 `home-list` PROPFIND with CALENDAR_PROPFIND_BODY), under withHome's semantics: the cache is read (was the home
   * cached?), the home is acquired by the discovery function (which reads the cache once more), the listing is sent; a
   * `not_found` from the listing while the home came from the cache deletes the cache entry (every failure of the delete
   * swallowed), acquires the home AGAIN by the discovery function (which reads the cache once more) and lists once more.
   * If the delete failed, that second cache read finds the stale home and it is reused WITHOUT discovery, exactly as the
   * old code did. The home used last becomes the instance's. The listing's multistatus is parsed with the skipped-entries
   * rule above (one `skip_malformed` event per accepted response whose parse skipped an entry, the repeat listing's
   * included).
   */
  listCalendars(): Promise<readonly CalendarEntryDto[]>;
  /**
   * The parent collection (parentCollection) of an event path, after acquiring the instance's home if it has none and
   * validating the path against it (resolveResourcePath 'event': invalid_input{field:'eventId'}, '' included: the category
   * decoded the id first and passes '' for one that did not decode). No request beyond the home acquisition. The answer is
   * the collection path the category then gives to probeCalendar, and the recorded snapshot's collection followed by '/'
   * must equal it, raw and byte for byte (ops/write.ts).
   */
  containerOf(event: string): Promise<string>;
  /**
   * A fresh Depth-0 PROPFIND of one collection on the `calendar-probe` route (never cached), after acquiring the home if
   * the instance has none and validating the path against it (resolveResourcePath 'calendar':
   * invalid_input{field:'calendarId'}, '' included). The response whose href names the path, else a lone response (an
   * href spelled differently, `@` against `%40`, is still the requested collection), read with toCalendarEntry; `local` is
   * the REQUESTED path. Not an event calendar, or no such response → not_found. The response is parsed with the
   * skipped-entries rule above (one `skip_malformed` event when the parse skipped an entry, before the answer is read).
   */
  probeCalendar(calendar: string): Promise<CalendarEntryDto>;
  /**
   * A calendar-query REPORT (Depth 1, calendarQueryBody(startMs, endMs)) on one collection, the `events-query` route,
   * after acquiring the home if the instance has none and validating the collection path. Only resources directly inside
   * that collection whose href passes the path rules and that carry calendar-data are kept (the old CalDav.queryEvents);
   * a repeated path is kept. A multistatus href the parser skipped is reported, with the skipped-entries rule above, as
   * one `skip_malformed` event `{ route, count }` immediately after parsing, which the core renders as today's
   * `href_skipped` line.
   */
  queryEvents(calendar: string, startMs: number, endMs: number): Promise<readonly EventResourceDto[]>;
  /**
   * One GET of an event on the snapshot route `event-get`, after acquiring the home if the instance has none and
   * validating the path. The core records the response (its body text, the entity tag from the header in strong form
   * or null when the GET carried none, the request's host, raw path and collection, and the participants the
   * `ics-participants` parser reads); the category reads the body and the tag from the call context (snapshotText(),
   * snapshotOf()), never from the connector, so this answers null. A snapshot is recorded even when the GET carried no
   * entity tag (the category then refuses with upstream_unavailable{etag_missing}, as the old readForWrite did).
   */
  snapshot(event: string): Promise<null>;
  /**
   * Creates `<calendar><uid>.ics` with `If-None-Match: *` on the `event-create` route (never an overwrite), after the UID
   * check (36 characters of A-F, 0-9 and '-'; anything else is the bare internal error, before any request) and the path's
   * validation. The entity tag is the PUT's ETag header in strong form (etagFromHeader, src/protocols/dav/caldav.ts); only
   * an ABSENT header falls back (`??`) to a Depth-0 `event-etag` PROPFIND's getetag, the first non-null getetag of any of
   * its responses with no check of the response's href (any failure of that PROPFIND gives null): an EMPTY header is the
   * empty string and is kept. The category records the outbound `attendee` decision before this call
   * (ops/write.ts).
   */
  createEvent?(calendar: string, uid: string, ics: string): Promise<CalCreatedDto>;
  /**
   * Overwrites an event on the `event-put` route with `If-Match` set to the strong form of `etag` (ifMatchValue, src/
   * protocols/dav/caldav.ts; the tag of this call's snapshot, never the client's), after validating the path (first): a tag
   * of length 0 (checked untrimmed) or one that is `*` once trimmed is the bare internal error before any request. The new
   * tag as for createEvent.
   */
  putEvent?(event: string, ics: string, etag: string): Promise<CalPutDto>;
  /** Deletes an event on the `event-delete` route with `If-Match` (the strong form, as putEvent; the path validated first,
   *  then the same two refusals, before any request). */
  deleteEvent?(event: string, etag: string): Promise<null>;
}
