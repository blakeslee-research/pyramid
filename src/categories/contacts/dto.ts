// The contacts data model and the contacts connector interface (D4c-contacts; GATEWAY-CONTRACTS C§7 with the CardDAV
// reading of the amendments A-C1 and A-C2). CATEGORY code: a connector may import this module with `import type` only
// (rule C1), so everything a connector needs from it is a type; the value lists it holds are deep-frozen plain data all
// the same.
//
// The CardDAV resource form (A-C1), as for the calendar (src/categories/calendar/dto.ts). The connector interface is
// derived from what the old contacts code asked of CardDAV (src/contacts/service.ts, src/contacts/carddav.ts and
// src/contacts/card-index.ts at commit 60195b3, preserved byte for byte except their import specifiers as the frozen
// copies test/oracle/contacts-{service,carddav,card-index}-head.ts): whole resources cross the connector boundary (the raw
// vCard text and the server's entity tag), while the batching of multiget, the index, the gates, the edits, quotas and
// backups stay in category code, in the old order.
//
// Locals are DAV paths (A-C2), exactly as the server spelled them: never decoded, normalized or re-encoded. A path passes
// isValidPath (src/protocols/dav/href.ts) and is at most 2,048 characters; an address book local ends with '/', a card
// local with '.vcf' in any letter case. The category encodes ids from these paths with encodePathId exactly as the old
// service did.
//
// What the schemas guarantee (SEC-79, SEC-111), as in the calendar data model: every result a connector method returns is
// parsed by its schema in the category's method table (module.ts) before category code sees it, and category code only
// ever sees the PARSE OUTPUT. Each exported schema first takes a snapshot that reads own property descriptors only, through
// the captured built-ins of src/core/intrinsics (the own, enumerable, string-keyed DATA properties of plain objects and the
// elements of genuine arrays; an accessor, a function, a symbol, bigint or non-finite number, a hole, an object of any other
// kind, a `__proto__` key, a cycle or nesting deeper than 16 is refused, and no code of the value runs); unknown keys are
// refused with the fixed message 'unknown key' and the object's path only; the output is a fresh copy. No field holds
// untrusted text for presentation: every text field is a string, and only the category's presenter builds untrusted text
// from these strings (SEC-111).
//
// Caps: today's bounds, never tighter. CONTACTS_DTO_CAPS lists each with its arithmetic.
import { z } from 'zod';
import type { ErrorCode } from '../../core/errors';
import {
  defineProperty, freeze, hasOwn, isArray, isFiniteNumber, keys, newSet, objectPrototype, ownDescriptor, protoOf, setAdd, setHas,
} from '../../core/intrinsics';
import { LIMITS } from '../../core/limits';
import type { ContactsCapability } from '../../gateway/contract';
import { isValidPath } from '../../protocols/dav/href';

export type { ContactsCapability } from '../../gateway/contract';

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
/** Mutual assignability (readonly modifiers aside): what a schema's output must be to stand for a declared type. */
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
/** A DTO with its array members mutable (a schema's output arrays are mutable). */
type MutArrays<T> = { -readonly [K in keyof T]: T[K] extends readonly (infer U)[] ? U[] : T[K] };

// =====================================================================================================================
// Value lists (deep-frozen plain data)

/** The closed contacts capability vocabulary (C§9): every member of the contract's ContactsCapability, once. */
export const CONTACTS_CAPABILITIES = freeze([
  'contacts.provenance.marker', 'contacts.birthday.partial', 'contacts.labels.free',
] as const satisfies readonly ContactsCapability[]);
/** Compile time: the list holds every member of ContactsCapability. */
export type ContactsCapabilitiesAreComplete = Assert<Equal<Exclude<ContactsCapability, (typeof CONTACTS_CAPABILITIES)[number]>, never>>;

/** Every error code (src/core/errors.ts ErrorCode, every member once), in ErrorCode order. */
export const CONTACTS_ERROR_CODES = freeze([
  'invalid_input', 'not_found', 'stale_id', 'conflict', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'busy',
  'rate_limited', 'too_large', 'unsupported', 'upstream_unavailable', 'upstream_auth_failed', 'circuit_open', 'disabled',
  'outcome_unknown', 'in_progress', 'internal',
] as const satisfies readonly ErrorCode[]);
/** Compile time: the list holds every ErrorCode. */
export type ContactsErrorCodesAreComplete = Assert<Equal<Exclude<ErrorCode, (typeof CONTACTS_ERROR_CODES)[number]>, never>>;

// =====================================================================================================================
// Caps

/**
 * The smallest multistatus `response` element, in bytes, that yields one listed card (the old CardDav.list, over the
 * Depth-1 book PROPFIND): the filter needs only an href that passes the path rules and ends in '.vcf' (a card typed
 * text/vcard needs a propstat as well, which is longer), and the listing drops a repeated path. The shortest card path
 * directly inside the shortest book under the shortest home is '/a/.vcf':
 *   <response><href>/a/.vcf</href></response>
 * = 41 bytes (test/unit/categories/contacts/interfaces.test.ts builds it).
 */
export const CARD_LISTING_MIN_RESPONSE_BYTES = 41;
/**
 * The smallest `response` element that yields one fetched card (the old CardDav.multiget, over the addressbook-multiget
 * REPORT): an href naming a wanted path and a 2xx propstat holding address-data (which may be empty):
 *   <response><href>/a/.vcf</href><propstat><prop><C:address-data/></prop><status>HTTP/1 200</status></propstat></response>
 * = 119 bytes.
 */
export const CARD_FETCHED_MIN_RESPONSE_BYTES = 119;
/**
 * The smallest `response` element that makes a path `missing`: an href naming a wanted path and its own 404 status:
 *   <response><href>/a/.vcf</href><status>HTTP/1 404</status></response>
 * = 68 bytes.
 */
export const CARD_MISSING_MIN_RESPONSE_BYTES = 68;

/** The caps, each with where the old code bounds the value. */
export const CONTACTS_DTO_CAPS = freeze({
  /** A local (a book or card path), characters: isValidPath's MAX_HREF_CHARS (src/protocols/dav/href.ts). */
  pathChars: 2_048,
  /** A card's vCard text and every entity tag, UTF-16 units: the text comes from a response of at most
   *  LIMITS.davMaxResponseBytes (8 MiB = 8,388,608) bytes, and a decoded UTF-8 text never has more UTF-16 units than its
   *  bytes. Tags are passed through at any length today (strongEtag only shortens), and the tool input cap of 256 applies
   *  to what a client sends back, as today. */
  textChars: LIMITS.davMaxResponseBytes,
  /** Cards in one listing. At least CARD_LISTING_MIN_RESPONSE_BYTES (41) per card gives at most 8,388,608 / 41 =
   *  204,600.2, so 204,600 cards; the cap is that bound. */
  listedCards: 204_600,
  /** Cards in one multiget answer: at least CARD_FETCHED_MIN_RESPONSE_BYTES (119) per card gives at most 8,388,608 / 119 =
   *  70,492.5, so 70,492 cards. */
  fetchedCards: 70_492,
  /** Missing paths in one multiget answer: at least CARD_MISSING_MIN_RESPONSE_BYTES (68) per path gives at most
   *  8,388,608 / 68 = 123,361.9, so 123,361 paths. */
  missingPaths: 123_361,
} as const);

// =====================================================================================================================
// The snapshot: plain data only, read through descriptors, so that no code of the value ever runs (a copy of the calendar
// data model's: the same rules)

const NOT_PLAIN = Symbol('not plain data');
/** The realm's own Array.prototype (an array literal's prototype is the intrinsic, whatever the global `Array` holds). */
const ARRAY_PROTOTYPE: object = protoOf([]) as object;
const MAX_COPY_DEPTH = 16;
/** No connector-facing object has more than 6 keys. */
const MAX_COPY_KEYS = 64;
/** At least every array cap above. */
const MAX_COPY_ELEMENTS: number = CONTACTS_DTO_CAPS.listedCards;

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

/** A DAV path as the old code validates every server path (isValidPath), at most CONTACTS_DTO_CAPS.pathChars long. */
const PathZ = z.string().max(CONTACTS_DTO_CAPS.pathChars).refine((p) => isValidPath(p), { message: 'invalid path' });
/** An address book path: the old code's collection paths end with '/'. */
const BookPathZ = PathZ.refine((p) => p.endsWith('/'), { message: 'not a collection path' });
/** A card path: the old code's contact paths (resolveResourcePath 'contact') end with '.vcf' in any letter case. */
const CardPathZ = PathZ.refine((p) => p.toLowerCase().endsWith('.vcf'), { message: 'not a card path' });
/** An entity tag as the old code passes it on (strong form when well-formed, else verbatim; empty when the server sent
 *  an empty ETag header), or null. */
const EtagZ = z.string().max(CONTACTS_DTO_CAPS.textChars).nullable();

// =====================================================================================================================
// The connector-facing shapes

const listedCardShape = strict({
  /** The card's path exactly as the server's href spelled it, directly inside the book. */
  path: CardPathZ,
  /** getetag of the response, in strong form when well-formed (getetagOf), or null. */
  etag: EtagZ,
});
const fetchedCardShape = strict({
  /** The card's path exactly as the server's href spelled it. */
  path: CardPathZ,
  etag: EtagZ,
  /** address-data's text, unparsed (it may be empty). */
  data: z.string().max(CONTACTS_DTO_CAPS.textChars),
});

/** One card of a listing. */
export interface ListedCardDto { readonly path: string; readonly etag: string | null }
/** One card of a multiget answer: whole, unparsed. */
export interface FetchedCardDto { readonly path: string; readonly etag: string | null; readonly data: string }
/** A Depth-1 listing of the address book: its path and its cards, in server order, a repeated path dropped. */
export interface CardListingDto { readonly book: string; readonly cards: readonly ListedCardDto[] }
/** One multiget answer: the cards it carried (the first answer for a path wins), and the wanted paths the server
 *  answered 404 for. A card the server did not answer for is in neither. */
export interface CardBatchDto { readonly cards: readonly FetchedCardDto[]; readonly missing: readonly string[] }
/** A created card: its path (`<book><UID>.vcf`, a card path of at most CONTACTS_DTO_CAPS.pathChars characters) and the
 *  entity tag the PUT answered with, else the card-etag PROPFIND's, else null. */
export interface CardCreatedDto { readonly local: string; readonly etag: string | null }
/** The entity tag a write answered with (the PUT's, else the card-etag PROPFIND's), or null. */
export interface CardEtagDto { readonly etag: string | null }
/** S5a: the address books of the account's home, in server order, at most 100; `chosen` marks the one that is used. */
export interface CardBookListDto { readonly books: readonly { readonly path: string; readonly name: string; readonly chosen: boolean }[] }

export const CardListingDto = plain(strict({
  book: BookPathZ,
  cards: z.array(listedCardShape).max(CONTACTS_DTO_CAPS.listedCards),
}));
export const CardBatchDto = plain(strict({
  cards: z.array(fetchedCardShape).max(CONTACTS_DTO_CAPS.fetchedCards),
  missing: z.array(CardPathZ).max(CONTACTS_DTO_CAPS.missingPaths),
}));
export const CardCreatedDto = plain(strict({ local: CardPathZ, etag: EtagZ }));
export const CardEtagDto = plain(strict({ etag: EtagZ }));
export const CardBookListDto = plain(strict({
  books: z.array(strict({ path: BookPathZ, name: z.string().max(200), chosen: z.boolean() })).max(100),
}));
/** A book path (book()'s answer). */
export const BookPathDto = plain(BookPathZ);
/** Methods that answer nothing (snapshot: the core records the response; deleteCard). A `z.null()`, behind the same
 *  snapshot as every other schema. */
export const ContactsNullDto = plain(z.null());

/** Compile time: each schema parses to exactly its declared type (readonly modifiers aside). */
export type ContactsSchemasMatchTypes = [
  Assert<Same<z.output<typeof CardListingDto>, MutArrays<CardListingDto>>>,
  Assert<Same<z.output<typeof CardBatchDto>, MutArrays<CardBatchDto>>>,
  Assert<Same<z.output<typeof CardCreatedDto>, CardCreatedDto>>,
  Assert<Same<z.output<typeof CardEtagDto>, CardEtagDto>>,
  Assert<Same<z.output<typeof CardBookListDto>, MutArrays<CardBookListDto>>>,
  Assert<Same<z.output<typeof BookPathDto>, string>>,
  Assert<Same<z.output<typeof ContactsNullDto>, null>>,
];

/** Every connector-facing schema, by name (the module's `dto`). */
export const CONTACTS_DTO = freeze({ CardListingDto, CardBatchDto, CardCreatedDto, CardEtagDto, CardBookListDto, BookPathDto, ContactsNullDto });

// =====================================================================================================================
// The closed vocabulary of errors contacts connector code may raise
//
// As for the calendar (src/categories/calendar/dto.ts): an error raised BELOW the connector (DavClient, the egress, the
// handle) is recorded by identity and passes the checked connector's sanitizer unchanged; an error raised in the category
// is never sanitized. What connector code itself raises is rebuilt from this table by the generalized sanitizer
// (src/gateway/call-context.ts, `errorDto`), its detail copied as field, reason, limit, retryAfterSec in that order; any
// other value thrown is the bare internal error plus one `connector_error` line. No contacts connector raises a hint.

/** The detail keys a contacts connector error may carry (SafeDetail without `ids` and without `hint`). */
export type ContactsConnectorDetailKey = 'field' | 'reason' | 'limit' | 'retryAfterSec';
/** The input fields a contacts connector error may name: resolveResourcePath's for a contact (src/protocols/dav/href.ts). */
export const CONTACTS_ERROR_FIELDS = freeze(['id'] as const);
export type ContactsErrorField = (typeof CONTACTS_ERROR_FIELDS)[number];
/** One row: the detail keys the code may carry, and the closed lists of its reasons and fields. */
export interface ContactsConnectorErrorRow {
  readonly keys: readonly ContactsConnectorDetailKey[];
  readonly reasons: readonly string[];
  readonly fields: readonly ContactsErrorField[];
}
/** The table: at most one row per code; a code without a row is outside the vocabulary. */
export type ContactsConnectorErrorTable = { readonly [C in ErrorCode]?: ContactsConnectorErrorRow };

const errorRow = (keysAllowed: readonly ContactsConnectorDetailKey[], reasons: readonly string[], fields: readonly ContactsErrorField[]): ContactsConnectorErrorRow =>
  freeze({ keys: freeze([...keysAllowed]), reasons: freeze([...reasons]), fields: freeze([...fields]) });

export const CONTACTS_CONNECTOR_ERRORS: ContactsConnectorErrorTable = freeze({
  // contacts connector errors: begin
  // The entries are the contacts category's: what the source scan of the CardDAV connectors' import closure finds
  // (test/unit/categories/contacts/errors-scan.test.ts), in ErrorCode order.
  /** resolveResourcePath (src/protocols/dav/href.ts), on a contact path: a path that fails the path rules, lies outside the
   *  address book or has the wrong ending, '' included. */
  invalid_input: errorRow(['field'], [], ['id']),
  /** addressbook_missing: discoverHomeVia's CardDAV branch, no address book in the home (src/protocols/dav/connector-io.ts). */
  not_found: errorRow(['reason'], ['addressbook_missing'], []),
  /** pathFromHref (href.ts): href_invalid, href_foreign. parseXml (src/protocols/dav/xml.ts): xml_rejected, xml_invalid. The
   *  multistatus reader (src/protocols/dav/multistatus.ts): xml_unexpected. discoverHomeVia (connector-io.ts):
   *  discovery_invalid, principal_missing, home_missing. */
  upstream_unavailable: errorRow(['reason'], [
    'href_invalid', 'href_foreign', 'xml_rejected', 'xml_invalid', 'xml_unexpected', 'discovery_invalid', 'principal_missing', 'home_missing',
  ], []),
  /** Bare only: an empty or `*` If-Match tag, a non-2xx response reaching the connector, a depth other than 0 or 1, a preset
   *  the settings cannot form, renderXml's refusals, resolveResourcePath's invalid home, and connector-io.ts's unknown
   *  service and unusable entry URL. */
  internal: errorRow([], [], []),
  // contacts connector errors: end
});

/** The vocabulary's rules: each present key allowed for the code, the reason and the field each in the code's list. */
function withinContactsVocabulary(e: { readonly code: string; readonly detail: Readonly<Partial<Record<ContactsConnectorDetailKey, unknown>>> }): boolean {
  if (!hasOwn(CONTACTS_CONNECTOR_ERRORS, e.code)) return false;
  const row = (CONTACTS_CONNECTOR_ERRORS as Readonly<Record<string, ContactsConnectorErrorRow | undefined>>)[e.code];
  if (row === undefined) return false;
  const listed = (list: readonly string[], v: unknown): boolean => {
    for (let i = 0; i < list.length; i++) if (list[i] === v) return true;
    return false;
  };
  const present = keys(e.detail);
  for (let i = 0; i < present.length; i++) {
    const k = present[i] as ContactsConnectorDetailKey;
    if (e.detail[k] !== undefined && !listed(row.keys, k)) return false;
  }
  const reason = e.detail.reason;
  if (reason !== undefined && !listed(row.reasons, reason)) return false;
  const field = e.detail.field;
  return field === undefined || listed(row.fields, field);
}

const errorDetailShape = strict({
  field: z.enum(CONTACTS_ERROR_FIELDS).optional(),
  reason: z.string().regex(/^[a-z][a-z0-9_]{0,40}$/).optional(),
  /** The limits the code reports are at most LIMITS.backupMaxTotalBytes. */
  limit: z.number().int().min(0).max(LIMITS.backupMaxTotalBytes).optional(),
  /** Retry-After values are clamped to 1..3600 (src/gateway/kit.ts). */
  retryAfterSec: z.number().int().min(1).max(3600).optional(),
});
/** One contacts connector error, as the checked connector's sanitizer parses what connector code throws: a code and a
 *  detail within that code's row of CONTACTS_CONNECTOR_ERRORS (every other ErrorCode is refused). */
export const ContactsConnectorErrorDto = plain(strict({ code: z.enum(CONTACTS_ERROR_CODES), detail: errorDetailShape })
  .refine(withinContactsVocabulary, { message: 'outside the connector error vocabulary' }));
export type ContactsConnectorErrorDto = z.output<typeof ContactsConnectorErrorDto>;

// =====================================================================================================================
// The connector interface (A-C1). Every argument is plain data the category built; every result is parsed by the schema
// of the module's method table before category code sees it. A connector does DAV protocol work only, through its
// handles: no policy, quota, gate, backup, batching, index, presentation or id encoding, and no retry (the DAV transport
// below the handle retries reads as today).
//
// Home acquisition is NOT memoised per instance (this differs from the calendar). The old code acquired the home at each
// call site: the index sync used withHome, and `CardDav.home()` called the discovery function again, so a create made two
// cache reads. Each method acquires the home as its old call site did, with the cache read on EVERY call, and the
// comparison pins the order of the state calls.
//
// Multiget orchestration (batches of LIMITS.cardMultigetBatch, at most 2 in flight, the recursive split on too_large, the
// `card_too_large` line and the per-batch index apply) stays in the category, so the interleaving of state calls and
// requests is the old code's. `multiget` is ONE addressbook-multiget REPORT of at most 20 paths; a too_large failure
// passes through by identity.
//
// The skipped-entries lines. The listing writes one `card_href_skipped` event `{ route, count }` per accepted response
// whose parse or filter skipped an entry (foreign, invalid or duplicate hrefs), and a failed etag lookup after a write one
// `etag_lookup_failed` event; the core renders both as the old lines. The multistatus parse's own `skip_malformed` event
// is reported as in the calendar.

export interface ContactsConnector {
  /**
   * The path of the account's address book (getHome semantics): the cache is read EVERY call, a miss runs the
   * `principal` and `home-set` PROPFINDs and writes the 24 h cache entry; no address book in the home is
   * not_found{addressbook_missing}. No request beyond the home acquisition.
   */
  book(): Promise<string>;
  /**
   * The cards of the book (the old CardDav.list), under withHome's semantics: the cached home is used, and a `not_found`
   * from the listing while the home came from the cache deletes the cache entry (every failure swallowed) and acquires the
   * home once more. One Depth-1 PROPFIND on the `book-list` route. Keeps a resource whose href ends in '.vcf' or whose
   * content type starts with text/vcard, skips a foreign, invalid or repeated href (event `card_href_skipped`, once).
   */
  listCards(): Promise<CardListingDto>;
  /**
   * S5a, for the owner's connection check only (no tool calls it): the address books of the home, after the home
   * acquisition of book(), by one Depth-1 `home-list` PROPFIND, a repeated path dropped, at most 100. May be absent.
   */
  listBooks?(): Promise<CardBookListDto>;
  /**
   * ONE addressbook-multiget REPORT on the book (the `multiget` route) for at most 20 paths. Only wanted paths are kept,
   * the first answer for a path wins, a response without address-data is `missing` when its own or a propstat's status is
   * 404 and in neither list otherwise. A too_large failure passes through by identity.
   */
  multiget(book: string, paths: readonly string[]): Promise<CardBatchDto>;
  /**
   * One GET of a card on the snapshot route `card-get`, after acquiring the home and validating the path
   * (resolveResourcePath 'contact': invalid_input{field:'id'}). The core records the response (body text, strong entity
   * tag or null, host, collection, raw path and the parsed card); the category reads them from the call context, so this
   * answers null.
   */
  snapshot(card: string): Promise<null>;
  /**
   * Creates `<book><uid>.vcf` with `If-None-Match: *` on the `card-create` route (never an overwrite) and answers the path it wrote
   * (`local`, which the category checks against book + uid + '.vcf') with the entity tag. The entity tag is
   * the PUT's ETag header in strong form; only an ABSENT header falls back (`??`) to a Depth-0 `card-etag` PROPFIND's
   * getetag, and any failure of that PROPFIND gives null (event `etag_lookup_failed`).
   */
  createCard?(book: string, uid: string, vcf: string): Promise<CardCreatedDto>;
  /**
   * Overwrites a card on the `card-put` route with `If-Match` set to the strong form of `etag` (an empty tag or `*` is
   * refused as the bare internal error before any request); the new tag as for createCard.
   */
  putCard?(card: string, vcf: string, etag: string): Promise<CardEtagDto>;
  /** Deletes a card on the `card-delete` route with `If-Match` (as putCard, the same refusals before any request). */
  deleteCard?(card: string, etag: string): Promise<null>;
}
