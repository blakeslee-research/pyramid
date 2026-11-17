// The contacts conformance suite (GATEWAY-CONTRACTS C§15, C§24; D4c-contacts). CATEGORY code, written against the
// contract's ConformanceTarget only: plain data (the fixture world) and functions (the cases). It imports no test framework
// and nothing under test/; the conformance kit (test/kit/conformance.ts) builds the handles, the world and the connector for
// each case, runs the case and adds the checks every connector must pass whatever its category. It mirrors the calendar
// suite (src/categories/calendar/conformance.ts): the same world machinery, the CardDAV layout and the contacts
// connector interface (./dto.ts) instead.
//
// THE WORLD. `ConformanceTarget.handles()` hands each case a fresh world (`h.world`, typed `unknown` by the contract). The
// cases use the scripted DAV world (test/kit/scripted-dav-world.ts over the in-memory FakeDav, seeded from a ContactsWorldSeed
// in iCloud's CardDAV layout) behind the REAL egress, the REAL DAV client's `send`, the REAL connector handles (route
// checker, snapshot recording and binding, backup mark, If-Match rule, write-redirect re-check, the `vcard-contact`
// inspector) and the production recorder of errors raised below the connector, built as the contacts call entry builds
// them. `contactsWorld(h.world)` checks at run time that the kit supplied one.
//
// THE CASES are the executable form of the ContactsConnector contract (dto.ts, the interface's doc comments): each has an id,
// the sentence it checks (CONTACTS_CONFORMANCE_CONTRACTS, also in every failure message) and a body that throws an Error
// describing the first difference. Every case also has a positive part that a connector whose every method refuses cannot
// satisfy, so no case passes vacuously. The sentences cover the contract's rules as written; they do not claim to cover
// everything a connector could get wrong.
//
// WHAT THE CASES DO NOT COVER. Servers other than the iCloud-shaped scripted server; request bodies byte for byte beyond
// the listing, the multiget and the lookup; methods running concurrently on one instance; the transport's retries and
// statuses (the calendar suite proves the DAV transport once: nothing in it is contacts-specific); response bodies that
// are not UTF-8; and the category's own rules (batching and splitting, the index, quotas, backups' content, the inspector's
// refusals), which the category's tests cover.
//
// THIS FILE IS TEST MATERIAL. Nothing reachable from the Worker's entry module imports it (pinned by
// test/unit/kit/conformance.test.ts): the category module carries no suite, and the kit joins the two (test/kit/suites.ts).
// Unusual characters are built from code points.
import { BridgeError } from '../../core/errors';
import type { ConformanceCase, ConformanceSuite, ConformanceTarget, ConnectorHandles } from '../../gateway/contract';
import {
  BookPathDto, CardBatchDto, CardCreatedDto, CardEtagDto, CardListingDto, CONTACTS_ERROR_FIELDS, ContactsConnectorErrorDto, type ContactsConnector,
} from './dto';

// =====================================================================================================================
// The world

/** An address book of the seed (besides the layout's own `card/`): its path and display name. */
export type ContactsWorldBookSeed = { readonly path: string; readonly displayname: string | null };
/** One card resource of the seed: its path, its vCard text (CRLF line ends) and its content type (default text/vcard). */
export type ContactsWorldCardSeed = { readonly path: string; readonly vcf: string; readonly contentType?: string };
/** A whole world: the books and cards under the iCloud layout (principal `/123/principal/`, home `/123/carddavhome/` on the
 *  partition host `p42-contacts.icloud.com`, its book `card/`, entry host `contacts.icloud.com`), and the canary strings. */
export type ContactsWorldSeed = {
  readonly books: readonly ContactsWorldBookSeed[];
  readonly cards: readonly ContactsWorldCardSeed[];
  readonly canaries: readonly string[];
};

/** One request the scripted server received (after the real handle, DAV client and egress let it through), in order. */
export interface ContactsWorldRequest {
  readonly method: string;
  readonly host: string;
  readonly path: string;
  readonly depth: string | null;
  readonly headers: readonly (readonly [string, string])[];
  readonly body: string;
}
/** One request the connector handed its handle (before any check). */
export interface ContactsConnectorRequest { readonly route: string; readonly method: string; readonly host: string | null; readonly path: string }
/** One call of the home cache as the state saw it. */
export interface ContactsCacheOp { readonly op: 'get' | 'put' | 'delete'; readonly key: string; readonly value: string | null; readonly ttl: number | null; readonly failed: boolean }
/** The snapshot the core recorded in this call. */
export interface ContactsWorldSnapshot {
  readonly route: string; readonly item: string; readonly owner: string; readonly host: string; readonly collection: string; readonly path: string;
  readonly etag: string | null; readonly backedUp: boolean;
}
/** One answer of the connector under test, as the connector itself gave it (beneath the core's checked connector). */
export interface ContactsConnectorAnswer { readonly method: string; readonly threw: boolean; readonly value: unknown }
/** A fault: the matching request answers `status` (with headers and body) without touching state, or fails on the network
 *  before or after it applied the request; `times` matching requests (default 1). */
export interface ContactsWorldFault {
  readonly method?: string; readonly path?: string; readonly host?: string; readonly at?: number; readonly times?: number;
  readonly status?: number; readonly headers?: Readonly<Record<string, string>>; readonly body?: string; readonly network?: 'before' | 'after';
}

/** What a contacts case may do with the world of its handles (the kit's `dav` world implements it). */
export interface ContactsConformanceWorld {
  // ---- set-up ----
  /** Creates or replaces a card; answers its new entity tag. */
  putCard(path: string, vcf: string): string;
  removeCard(path: string): void;
  /** Every request of `method` on `path` (with that Depth header, when given) gets this answer, before the built-in one. */
  answer(method: string, path: string, a: { readonly status?: number; readonly headers?: Readonly<Record<string, string>>; readonly body?: string | Uint8Array; readonly depth?: '0' | '1' }): void;
  fault(f: ContactsWorldFault): void;
  redirect(r: { readonly path: string; readonly to: string; readonly host?: string; readonly status?: 301 | 302 | 307 | 308; readonly times?: number }): void;
  failAuth(): void;
  etagStyle(s: 'strong' | 'weak-get'): void;
  omitPutEtag(on: boolean): void;
  failCache(op: 'get' | 'put' | 'delete', times: number, kind: 'error' | 'missing-method'): void;
  /** Writes `raw` as the connector's home cache value, as an earlier call would have; the cache operations so far are forgotten. */
  seedHomeCache(raw: string): Promise<void>;
  // ---- the category's part ----
  /** The backup step: reads the recorded snapshot's text, then marks the snapshot backed up; answers whether it is marked. */
  backup(): boolean;
  // ---- inspection ----
  snapshot(): ContactsWorldSnapshot | null;
  snapshotText(): string | null;
  requests(): readonly ContactsWorldRequest[];
  connectorRequests(): readonly ContactsConnectorRequest[];
  cacheOps(): readonly ContactsCacheOp[];
  /** A card as the server holds it now (raw path), or null. */
  storedCard(path: string): { readonly body: string; readonly etag: string } | null;
  raisedBelow(): readonly unknown[];
  logLines(): readonly string[];
  /** Every h.log.event the connector attempted, as JSON `{code, fields}` (including those the handle dropped). */
  connectorLogAttempts(): readonly string[];
  consoleLines(): readonly string[];
  connectorAnswers(): readonly ContactsConnectorAnswer[];
  canaries(): readonly string[];
}

const WORLD_METHODS = [
  'putCard', 'removeCard', 'answer', 'fault', 'redirect', 'failAuth', 'etagStyle', 'omitPutEtag', 'failCache', 'seedHomeCache', 'backup',
  'snapshot', 'snapshotText', 'requests', 'connectorRequests', 'cacheOps', 'storedCard', 'raisedBelow', 'logLines', 'connectorLogAttempts',
  'consoleLines', 'connectorAnswers', 'canaries',
] as const;

/** The world of a case's handles as a contacts world; throws when the kit supplied none. */
export function contactsWorld(world: unknown): ContactsConformanceWorld {
  if (typeof world !== 'object' || world === null) throw new Error('the conformance kit supplied no contacts world (h.world)');
  for (const k of WORLD_METHODS) {
    if (typeof (world as Record<string, unknown>)[k] !== 'function') throw new Error(`the conformance kit's world is not a contacts world (no ${k}())`);
  }
  return world as ContactsConformanceWorld;
}

// =====================================================================================================================
// The fixture world (plain data)

/** The layout every contacts world serves (FakeDav.icloud: dsid 123). */
export const CARD_LAYOUT = Object.freeze({
  entryHost: 'contacts.icloud.com',
  homeHost: 'p42-contacts.icloud.com',
  /** Another partition of the same service (a redirect target the declarations admit). */
  otherHost: 'p43-contacts.icloud.com',
  principal: '/123/principal/',
  home: '/123/carddavhome/',
  book: '/123/carddavhome/card/',
  /** A home of another account number: the declared routes match it, the server has nothing there. */
  staleHome: '/999/carddavhome/',
  staleBook: '/999/carddavhome/card/',
});

const CANARY_NAME = 'zqCARDNAMEcanary7W';
const CANARY_NOTE = 'zqCARDNOTEcanary5X';
const CANARY_FILE = 'zqCARDFILEcanary3V';
const CANARY_ETAG = 'zqETAGcanary9P';
const CANARY_HEADER = 'zqHEADERcanary4K';
const CANARY_CACHE = 'zqCACHEcanary6J';
export const CONTACTS_CANARIES: readonly string[] = Object.freeze([CANARY_NAME, CANARY_NOTE, CANARY_FILE, CANARY_ETAG, CANARY_HEADER, CANARY_CACHE]);

const C = (cp: number): string => String.fromCodePoint(cp);
const CRLF = `${C(13)}${C(10)}`;

/** A vCard 3.0 text with a name and the given further lines (CRLF-terminated). */
function vcard(uid: string, fn: string, extra: readonly string[] = []): string {
  return ['BEGIN:VCARD', 'VERSION:3.0', `UID:${uid}`, `FN:${fn}`, `N:${fn.split(' ').reverse().join(';')};;;`, ...extra, 'END:VCARD', ''].join(CRLF);
}
/** `text` with one more line before END:VCARD (a legal edit of a card). */
function withLine(text: string, line: string): string {
  return text.replace(`END:VCARD${CRLF}`, `${line}${CRLF}END:VCARD${CRLF}`);
}

const BOOK = CARD_LAYOUT.book;
const WORK_BOOK = `${CARD_LAYOUT.home}work/`;
const C1 = `${BOOK}C1.vcf`;
const C2 = `${BOOK}C2.vcf`;
const W1 = `${WORK_BOOK}W1.vcf`;
const CANARY_PATH = `${BOOK}${CANARY_FILE}.vcf`;
const CARD1 = vcard('C1', 'Ada Lovelace', ['EMAIL;TYPE=work:ada@example.com', 'TEL;TYPE=cell:+44 20 7946 0958']);
const CARD2 = vcard('C2', 'Bob Plain');
const EDITED1 = withLine(CARD1, 'NOTE:edited');

/** The standard world: the layout's book with three cards, and a second book with one. */
export const CONTACTS_WORLD_SEED: ContactsWorldSeed = Object.freeze({
  books: [{ path: WORK_BOOK, displayname: 'Work' }],
  cards: [
    { path: C1, vcf: CARD1 },
    { path: C2, vcf: CARD2 },
    { path: W1, vcf: vcard('W1', 'Work Mate') },
    { path: CANARY_PATH, vcf: vcard('CANARY', CANARY_NAME, [`NOTE:${CANARY_NOTE}`]) },
  ],
  canaries: CONTACTS_CANARIES,
});

/** Today's cache value of a home (JSON.stringify({ v: 1, ...home }), keys in that order). `dsid`: the account number. */
function homeValue(dsid: string, extra = ''): string {
  return `{"v":1,"origin":"https://${CARD_LAYOUT.homeHost}","principalPath":"/${dsid}/principal/","homePath":"/${dsid}/carddavhome/","collectionPath":"/${dsid}/carddavhome/card/"${extra}}`;
}
const VALID_HOME = homeValue('123');
const STALE_HOME = homeValue('999');

// =====================================================================================================================
// The contract sentences (one per case; every failure message repeats its sentence)

export const CONTACTS_CONFORMANCE_CONTRACTS = {
  'con.home.cold': 'With no cached home, book() acquires it by discovery: PROPFIND current-user-principal on the entry URL (Depth 0), PROPFIND addressbook-home-set on the principal (Depth 0), PROPFIND of the home (Depth 1), then one cache write of today\'s value for 24 hours; it reads the cache once. listCards reads the cache twice (withHome).',
  'con.home.cached': 'A valid cached home is used with no discovery request: book() reads the cache once and sends nothing; listCards reads it twice and sends only the listing.',
  'con.home.corrupted': 'A cached value that is not a home (not JSON, another version, an origin the preset does not admit, no address book) counts as no home: discovery runs and the cache is rewritten with today\'s value.',
  'con.home.stale-rediscovered': 'listCards on a cached home whose listing answers not found deletes the cache entry, acquires the home again (reading the cache once more, then discovering) and lists once more at the new home.',
  'con.home.fresh-not-found': 'A not-found listing at a home that did not come from the cache is not retried (no cache delete, no second discovery); only listCards re-discovers: not-found answers to any other method on a cached home pass on with no delete and no discovery; and when the cache delete fails, the second acquisition reuses the stale home without discovery.',
  'con.home.book-every-call': 'The home is NOT memoised: book() reads the cache on every call, however many times one instance calls it.',
  'con.home.held-after-book': 'A request after book() or listCards() on the same instance (multiget, snapshot, createCard, putCard, deleteCard) uses the home they acquired and never reads the cache or discovers again; on an instance that has acquired none, the first of these reads the cache once.',
  'con.home.cache-failures-swallowed': 'Every failure of the home cache (get, put, delete; a store error or a missing state method) is swallowed: it only costs a rediscovery and never reaches the category.',
  'con.home.discovery-errors': 'Discovery failures are the closed errors: no principal is upstream_unavailable{principal_missing}; no home set {home_missing}; a principal or home on an origin the preset does not admit, or a home path not ending in "/", {discovery_invalid}; a home with no address book is not_found{addressbook_missing}, from book() and listCards alike; nothing is cached.',
  'con.book.selection': 'The address book is the home\'s first collection typed addressbook whose path ends in "/card/", else the first one; the home itself, a plain collection and a book outside the home are never chosen; the path is the server\'s spelling and is what the cache holds.',
  'con.list.filter': 'listCards answers the cards of the book in server order, as the server spelled them: a resource whose href ends in .vcf (any case) or is typed text/vcard, directly inside the book; not the book itself, nor a resource that is neither; a nested, foreign, text/vcard-typed-but-not-.vcf or repeated href is skipped, once each.',
  'con.list.etags': 'Each card\'s entity tag is its getetag in strong form (a weak tag strengthened), or null when absent; every card is answered however many (205 and more) with one request.',
  'con.list.request': 'The listing is one Depth-1 PROPFIND (book-list) on the book, on the home\'s host, with the application/xml content type, whose body asks getetag and getcontenttype.',
  'con.list.skipped-once': 'Each response whose multistatus parse skipped malformed hrefs yields exactly one skip_malformed event {route, count}; a listing whose own filter skipped hrefs yields exactly one card_href_skipped event {count}, after it; a response without skipped hrefs yields neither; the core renders them as today\'s lines.',
  'con.multiget.request': 'multiget sends exactly one addressbook-multiget REPORT (multiget, Depth 1) on the book, whose body asks getetag and address-data and names the given paths in order, and answers the cards in the server\'s order with their path, strong tag (or null) and data.',
  'con.multiget.wanted-only': 'Only wanted paths are kept: an unwanted path, a nested or foreign href and a repeated path (the first answer wins) are dropped; a wanted path answered 404 (its own status, or its address-data\'s) is missing; a wanted path without address-data and without a 404 is in neither list; address-data is answered exactly as received (padding kept, empty as the empty string).',
  'con.multiget.too-large': 'A multiget the server answers 413 (too large) fails with the transport\'s too_large, passed on by identity after exactly one request: it is not split, retried or turned into anything else by the connector.',
  'con.snapshot.one-get': 'snapshot sends exactly one GET (card-get) on the home\'s host with no conditional or Depth header and answers null; the core records the item, owner, host, raw path, collection, the exact body text (non-ASCII kept) and the entity tag in strong form, and a tag-less answer is recorded with a null tag.',
  'con.snapshot.not-found': 'A GET of a missing card is the transport\'s not_found, passed by identity, and records nothing.',
  'con.ids.invalid-after-home': 'snapshot, putCard and deleteCard of an empty or invalid path (outside the book, not ending in .vcf, a dot segment, a nested name), and createCard under an invalid book or UID, refuse with invalid_input{field:"id"} only after the home acquisition (its cache read and, on a cold cache, its discovery) and before any request of their own.',
  'con.create.request': 'createCard PUTs <book><uid>.vcf on card-create with If-None-Match: * and the vCard content type, the body as the UTF-8 bytes of the text (a lone surrogate as U+FFFD), and answers that path and the strong form of the PUT\'s ETag header with no further request.',
  'con.create.etag-lookup': 'Only an absent ETag header triggers one Depth-0 getetag PROPFIND (card-etag) of the new path, whose first getetag is the tag; its failure gives null and one etag_lookup_failed event; an empty header is kept as the empty string with no lookup; a weak header is strengthened.',
  'con.create.never-overwrites': 'createCard never overwrites: on an existing path the server\'s 412 is the transport\'s conflict, passed by identity, with no retry and no lookup, and the existing card is unchanged.',
  'con.put.sent': 'After the snapshot and the backup, putCard PUTs the snapshot\'s path on card-put with If-Match set to the given tag, the vCard content type and the body\'s UTF-8 bytes, and answers the strong form of the response\'s ETag (the card-etag lookup\'s when the header is absent).',
  'con.put.tag-forms': 'putCard and deleteCard send the strong form of the tag they are given (W/"x" as "x").',
  'con.put.refusals': 'An empty tag (untrimmed) or "*" (trimmed) is the bare internal error raised by the connector before any request, for putCard and deleteCard; the path is checked before the tag (an invalid path with an empty tag is invalid_input{field:"id"}).',
  'con.delete.sent': 'After the snapshot and the backup, deleteCard sends one DELETE (card-delete) of the snapshot\'s path with If-Match set to the given tag and no body, and answers null; the card is gone.',
  'con.conflict-412': 'A 412 on a write is the transport\'s conflict, passed to the category by identity: never swallowed, never retried, never followed by an entity-tag lookup.',
  'con.refuse.no-snapshot': 'An overwrite or delete without a snapshot in the call is refused before the wire (a DELETE: internal{snapshot_missing}; a PUT: the body inspector runs first and, with no bound snapshot, refuses it: internal{inspector_refused}), and the refusal reaches the category unchanged.',
  'con.refuse.other-item-or-tag': 'An overwrite or delete of another card than the snapshot\'s is refused before the wire (a DELETE: internal{snapshot_missing}; a PUT: internal{inspector_refused}, the inspector having no bound snapshot); so is a write whose tag names another version than the snapshot\'s, or one after a snapshot without a tag.',
  'con.refuse.no-backup': 'An overwrite or delete before the backup step marked the snapshot backed up is refused before the wire (internal{backup_missing}).',
  'con.refuse.read-call': 'A write method in a read call is refused before the connector runs (internal{read_session}), and nothing is sent.',
  'con.redirect.partition': 'A write redirected to the same path on another partition host is followed and lands there.',
  'con.redirect.other-path': 'A write redirected to another path is refused (upstream_unavailable{redirect_rejected}, passed by identity), nothing is written there, and the connector does not write the other path itself.',
  'con.errors.below-identity': 'Errors raised below the connector (authentication 401, too large 413, an oversized answer, the deadline) reach the category as the very object raised.',
  'con.errors.fields': 'A connector naming a field its method may not name loses it (the core turns that error into the bare internal error), so the declaration\'s errorFields lists, for every method the connector implements, the fields of CONTACTS_ERROR_FIELDS its errors may name; snapshot lists id, and snapshot of an empty path arrives as invalid_input{field:"id"}.',
  'con.errors.vocabulary': 'Every error the connector itself raises is in the closed contacts vocabulary and reaches the category with the same code and detail; errors raised below pass untouched.',
  'con.caps': 'An answer at a schema cap is accepted (a 2,048-character card path), and one past a cap is refused by the category\'s schema, not by the connector.',
  'con.canary': 'No upstream data (names, card text and paths, entity tags, response headers, cached values) and no credential reaches a log line, an attempted connector log event, the console, or an error the connector throws.',
  'con.requests.declared': 'Every request names its declared route and its host explicitly (the entry host for the first discovery request, else the host of the origin the path came from), and no request of a full flow is refused by the checker.',
  'con.no-card-urls': 'URLs found inside a card (PHOTO, URL, a vCard 4 SOURCE) are never requested: only the book and its .vcf resources are, whatever the card says.',
} as const;
export type ContactsConformanceCaseId = keyof typeof CONTACTS_CONFORMANCE_CONTRACTS;

// =====================================================================================================================
// Case helpers

type Target = ConformanceTarget<ContactsConnector>;
interface Call {
  readonly c: ContactsConnector;
  readonly w: ContactsConformanceWorld;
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
async function rejectsFromBelow(w: ContactsConformanceWorld, p: Promise<unknown>, code: string, detail: Readonly<Record<string, unknown>> | 'bare' | null, what: string): Promise<BridgeError> {
  const e = await rejects(p, code, detail, what);
  check(w.raisedBelow().includes(e), `${what}: the ${code} the category received is not the object raised below the connector`);
  return e;
}

/** Fresh handles (a write call unless said otherwise) and the connector as the core calls it. `cache`: a home cache value
 *  written first (as an earlier call would have). */
async function open(t: Target, o: { readonly mode?: 'read' | 'write'; readonly deadlineMs?: number; readonly cache?: string; readonly setup?: (w: ContactsConformanceWorld) => void } = {}): Promise<Call> {
  const h = t.handles({ mode: o.mode ?? 'write', ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}) });
  const w = contactsWorld(h.world);
  o.setup?.(w);
  if (o.cache !== undefined) await w.seedHomeCache(o.cache);
  return { c: t.connector(h), w, h };
}

/** `METHOD host path dDEPTH` of every request the server received. */
function wire(w: ContactsConformanceWorld): string[] {
  return w.requests().map((r) => `${r.method} ${r.host}${r.path}${r.depth === null ? '' : ` d${r.depth}`}`);
}
const DISCOVERY: readonly string[] = [
  `PROPFIND ${CARD_LAYOUT.entryHost}/ d0`, `PROPFIND ${CARD_LAYOUT.entryHost}${CARD_LAYOUT.principal} d0`, `PROPFIND ${CARD_LAYOUT.homeHost}${CARD_LAYOUT.home} d1`,
];
const LISTING = `PROPFIND ${CARD_LAYOUT.homeHost}${BOOK} d1`;
const REPORT = `REPORT ${CARD_LAYOUT.homeHost}${BOOK} d1`;
/** The ops of the home cache, as `op` or `op!` (failed), in order. */
function cacheOps(w: ContactsConformanceWorld): string[] {
  return w.cacheOps().map((o) => `${o.op}${o.failed ? '!' : ''}`);
}
function header(r: ContactsWorldRequest, name: string): string | null {
  const f = r.headers.find(([k]) => k === name);
  return f === undefined ? null : f[1];
}
function writes(w: ContactsConformanceWorld): ContactsWorldRequest[] {
  return w.requests().filter((r) => r.method === 'PUT' || r.method === 'DELETE');
}
function method<K extends 'createCard' | 'putCard' | 'deleteCard'>(c: ContactsConnector, k: K): NonNullable<ContactsConnector[K]> {
  const f = c[k];
  if (typeof f !== 'function') return fail(`the connector has no ${k}`);
  return f.bind(c) as NonNullable<ContactsConnector[K]>;
}
/** The category's part before an overwrite: the snapshot, the backup. Answers the snapshot's tag. */
async function readForWrite(c: ContactsConnector, w: ContactsConformanceWorld, path: string): Promise<string> {
  eq(await c.snapshot(path), null, `snapshot(${path})`);
  const s = w.snapshot() ?? fail(`snapshot(${path}): the core recorded no snapshot`);
  check(w.backup(), 'the backup step marked the snapshot backed up');
  return s.etag ?? fail(`snapshot(${path}): recorded without an entity tag`);
}
function noCanary(texts: readonly string[], canaries: readonly string[], where: string): void {
  for (const s of texts) for (const k of canaries) check(!s.includes(k), `${where} carries the canary ${k}: ${s.slice(0, 200)}`);
}
function attempts(w: ContactsConformanceWorld, code: string): unknown[] {
  return w.connectorLogAttempts().map((l) => JSON.parse(l) as { code: string; fields: unknown }).filter((a) => a.code === code).map((a) => a.fields);
}
function lines(w: ContactsConformanceWorld, reason: string): Record<string, unknown>[] {
  return w.logLines().map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => l.reason === reason);
}

// Multistatus answers the cases script (namespaces bound on the root, as servers send them).
const MS_OPEN = '<?xml version="1.0" encoding="UTF-8"?>\n<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">';
const OK = '<d:status>HTTP/1.1 200 OK</d:status>';
const NOT_FOUND = '<d:status>HTTP/1.1 404 Not Found</d:status>';
function multistatus(responses: readonly string[]): string {
  return `${MS_OPEN}${responses.join('')}</d:multistatus>`;
}
/** A listing entry: a card (or other resource) with a tag and a content type. */
function listEntry(href: string, o: { readonly etag?: string | null; readonly type?: string | null } = {}): string {
  const etag = o.etag === undefined ? '"q1"' : o.etag;
  const type = o.type === undefined ? 'text/vcard; charset=utf-8' : o.type;
  return `<d:response><d:href>${href}</d:href><d:propstat><d:prop>${etag === null ? '' : `<d:getetag>${etag}</d:getetag>`}`
    + `${type === null ? '' : `<d:getcontenttype>${type}</d:getcontenttype>`}</d:prop>${OK}</d:propstat></d:response>`;
}
/** The book's own entry of a listing. */
const BOOK_ENTRY = `<d:response><d:href>${BOOK}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype></d:prop>${OK}</d:propstat></d:response>`;
/** A multiget answer for a path with address-data (null: none) and a tag. */
function cardResponse(href: string, data: string | null, etag: string | null = '"q1"'): string {
  return `<d:response><d:href>${href}</d:href><d:propstat><d:prop>${etag === null ? '' : `<d:getetag>${etag}</d:getetag>`}`
    + `${data === null ? '' : `<card:address-data>${data}</card:address-data>`}</d:prop>${OK}</d:propstat></d:response>`;
}
const BAD_HREF = (n: number): string => `<d:response><d:href>${BOOK}bad ${n}.vcf</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`;
/** An address book entry of the home listing. */
function bookResponse(href: string, name = 'Book'): string {
  return `<d:response><d:href>${href}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype>`
    + `<d:displayname>${name}</d:displayname></d:prop>${OK}</d:propstat></d:response>`;
}
const PRINCIPAL_RESPONSE = `<d:response><d:href>/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>${CARD_LAYOUT.principal}</d:href>`
  + `</d:current-user-principal></d:prop>${OK}</d:propstat></d:response>`;
const homeSetResponse = (href: string): string => `<d:response><d:href>${CARD_LAYOUT.principal}</d:href><d:propstat><d:prop><card:addressbook-home-set>`
  + `<d:href>${href}</d:href></card:addressbook-home-set></d:prop>${OK}</d:propstat></d:response>`;

/** A case: its id names its contract sentence, which every failure message repeats. Every contacts case is for the `dav` world. */
function def(id: ContactsConformanceCaseId, body: () => Promise<void>, o: { readonly sec?: string } = {}): ConformanceCase {
  const contract = CONTACTS_CONFORMANCE_CONTRACTS[id];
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

async function book(c: ContactsConnector, what = 'book()'): Promise<string> {
  return parsed(BookPathDto, await c.book(), what);
}
async function listing(c: ContactsConnector, what = 'listCards()'): Promise<{ book: string; cards: { path: string; etag: string | null }[] }> {
  return parsed(CardListingDto, await c.listCards(), what) as { book: string; cards: { path: string; etag: string | null }[] };
}
async function fetched(c: ContactsConnector, paths: readonly string[], what = 'multiget()'): Promise<{ cards: { path: string; etag: string | null; data: string }[]; missing: string[] }> {
  return parsed(CardBatchDto, await c.multiget(BOOK, paths), what) as { cards: { path: string; etag: string | null; data: string }[]; missing: string[] };
}
/** A UID of the old form (an uppercase UUID). */
const UID = '0F8FAD5B-D9CB-469F-A165-70867728950E';
const NEW_PATH = `${BOOK}${UID}.vcf`;
const NEW_CARD = vcard(UID, 'New Person');
async function created(c: ContactsConnector, uid: string, text: string, bookPath = BOOK): Promise<{ local: string; etag: string | null }> {
  return parsed(CardCreatedDto, await method(c, 'createCard')(bookPath, uid, text), `createCard(${bookPath}, ${uid})`);
}
async function put(c: ContactsConnector, path: string, text: string, etag: string): Promise<{ etag: string | null }> {
  return parsed(CardEtagDto, await method(c, 'putCard')(path, text, etag), `putCard(${path})`);
}

// =====================================================================================================================
// The cases

/** The listing of the standard world, in server order (the seeded cards of `card/` sorted by path). */
function standardListing(w: ContactsConformanceWorld): { path: string; etag: string | null }[] {
  return [C1, C2, CANARY_PATH].map((path) => ({ path, etag: w.storedCard(path)?.etag ?? fail(`${path} is seeded`) }));
}

function homeCases(t: Target): ConformanceCase[] {
  return [
    def('con.home.cold', async () => {
      const { c, w } = await open(t);
      eq(await book(c), BOOK, 'book() on a cold cache');
      eq(wire(w), DISCOVERY, 'requests of book()');
      eq(cacheOps(w), ['get', 'put'], 'cache operations of book() (one read)');
      const put = w.cacheOps()[1];
      eq([put?.value, put?.ttl], [VALID_HOME, 86_400], 'the cache write: today\'s value for 24 hours');
      const l = await open(t);
      eq((await listing(l.c)).book, BOOK, 'listCards() on a cold cache');
      eq(wire(l.w), [...DISCOVERY, LISTING], 'requests of listCards()');
      eq(cacheOps(l.w), ['get', 'get', 'put'], 'cache operations of listCards() (withHome reads twice)');
      eq(l.w.cacheOps()[2]?.value, VALID_HOME, 'the cache write of listCards()');
    }),
    def('con.home.cached', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq(await book(c), BOOK, 'book() on a cached home');
      eq(wire(w), [], 'no request');
      eq(cacheOps(w), ['get'], 'cache operations of book()');
      const l = await open(t, { cache: VALID_HOME });
      eq((await listing(l.c)).cards, standardListing(l.w), 'listCards() on a cached home');
      eq(wire(l.w), [LISTING], 'requests of listCards()');
      eq(cacheOps(l.w), ['get', 'get'], 'cache operations of listCards()');
    }),
    def('con.home.corrupted', async () => {
      const foreign = VALID_HOME.replace(CARD_LAYOUT.homeHost, 'evil.example');
      const noBook = VALID_HOME.replace('"collectionPath":"/123/carddavhome/card/"', '"collectionPath":null');
      for (const raw of ['{not json', VALID_HOME.replace('"v":1', '"v":2'), foreign, noBook]) {
        const { c, w } = await open(t, { cache: raw });
        eq(await book(c), BOOK, `book() over the cached value ${raw.slice(0, 40)}`);
        eq(wire(w), DISCOVERY, `requests over ${raw.slice(0, 40)}`);
        eq(cacheOps(w), ['get', 'put'], `cache operations over ${raw.slice(0, 40)}`);
        eq(w.cacheOps()[1]?.value, VALID_HOME, 'the rewritten value');
      }
    }),
    def('con.home.stale-rediscovered', async () => {
      const { c, w } = await open(t, { cache: STALE_HOME });
      eq((await listing(c)).cards, standardListing(w), 'listCards() over a stale cached home');
      eq(wire(w), [`PROPFIND ${CARD_LAYOUT.homeHost}${CARD_LAYOUT.staleBook} d1`, ...DISCOVERY, LISTING], 'requests');
      eq(cacheOps(w), ['get', 'get', 'delete', 'get', 'put'], 'cache operations');
      eq(w.cacheOps()[4]?.value, VALID_HOME, 'the new home cached');
    }),
    def('con.home.fresh-not-found', async () => {
      const { c, w } = await open(t, { setup: (x) => x.fault({ at: 4, status: 404 }) });
      await rejectsFromBelow(w, c.listCards(), 'not_found', null, 'a listing at a fresh home answering 404');
      eq(wire(w), [...DISCOVERY, LISTING], 'requests (no second discovery)');
      eq(cacheOps(w), ['get', 'get', 'put'], 'cache operations (no delete)');
      const s = await open(t, { cache: STALE_HOME });
      const staleCard = `${CARD_LAYOUT.staleBook}C1.vcf`;
      await rejectsFromBelow(s.w, s.c.snapshot(staleCard), 'not_found', null, 'a GET at a stale cached home');
      await rejectsFromBelow(s.w, s.c.multiget(CARD_LAYOUT.staleBook, [staleCard]), 'not_found', null, 'a multiget at a stale cached home');
      eq(wire(s.w), [`GET ${CARD_LAYOUT.homeHost}${staleCard}`, `REPORT ${CARD_LAYOUT.homeHost}${CARD_LAYOUT.staleBook} d1`], 'requests (no discovery)');
      eq(cacheOps(s.w), ['get'], 'cache operations (one read, no delete)');
      const d = await open(t, { cache: STALE_HOME, setup: (x) => x.failCache('delete', 1, 'error') });
      await rejectsFromBelow(d.w, d.c.listCards(), 'not_found', null, 'the stale home listed twice');
      const stale = `PROPFIND ${CARD_LAYOUT.homeHost}${CARD_LAYOUT.staleBook} d1`;
      eq(wire(d.w), [stale, stale], 'requests (the stale home reused, no discovery)');
      eq(cacheOps(d.w), ['get', 'get', 'delete!', 'get'], 'cache operations');
    }),
    def('con.home.book-every-call', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq([await book(c), await book(c), await book(c)], [BOOK, BOOK, BOOK], 'book() three times on one instance');
      eq(cacheOps(w), ['get', 'get', 'get'], 'cache operations (a read on every call)');
      eq(wire(w), [], 'no request');
      const g = await open(t);
      await book(g.c);
      await book(g.c);
      eq(cacheOps(g.w), ['get', 'put', 'get'], 'cold, then cached: the second call reads the cache it found written');
      eq(wire(g.w), DISCOVERY, 'one discovery');
    }),
    def('con.home.held-after-book', async () => {
      const { c, w } = await open(t);
      await book(c);
      eq(await c.snapshot(C1), null, 'snapshot after book()');
      await fetched(c, [C1]);
      await method(c, 'createCard')(BOOK, UID, NEW_CARD);
      eq(cacheOps(w), ['get', 'put'], 'cache operations: book()\'s alone, nothing after it');
      eq(wire(w), [...DISCOVERY, `GET ${CARD_LAYOUT.homeHost}${C1}`, REPORT, `PUT ${CARD_LAYOUT.homeHost}${NEW_PATH}`], 'requests');
      await listing(c);
      eq(cacheOps(w), ['get', 'put', 'get', 'get'], 'listCards() reads the cache twice again');
      await fetched(c, [C2]);
      eq(cacheOps(w), ['get', 'put', 'get', 'get'], 'a multiget after listCards() reads nothing');
      const f = await open(t, { cache: VALID_HOME });
      await f.c.snapshot(C1);
      await fetched(f.c, [C1]);
      eq(cacheOps(f.w), ['get'], 'the first request of a fresh instance reads the cache once, the second not at all');
      const m = await open(t, { cache: VALID_HOME });
      await fetched(m.c, [C1]);
      eq([cacheOps(m.w), wire(m.w)], [['get'], [REPORT]], 'a multiget first on its instance');
    }),
    def('con.home.cache-failures-swallowed', async () => {
      for (const kind of ['error', 'missing-method'] as const) {
        const { c, w } = await open(t, { setup: (x) => { x.failCache('get', 2, kind); x.failCache('put', 1, kind); } });
        eq((await listing(c)).book, BOOK, `listCards() with failing cache reads and write (${kind})`);
        eq(wire(w), [...DISCOVERY, LISTING], `requests (${kind})`);
        eq(cacheOps(w), ['get!', 'get!', 'put!'], `cache operations (${kind})`);
        const g = await open(t, { setup: (x) => { x.failCache('get', 1, kind); x.failCache('put', 1, kind); } });
        eq(await book(g.c), BOOK, `book() with a failing cache (${kind})`);
        const d = await open(t, { cache: STALE_HOME, setup: (x) => x.failCache('delete', 1, kind) });
        await rejectsFromBelow(d.w, d.c.listCards(), 'not_found', null, `a failing cache delete (${kind}) leaves the listing's not_found`);
        eq(cacheOps(d.w), ['get', 'get', 'delete!', 'get'], `cache operations with a failing delete (${kind})`);
      }
    }),
    def('con.home.discovery-errors', async () => {
      const home = CARD_LAYOUT.home;
      const scripts: readonly (readonly [string, (w: ContactsConformanceWorld) => void, string, string])[] = [
        ['no principal', (w) => w.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([`<d:response><d:href>/</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`]) }), 'upstream_unavailable', 'principal_missing'],
        ['a foreign principal', (w) => w.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([PRINCIPAL_RESPONSE.replace(`<d:href>${CARD_LAYOUT.principal}`, `<d:href>https://evil.example${CARD_LAYOUT.principal}`)]) }), 'upstream_unavailable', 'discovery_invalid'],
        ['no home set', (w) => w.answer('PROPFIND', CARD_LAYOUT.principal, { status: 207, body: multistatus([`<d:response><d:href>${CARD_LAYOUT.principal}</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`]) }), 'upstream_unavailable', 'home_missing'],
        ['a foreign home', (w) => w.answer('PROPFIND', CARD_LAYOUT.principal, { status: 207, body: multistatus([homeSetResponse(`https://evil.example${home}`)]) }), 'upstream_unavailable', 'discovery_invalid'],
        ['a home not ending in /', (w) => w.answer('PROPFIND', CARD_LAYOUT.principal, { status: 207, body: multistatus([homeSetResponse(`https://${CARD_LAYOUT.homeHost}/123/carddavhome`)]) }), 'upstream_unavailable', 'discovery_invalid'],
        ['no address book in the home', (w) => w.answer('PROPFIND', home, { status: 207, depth: '1', body: multistatus([`<d:response><d:href>${home}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>${OK}</d:propstat></d:response>`]) }), 'not_found', 'addressbook_missing'],
      ];
      for (const [label, setup, code, reason] of scripts) {
        for (const via of ['book', 'listCards'] as const) {
          const { c, w } = await open(t, { setup });
          const e = await rejects(via === 'book' ? c.book() : c.listCards(), code, { reason }, `${via}() with ${label}`);
          check(!w.raisedBelow().includes(e), `${via}() with ${label}: the error is the connector's own, not one raised below`);
          check(!cacheOps(w).includes('put'), `${via}() with ${label}: nothing is cached`);
          check(!wire(w).includes(LISTING), `${via}() with ${label}: no listing is sent`);
        }
      }
    }),
    def('con.book.selection', async () => {
      const home = CARD_LAYOUT.home;
      const homeEntry = `<d:response><d:href>${home}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>${OK}</d:propstat></d:response>`;
      const plain = `<d:response><d:href>${home}plain/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>${OK}</d:propstat></d:response>`;
      const outside = bookResponse('/123/elsewhere/card/', 'Outside');
      const answers: readonly (readonly [string, readonly string[], string])[] = [
        ['card/ preferred over an earlier book', [homeEntry, bookResponse(`${home}work/`), bookResponse(`${home}card/`)], `${home}card/`],
        ['the first book when none is card/', [homeEntry, plain, outside, bookResponse(`${home}a%40b/`), bookResponse(`${home}work/`)], `${home}a%40b/`],
      ];
      for (const [label, body, expected] of answers) {
        const { c, w } = await open(t, { setup: (x) => x.answer('PROPFIND', home, { status: 207, depth: '1', body: multistatus(body) }) });
        eq(await book(c), expected, `book() with ${label}`);
        const cached = w.cacheOps().find((o) => o.op === 'put')?.value ?? fail('the home was not cached');
        check(cached.includes(`"collectionPath":"${expected}"`), `${label}: the cache holds the chosen book: ${cached}`);
      }
    }),
  ];
}

/** The listing the cases script for the book: `entries` as the server's answer to the Depth-1 PROPFIND. */
function listingAnswer(entries: readonly string[]): (w: ContactsConformanceWorld) => void {
  return (w) => w.answer('PROPFIND', BOOK, { status: 207, depth: '1', body: multistatus(entries) });
}
/** A listing with one parser-skipped href, a card kept, and four hrefs the listing's own filter skips. */
const MIXED_LISTING: readonly string[] = [
  BAD_HREF(1), BOOK_ENTRY, listEntry(`${BOOK}a.vcf`, { etag: '"qa"' }), listEntry(`${BOOK}B.VCF`, { etag: '"qb"' }),
  listEntry(`${BOOK}notes.txt`, { type: 'text/plain' }), listEntry(`${BOOK}weird`, { type: 'text/vcard' }), listEntry(`${BOOK}sub/x.vcf`),
  listEntry(`https://evil.example${BOOK}f.vcf`), listEntry(`${BOOK}a.vcf`, { etag: '"qa2"' }), listEntry(`${BOOK}noct.vcf`, { type: null }),
];

function listCases(t: Target): ConformanceCase[] {
  return [
    def('con.list.filter', async () => {
      const { c } = await open(t, { cache: VALID_HOME, setup: listingAnswer(MIXED_LISTING) });
      eq((await listing(c)).cards, [{ path: `${BOOK}a.vcf`, etag: '"qa"' }, { path: `${BOOK}B.VCF`, etag: '"qb"' }, { path: `${BOOK}noct.vcf`, etag: '"q1"' }],
        'the cards kept, in server order, the first of a repeated path');
      const s = await open(t, { cache: VALID_HOME });
      const got = await listing(s.c);
      eq([got.book, got.cards], [BOOK, standardListing(s.w)], 'the standard listing (the book itself and the other book\'s cards are not in it)');
    }),
    def('con.list.etags', async () => {
      const bulk: string[] = [];
      for (let i = 0; i < 205; i++) bulk.push(listEntry(`${BOOK}u${i}.vcf`, { etag: `"u${i}"` }));
      const { c, w } = await open(t, {
        cache: VALID_HOME,
        setup: listingAnswer([listEntry(`${BOOK}weak.vcf`, { etag: 'W/"w1"' }), listEntry(`${BOOK}none.vcf`, { etag: null }), ...bulk]),
      });
      const got = (await listing(c)).cards;
      eq(got.slice(0, 2), [{ path: `${BOOK}weak.vcf`, etag: '"w1"' }, { path: `${BOOK}none.vcf`, etag: null }], 'strong, strengthened, absent');
      eq(got.length, 207, 'every card, however many');
      eq([got[206]?.path, got[206]?.etag], [`${BOOK}u204.vcf`, '"u204"'], 'the last card');
      eq(wire(w), [LISTING], 'one request');
    }),
    def('con.list.request', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      await listing(c);
      eq(wire(w), [LISTING], 'the request');
      const r = w.requests()[0] ?? fail('no listing request');
      eq([header(r, 'depth'), header(r, 'content-type')], ['1', 'application/xml; charset=utf-8'], 'the listing\'s Depth and Content-Type');
      eq(r.body, '<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/><d:getcontenttype/></d:prop></d:propfind>', 'the listing\'s body');
    }),
    def('con.list.skipped-once', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME, setup: listingAnswer(MIXED_LISTING) });
      eq((await listing(c)).cards.length, 3, 'the mixed listing');
      eq(attempts(w, 'skip_malformed'), [{ route: 'book-list', count: '1' }], 'the parser\'s skip_malformed event, one for the response');
      eq(attempts(w, 'card_href_skipped'), [{ count: '4' }], 'one card_href_skipped event {count}');
      const codes = w.connectorLogAttempts().map((l) => (JSON.parse(l) as { code: string }).code);
      eq(codes, ['skip_malformed', 'card_href_skipped'], 'the parser\'s event first, the listing\'s after it');
      const skip = lines(w, 'href_skipped');
      eq(skip.map((l) => [l.level, l.event, l.reason, l.count]), [['warn', 'upstream', 'href_skipped', 1]], 'the href_skipped line');
      const card = lines(w, 'card_href_skipped');
      eq(card.map((l) => [l.level, l.event, l.upstream, l.reason, l.count]), [['warn', 'upstream', 'carddav', 'card_href_skipped', 4]], 'the card_href_skipped line');
      for (const l of [...skip, ...card]) check(l.cid === undefined && l.connector === undefined && l.route === undefined, `the line carries no call id, connector or route: ${JSON.stringify(l)}`);
      const p = await open(t, { cache: VALID_HOME, setup: listingAnswer([BAD_HREF(1), BAD_HREF(2), listEntry(`${BOOK}ok.vcf`)]) });
      eq((await listing(p.c)).cards.length, 1, 'a listing with parser skips only');
      eq([attempts(p.w, 'skip_malformed'), attempts(p.w, 'card_href_skipped')], [[{ route: 'book-list', count: '2' }], []], 'only the parser\'s event');
      const f = await open(t, { cache: VALID_HOME, setup: listingAnswer([listEntry(`${BOOK}ok.vcf`), listEntry(`${BOOK}ok.vcf`)]) });
      eq((await listing(f.c)).cards.length, 1, 'a listing with a repeated href only');
      eq([attempts(f.w, 'skip_malformed'), attempts(f.w, 'card_href_skipped')], [[], [{ count: '1' }]], 'only the listing\'s event');
      const n = await open(t, { cache: VALID_HOME });
      await listing(n.c);
      eq([attempts(n.w, 'skip_malformed'), attempts(n.w, 'card_href_skipped'), n.w.logLines().filter((l) => l.includes('skipped'))], [[], [], []], 'a clean listing: no events, no lines');
      const m = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('REPORT', BOOK, { status: 207, body: multistatus([BAD_HREF(3), cardResponse(C1, 'K')]) }) });
      eq((await fetched(m.c, [C1])).cards.length, 1, 'a multiget past a malformed href');
      eq(attempts(m.w, 'skip_malformed'), [{ route: 'multiget', count: '1' }], 'the multiget response\'s skip_malformed event');
      const d = await open(t, { setup: (x) => x.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([BAD_HREF(9), PRINCIPAL_RESPONSE]) }) });
      eq(await book(d.c), BOOK, 'discovery past a malformed href');
      eq(attempts(d.w, 'skip_malformed'), [{ route: 'principal', count: '1' }], 'the discovery response\'s skip_malformed event');
    }),
  ];
}

function multigetCases(t: Target): ConformanceCase[] {
  return [
    def('con.multiget.request', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const got = await fetched(c, [C2, C1]);
      eq(got, { cards: [{ path: C2, etag: w.storedCard(C2)?.etag, data: CARD2 }, { path: C1, etag: w.storedCard(C1)?.etag, data: CARD1 }], missing: [] },
        'the cards in the server\'s order with their tag and data');
      eq(wire(w), [REPORT], 'one REPORT');
      const r = w.requests()[0] ?? fail('no REPORT');
      eq([header(r, 'depth'), header(r, 'content-type')], ['1', 'application/xml; charset=utf-8'], 'the REPORT\'s Depth and Content-Type');
      eq(r.body, `<card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><card:address-data/></d:prop>`
        + `<d:href>${C2}</d:href><d:href>${C1}</d:href></card:addressbook-multiget>`, 'the REPORT\'s body');
      const m = await open(t, { cache: VALID_HOME });
      eq((await fetched(m.c, [`${BOOK}gone.vcf`, C1])).missing, [`${BOOK}gone.vcf`], 'a path the server does not have is missing');
    }),
    def('con.multiget.wanted-only', async () => {
      const c3 = `${BOOK}c3.vcf`;
      const c4 = `${BOOK}c4.vcf`;
      const c5 = `${BOOK}c5.vcf`;
      const c6 = `${BOOK}c6.vcf`;
      const { c } = await open(t, {
        cache: VALID_HOME,
        setup: (x) => x.answer('REPORT', BOOK, {
          status: 207, body: multistatus([
            cardResponse(C1, 'ONE', '"q1"'), cardResponse(C1, 'TWO', '"q9"'), cardResponse(`${BOOK}other.vcf`, 'X'), cardResponse(`${BOOK}sub/c3.vcf`, 'Y'),
            cardResponse(`https://evil.example${C2}`, 'EVIL'), `<d:response><d:href>${C2}</d:href>${NOT_FOUND}</d:response>`, cardResponse(c3, null, '"q3"'),
            `<d:response><d:href>${c4}</d:href><d:propstat><d:prop><card:address-data/></d:prop>${NOT_FOUND}</d:propstat></d:response>`,
            cardResponse(c5, '\n  PAD  \n', null), cardResponse(c6, '', '"q6"'),
          ]),
        }),
      });
      const got = await fetched(c, [C1, C2, c3, c4, c5, c6]);
      eq(got.cards, [{ path: C1, etag: '"q1"', data: 'ONE' }, { path: c5, etag: null, data: '\n  PAD  \n' }, { path: c6, etag: '"q6"', data: '' }],
        'the cards: wanted paths only, the first answer of a repeated path, data exactly as received');
      eq(got.missing, [C2, c4], 'the missing paths: a 404 of its own, a 404 on the address-data');
    }),
    def('con.multiget.too-large', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => x.fault({ method: 'REPORT', status: 413 }) });
      await rejectsFromBelow(w, c.multiget(BOOK, [C1, C2]), 'too_large', null, 'a multiget answered 413');
      eq(wire(w), [REPORT], 'one request: not split, not retried');
      eq((await fetched(c, [C1])).cards.length, 1, 'the next multiget is served');
    }),
  ];
}

function snapshotCases(t: Target): ConformanceCase[] {
  return [
    def('con.snapshot.one-get', async () => {
      const text = vcard('UNI', `caf${C(0xe9)} ${C(0x1f600)} ${C(0x4e2d)}`);
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => { x.putCard(C2, text); } });
      eq(await c.snapshot(C1), null, 'snapshot(C1) answers null');
      eq(wire(w), [`GET ${CARD_LAYOUT.homeHost}${C1}`], 'one GET');
      const r = w.requests()[0] ?? fail('no GET');
      eq(r.headers.filter(([k]) => k === 'if-match' || k === 'if-none-match' || k === 'depth').length, 0, 'no conditional or Depth header on the GET');
      eq(w.snapshot(), {
        route: 'card-get', item: 'C1.vcf', owner: 'card', host: CARD_LAYOUT.homeHost, collection: '/123/carddavhome/card', path: C1,
        etag: w.storedCard(C1)?.etag ?? null, backedUp: false,
      }, 'the recorded snapshot');
      eq(w.snapshotText(), CARD1, 'the recorded text');
      await c.snapshot(C2);
      eq(w.snapshotText(), text, 'non-ASCII text recorded exactly');
      const n = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('GET', C2, { status: 200, body: 'NO TAG' }) });
      eq(await n.c.snapshot(C2), null, 'snapshot without an ETag');
      eq([n.w.snapshot()?.item, n.w.snapshot()?.etag, n.w.snapshotText()], ['C2.vcf', null, 'NO TAG'], 'recorded with a null tag');
      n.w.etagStyle('weak-get');
      await n.c.snapshot(C1);
      eq(n.w.snapshot()?.etag, n.w.storedCard(C1)?.etag, 'a weak GET tag recorded in strong form');
    }),
    def('con.snapshot.not-found', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      await rejectsFromBelow(w, c.snapshot(`${BOOK}missing.vcf`), 'not_found', null, 'a GET of a missing card');
      eq(w.snapshot(), null, 'nothing recorded');
      await c.snapshot(C2);
      eq(w.snapshot()?.item, 'C2.vcf', 'a later snapshot recorded');
    }),
    def('con.ids.invalid-after-home', async () => {
      const bad = ['', BOOK, `${BOOK}x.txt`, `${CARD_LAYOUT.home}x.vcf`, `${BOOK}../x.vcf`, `${BOOK}sub/x.vcf`, '/other/x.vcf', `${BOOK}.vcf`];
      const calls: readonly (readonly [string, (c: ContactsConnector, p: string) => Promise<unknown>])[] = [
        ['snapshot', (c, p) => c.snapshot(p)],
        ['putCard', (c, p) => method(c, 'putCard')(p, CARD1, '"t"')],
        ['deleteCard', (c, p) => method(c, 'deleteCard')(p, '"t"')],
      ];
      for (const [name, call] of calls) {
        const { c, w } = await open(t);
        for (const p of bad) await rejects(call(c, p), 'invalid_input', { field: 'id' }, `${name}(${JSON.stringify(p)})`);
        eq(cacheOps(w), ['get', 'put'], `${name}: the home was acquired (one read, one write) before the refusals`);
        eq(wire(w), DISCOVERY, `${name}: nothing was sent but the discovery`);
      }
      const { c, w } = await open(t);
      await rejects(method(c, 'createCard')(BOOK, '', NEW_CARD), 'invalid_input', { field: 'id' }, 'createCard with an empty UID');
      await rejects(method(c, 'createCard')(BOOK, 'a/b', NEW_CARD), 'invalid_input', { field: 'id' }, 'createCard with a UID holding "/"');
      await rejects(method(c, 'createCard')('', UID, NEW_CARD), 'invalid_input', { field: 'id' }, 'createCard in an empty book');
      await rejects(method(c, 'createCard')(WORK_BOOK, UID, NEW_CARD), 'invalid_input', { field: 'id' }, 'createCard in another book');
      eq([cacheOps(w), wire(w)], [['get', 'put'], DISCOVERY], 'createCard: the home acquired, nothing else sent');
      eq((await created(c, UID, NEW_CARD)).local, NEW_PATH, 'a valid UID');
    }),
  ];
}

function createCases(t: Target): ConformanceCase[] {
  return [
    def('con.create.request', async () => {
      const text = vcard(UID, `Caf${C(0xe9)} ${C(0xd800)} end`);
      const onWire = vcard(UID, `Caf${C(0xe9)} ${C(0xfffd)} end`);
      const { c, w } = await open(t, { cache: VALID_HOME });
      const got = await created(c, UID, text);
      const stored = w.storedCard(NEW_PATH) ?? fail('the card was not created');
      eq(got, { local: NEW_PATH, etag: stored.etag }, 'the created path and the PUT\'s tag');
      eq(wire(w), [`PUT ${CARD_LAYOUT.homeHost}${NEW_PATH}`], 'one PUT, no lookup');
      const r = w.requests()[0] ?? fail('no PUT');
      eq([header(r, 'if-none-match'), header(r, 'if-match'), header(r, 'content-type')], ['*', null, 'text/vcard; charset=utf-8'], 'the PUT\'s headers');
      eq(r.body, onWire, 'the body as UTF-8 bytes (a lone surrogate as U+FFFD)');
      eq(stored.body, onWire, 'the stored body');
    }),
    def('con.create.etag-lookup', async () => {
      const a = await open(t, { cache: VALID_HOME, setup: (x) => x.omitPutEtag(true) });
      const got = await created(a.c, UID, NEW_CARD);
      eq(got, { local: NEW_PATH, etag: a.w.storedCard(NEW_PATH)?.etag ?? 'missing' }, 'the looked-up tag');
      eq(wire(a.w), [`PUT ${CARD_LAYOUT.homeHost}${NEW_PATH}`, `PROPFIND ${CARD_LAYOUT.homeHost}${NEW_PATH} d0`], 'the PUT, then one getetag PROPFIND');
      const look = a.w.requests()[1] ?? fail('no lookup');
      eq([header(look, 'depth'), header(look, 'content-type'), look.body], ['0', 'application/xml; charset=utf-8',
        '<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>'], 'the lookup asks getetag');
      eq(attempts(a.w, 'etag_lookup_failed'), [], 'no etag_lookup_failed event after a lookup that worked');
      const b = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('PUT', NEW_PATH, { status: 201, headers: { ETag: '' } }) });
      eq((await created(b.c, UID, NEW_CARD)).etag, '', 'an empty ETag header kept');
      eq(wire(b.w).length, 1, 'no lookup after an empty header');
      const k = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('PUT', NEW_PATH, { status: 201, headers: { ETag: 'W/"w1"' } }) });
      eq((await created(k.c, UID, NEW_CARD)).etag, '"w1"', 'a weak ETag header strengthened');
      eq(wire(k.w).length, 1, 'no lookup after a weak header');
      const f = await open(t, { cache: VALID_HOME, setup: (x) => { x.omitPutEtag(true); x.fault({ method: 'PROPFIND', path: NEW_PATH, status: 404 }); } });
      eq(await created(f.c, UID, NEW_CARD), { local: NEW_PATH, etag: null }, 'a failed lookup gives null');
      eq(attempts(f.w, 'etag_lookup_failed'), [{}], 'one etag_lookup_failed event, no fields');
      const line = lines(f.w, 'etag_lookup_failed');
      eq(line.map((l) => [l.level, l.event, l.upstream, l.reason]), [['warn', 'upstream', 'carddav', 'etag_lookup_failed']], 'the etag_lookup_failed line');
      check(line.every((l) => l.cid === undefined && l.connector === undefined), 'the line carries no call id or connector');
    }),
    def('con.create.never-overwrites', async () => {
      const existing = vcard(UID, 'Existing');
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => { x.putCard(NEW_PATH, existing); } });
      await rejectsFromBelow(w, method(c, 'createCard')(BOOK, UID, NEW_CARD), 'conflict', null, 'a create on an existing path');
      eq(wire(w), [`PUT ${CARD_LAYOUT.homeHost}${NEW_PATH}`], 'one PUT, no retry, no lookup');
      eq(header(w.requests()[0] ?? fail('no PUT'), 'if-none-match'), '*', 'If-None-Match: *');
      eq(w.storedCard(NEW_PATH)?.body, existing, 'the existing card unchanged');
    }),
  ];
}

function writeCases(t: Target): ConformanceCase[] {
  return [
    def('con.put.sent', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, C1);
      const got = await put(c, C1, EDITED1, tag);
      const stored = w.storedCard(C1) ?? fail('C1 vanished');
      eq([got.etag, stored.body], [stored.etag, EDITED1], 'the new tag and the stored body');
      eq(wire(w), [`GET ${CARD_LAYOUT.homeHost}${C1}`, `PUT ${CARD_LAYOUT.homeHost}${C1}`], 'the GET, then one PUT');
      const r = writes(w)[0] ?? fail('no PUT');
      eq([header(r, 'if-match'), header(r, 'if-none-match'), header(r, 'content-type'), r.body], [tag, null, 'text/vcard; charset=utf-8', EDITED1], 'the PUT');
      const n = await open(t, { cache: VALID_HOME, setup: (x) => x.omitPutEtag(true) });
      const tag2 = await readForWrite(n.c, n.w, C1);
      eq((await put(n.c, C1, EDITED1, tag2)).etag, n.w.storedCard(C1)?.etag ?? 'missing', 'the looked-up tag after a PUT without ETag');
      eq(wire(n.w), [`GET ${CARD_LAYOUT.homeHost}${C1}`, `PUT ${CARD_LAYOUT.homeHost}${C1}`, `PROPFIND ${CARD_LAYOUT.homeHost}${C1} d0`], 'GET, PUT, getetag PROPFIND');
    }),
    def('con.put.tag-forms', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, C1);
      await put(c, C1, EDITED1, `W/${tag}`);
      eq(header(writes(w)[0] ?? fail('no PUT'), 'if-match'), tag, 'putCard sends the strong form');
      const d = await open(t, { cache: VALID_HOME });
      const tag2 = await readForWrite(d.c, d.w, C2);
      eq(await method(d.c, 'deleteCard')(C2, `W/${tag2}`), null, 'deleteCard answers null');
      eq(header(writes(d.w)[0] ?? fail('no DELETE'), 'if-match'), tag2, 'deleteCard sends the strong form');
    }),
    def('con.put.refusals', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, C1);
      for (const bad of ['', '*', ' * ']) {
        await rejects(method(c, 'putCard')(C1, EDITED1, bad), 'internal', 'bare', `putCard with the tag ${JSON.stringify(bad)}`);
        await rejects(method(c, 'deleteCard')(C1, bad), 'internal', 'bare', `deleteCard with the tag ${JSON.stringify(bad)}`);
      }
      eq(writes(w), [], 'nothing written');
      await rejects(method(c, 'putCard')(`${BOOK}x.txt`, EDITED1, ''), 'invalid_input', { field: 'id' }, 'putCard with an invalid path and an empty tag');
      await rejects(method(c, 'deleteCard')('', '*'), 'invalid_input', { field: 'id' }, 'deleteCard with an invalid path and "*"');
      await put(c, C1, EDITED1, tag);
      eq(writes(w).length, 1, 'the write with the snapshot\'s tag is sent');
    }),
    def('con.delete.sent', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, C2);
      eq(await method(c, 'deleteCard')(C2, tag), null, 'deleteCard answers null');
      eq(wire(w), [`GET ${CARD_LAYOUT.homeHost}${C2}`, `DELETE ${CARD_LAYOUT.homeHost}${C2}`], 'the GET, then one DELETE');
      const r = writes(w)[0] ?? fail('no DELETE');
      eq([header(r, 'if-match'), r.body], [tag, ''], 'the DELETE');
      eq(w.storedCard(C2), null, 'the card is gone');
    }),
    def('con.conflict-412', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, C1);
      w.putCard(C1, CARD1);                       // the card changed on the server after the read
      await rejectsFromBelow(w, method(c, 'putCard')(C1, EDITED1, tag), 'conflict', null, 'a PUT over a changed card');
      eq(writes(w).length, 1, 'one PUT, no retry');
      eq(wire(w).filter((x) => x.startsWith('PROPFIND')), [], 'no entity-tag lookup');
      eq(w.storedCard(C1)?.body, CARD1, 'the card unchanged');
      const d = await open(t, { cache: VALID_HOME });
      const tag2 = await readForWrite(d.c, d.w, C2);
      d.w.putCard(C2, withLine(CARD2, 'NOTE:changed'));
      await rejectsFromBelow(d.w, method(d.c, 'deleteCard')(C2, tag2), 'conflict', null, 'a DELETE of a changed card');
      eq(writes(d.w).length, 1, 'one DELETE, no retry');
    }),
  ];
}

function refusalCases(t: Target): ConformanceCase[] {
  const refused = async (w: ContactsConformanceWorld, p: Promise<unknown>, reason: string, what: string): Promise<void> => {
    await rejectsFromBelow(w, p, 'internal', { reason }, what);
  };
  return [
    def('con.refuse.no-snapshot', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = w.storedCard(C1)?.etag ?? fail('C1 is seeded');
      await refused(w, method(c, 'putCard')(C1, EDITED1, tag), 'inspector_refused', 'a PUT without a snapshot');
      await refused(w, method(c, 'deleteCard')(C1, tag), 'snapshot_missing', 'a DELETE without a snapshot');
      eq(w.requests(), [], 'nothing sent');
    }),
    def('con.refuse.other-item-or-tag', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, C1);
      await refused(w, method(c, 'putCard')(C2, withLine(CARD2, 'NOTE:x'), tag), 'inspector_refused', 'a PUT of another card');
      await refused(w, method(c, 'deleteCard')(C2, tag), 'snapshot_missing', 'a DELETE of another card');
      await refused(w, method(c, 'putCard')(C1, EDITED1, '"another-version"'), 'snapshot_missing', 'a PUT naming another version');
      await refused(w, method(c, 'deleteCard')(C1, '"another-version"'), 'snapshot_missing', 'a DELETE naming another version');
      eq(writes(w), [], 'nothing written');
      await put(c, C1, EDITED1, tag);
      eq(writes(w).length, 1, 'the snapshot\'s own card and tag are written');
      const n = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('GET', C2, { status: 200, body: CARD2 }) });
      eq(await n.c.snapshot(C2), null, 'a snapshot without a tag');
      check(n.w.backup(), 'backed up');
      await refused(n.w, method(n.c, 'putCard')(C2, withLine(CARD2, 'NOTE:x'), '"e2"'), 'snapshot_missing', 'a PUT after a snapshot without a tag');
      eq(writes(n.w), [], 'nothing written after the tag-less snapshot');
    }),
    def('con.refuse.no-backup', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      eq(await c.snapshot(C1), null, 'snapshot(C1)');
      const tag = w.snapshot()?.etag ?? fail('no tag');
      await refused(w, method(c, 'putCard')(C1, EDITED1, tag), 'backup_missing', 'a PUT before the backup');
      await refused(w, method(c, 'deleteCard')(C1, tag), 'backup_missing', 'a DELETE before the backup');
      eq(writes(w), [], 'nothing written');
      check(w.backup(), 'backed up');
      await put(c, C1, EDITED1, tag);
      eq(writes(w).length, 1, 'written after the backup');
    }),
    def('con.refuse.read-call', async () => {
      const { c, w } = await open(t, { mode: 'read', cache: VALID_HOME });
      eq(await c.snapshot(C1), null, 'a snapshot in a read call');
      const tag = w.snapshot()?.etag ?? fail('no tag');
      await rejects(method(c, 'putCard')(C1, EDITED1, tag), 'internal', { reason: 'read_session' }, 'putCard in a read call');
      await rejects(method(c, 'createCard')(BOOK, UID, NEW_CARD), 'internal', { reason: 'read_session' }, 'createCard in a read call');
      await rejects(method(c, 'deleteCard')(C1, tag), 'internal', { reason: 'read_session' }, 'deleteCard in a read call');
      eq(wire(w), [`GET ${CARD_LAYOUT.homeHost}${C1}`], 'only the GET was sent');
    }),
  ];
}

function redirectCases(t: Target): ConformanceCase[] {
  return [
    def('con.redirect.partition', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, C1);
      w.redirect({ host: CARD_LAYOUT.homeHost, path: C1, to: `https://${CARD_LAYOUT.otherHost}${C1}`, status: 307, times: 1 });
      await put(c, C1, EDITED1, tag);
      eq(writes(w).map((r) => `${r.method} ${r.host}${r.path}`), [`PUT ${CARD_LAYOUT.homeHost}${C1}`, `PUT ${CARD_LAYOUT.otherHost}${C1}`], 'followed to the other partition');
      eq(w.storedCard(C1)?.body, EDITED1, 'the write landed');
    }),
    def('con.redirect.other-path', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME });
      const tag = await readForWrite(c, w, C1);
      const c2 = w.storedCard(C2) ?? fail('C2 is seeded');
      w.redirect({ host: CARD_LAYOUT.homeHost, path: C1, to: `https://${CARD_LAYOUT.otherHost}${C2}`, status: 307, times: 1 });
      await rejectsFromBelow(w, method(c, 'putCard')(C1, EDITED1, tag), 'upstream_unavailable', { reason: 'redirect_rejected' }, 'a PUT redirected to another path');
      eq(writes(w).map((r) => `${r.method} ${r.host}${r.path}`), [`PUT ${CARD_LAYOUT.homeHost}${C1}`], 'nothing sent to the other path');
      eq([w.storedCard(C1)?.body, w.storedCard(C2)?.body], [CARD1, c2.body], 'neither card changed');
    }),
  ];
}

function errorCases(t: Target): ConformanceCase[] {
  return [
    def('con.errors.below-identity', async () => {
      const a = await open(t, { setup: (x) => x.failAuth() });
      await rejectsFromBelow(a.w, a.c.book(), 'upstream_auth_failed', null, 'a 401 during discovery');
      const b = await open(t, { cache: VALID_HOME, setup: (x) => x.fault({ method: 'PUT', status: 413 }) });
      await rejectsFromBelow(b.w, method(b.c, 'createCard')(BOOK, UID, NEW_CARD), 'too_large', null, 'a 413 on a create');
      const big = new Uint8Array(8 * 1024 * 1024 + 1).fill(0x41);
      const o = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('GET', C2, { status: 200, body: big }) });
      await rejectsFromBelow(o.w, o.c.snapshot(C2), 'too_large', null, 'an answer over the response limit');
      const d = await open(t, { cache: VALID_HOME, deadlineMs: 0 });
      await rejectsFromBelow(d.w, d.c.snapshot(C1), 'upstream_unavailable', { reason: 'deadline' }, 'a request after the deadline');
      eq(d.w.requests(), [], 'nothing sent after the deadline');
    }),
    def('con.errors.vocabulary', async () => {
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => x.answer('REPORT', BOOK, { status: 207, body: 'this is not xml' }) });
      const received: unknown[] = [];
      const expectErr = async (p: Promise<unknown>, code: string, detail: Readonly<Record<string, unknown>> | 'bare' | null, what: string): Promise<void> => {
        received.push(await rejects(p, code, detail, what));
      };
      await expectErr(c.snapshot(''), 'invalid_input', { field: 'id' }, 'snapshot(\'\')');
      await expectErr(c.multiget(BOOK, [C1]), 'upstream_unavailable', null, 'a multiget answered with malformed XML');
      await expectErr(method(c, 'createCard')(BOOK, 'a/b', NEW_CARD), 'invalid_input', { field: 'id' }, 'a UID holding "/"');
      await expectErr(method(c, 'putCard')(C1, EDITED1, ''), 'internal', 'bare', 'an empty tag');
      const d = await open(t, { setup: (x) => x.answer('PROPFIND', '/', { status: 207, depth: '0', body: multistatus([`<d:response><d:href>/</d:href><d:propstat><d:prop/>${OK}</d:propstat></d:response>`]) }) });
      received.push(await rejects(d.c.book(), 'upstream_unavailable', { reason: 'principal_missing' }, 'discovery without a principal'));
      const e = await open(t, { setup: (x) => x.answer('PROPFIND', CARD_LAYOUT.home, { status: 207, depth: '1', body: multistatus([]) }) });
      received.push(await rejects(e.c.listCards(), 'not_found', { reason: 'addressbook_missing' }, 'a home without an address book'));
      const raw = [...w.connectorAnswers(), ...d.w.connectorAnswers(), ...e.w.connectorAnswers()].filter((x) => x.threw);
      eq(raw.length, received.length, 'every failed call threw once in the connector');
      const below = [...w.raisedBelow(), ...d.w.raisedBelow(), ...e.w.raisedBelow()];
      for (let i = 0; i < raw.length; i++) {
        const r = raw[i]?.value;
        const got = received[i];
        if (below.includes(r)) {
          check(got === r, `${raw[i]?.method}: an error raised below reaches the category as the same object`);
          continue;
        }
        const pr = ContactsConnectorErrorDto.safeParse({ code: r instanceof BridgeError ? r.code : null, detail: r instanceof BridgeError ? { ...r.detail } : null });
        check(r instanceof BridgeError && pr.success, `${raw[i]?.method}: the connector raised an error outside the contacts vocabulary: ${describeThrown(r)}`);
        eq(got instanceof BridgeError ? [got.code, { ...got.detail }] : null, [r.code, { ...r.detail }], `${raw[i]?.method}: the category receives the same code and detail`);
      }
    }),
    def('con.caps', async () => {
      const longPath = `${BOOK}${'L'.repeat(2048 - BOOK.length - 4)}.vcf`;
      const { c } = await open(t, { cache: VALID_HOME, setup: listingAnswer([listEntry(longPath)]) });
      const got = await listing(c);
      const first = got.cards[0] ?? fail('the long card is listed');
      eq(first.path.length, 2048, 'the path at its cap');
      check(!CardListingDto.safeParse({ book: BOOK, cards: [{ path: `${BOOK}L${first.path.slice(BOOK.length)}`, etag: null }] }).success, 'the schema refuses a 2,049-character path');
    }),
    def('con.canary', async () => {
      const cached = homeValue('123', `,"note":"${CANARY_CACHE}"`);
      const { c, w, h } = await open(t, {
        cache: cached,
        setup: (x) => x.answer('GET', CANARY_PATH, { status: 200, headers: { ETag: `"${CANARY_ETAG}"`, 'X-Note': CANARY_HEADER }, body: vcard('CANARY', CANARY_NAME) }),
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
      check((await listing(c)).cards.some((e) => e.path === CANARY_PATH), 'the canary card is listed');
      check((await fetched(c, [CANARY_PATH])).cards.some((r) => r.path === CANARY_PATH && r.data.includes(CANARY_NOTE)), 'the canary card is fetched');
      eq(await c.snapshot(CANARY_PATH), null, 'snapshot of the canary card');
      check(w.snapshot()?.etag === `"${CANARY_ETAG}"`, 'the canary tag was recorded');
      // Then error paths, with canaries in the arguments as well.
      await attempt(c.snapshot(`${BOOK}${CANARY_FILE}.txt`));
      await attempt(c.snapshot(`${BOOK}${CANARY_FILE}x.vcf`));
      await attempt(c.multiget(`${CARD_LAYOUT.home}${CANARY_FILE}/`, [CANARY_PATH]));
      await attempt(method(c, 'putCard')(C2, vcard('C2', CANARY_NAME), `"${CANARY_ETAG}"`));
      await attempt(method(c, 'putCard')(CANARY_PATH, vcard('CANARY', CANARY_NAME), CANARY_ETAG));
      await attempt(method(c, 'deleteCard')(CANARY_PATH, `"${CANARY_ETAG}"`));
      await attempt(method(c, 'createCard')(BOOK, `${CANARY_FILE}/x`, vcard(CANARY_FILE, CANARY_NAME)));
      await attempt(method(c, 'createCard')(BOOK, CANARY_FILE, vcard(CANARY_FILE, CANARY_NAME)));
      await attempt(h.http({ route: 'card-get', method: 'GET', host: 'evil.example', path: CANARY_PATH }));
      check(errors.length >= 8, `the error paths failed (${errors.length})`);
      const canaries = w.canaries();
      for (const k of CONTACTS_CANARIES) check(canaries.includes(k), `the world plants the canary ${k}`);
      noCanary(w.logLines(), canaries, 'a log line');
      noCanary(w.connectorLogAttempts(), canaries, 'an attempted connector log event');
      noCanary(w.consoleLines(), canaries, 'a console line');
      const text = (e: unknown): string => (e instanceof Error ? `${e.name} ${e.message} ${show(e instanceof BridgeError ? e.detail : null)}` : String(e));
      noCanary(errors.map(text), canaries, 'a thrown error');
      noCanary(w.connectorAnswers().filter((a) => a.threw).map((a) => text(a.value)), canaries, 'an error the connector threw');
    }),
    def('con.errors.fields', async () => {
      const { c } = await open(t, { cache: VALID_HOME });
      const lists = declaredErrorFields(t.manifest.decl, Object.keys(c), CONTACTS_ERROR_FIELDS);
      check((lists.get('snapshot') ?? []).includes('id'),
        'snapshot names the field id, which its errorFields entry does not list: the core would drop that error to the bare internal error');
      await rejects(c.snapshot(''), 'invalid_input', { field: 'id' }, 'snapshot(\'\')');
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

function flowCases(t: Target): ConformanceCase[] {
  return [
    def('con.requests.declared', async () => {
      const { c, w } = await open(t);
      await listing(c);
      await fetched(c, [C1]);
      const tag = await readForWrite(c, w, C1);
      await put(c, C1, EDITED1, tag);
      await created(c, UID, NEW_CARD);
      const tag2 = await readForWrite(c, w, C2);
      await method(c, 'deleteCard')(C2, tag2);
      const named = w.connectorRequests();
      eq(named.map((r) => r.route), ['principal', 'home-set', 'home-list', 'book-list', 'multiget', 'card-get', 'card-put', 'card-create', 'card-get', 'card-delete'],
        'the declared routes, in order');
      eq(named.map((r) => r.host), [CARD_LAYOUT.entryHost, CARD_LAYOUT.entryHost, ...Array.from({ length: 8 }, () => CARD_LAYOUT.homeHost)], 'every request names its host');
      eq(w.requests().map((r) => `${r.method} ${r.host}${r.path}`), named.map((r) => `${r.method} ${r.host ?? ''}${r.path}`), 'every request reached the server as named');
    }),
    def('con.no-card-urls', async () => {
      const urls = `${BOOK}urls.vcf`;
      const text = vcard('URLS', 'Url Holder', ['PHOTO;VALUE=uri:https://evil.example/zq.jpg', 'URL:https://evil.example/home', 'SOURCE:https://evil.example/zqsource.vcf']);
      const { c, w } = await open(t, { cache: VALID_HOME, setup: (x) => { x.putCard(urls, text); } });
      check((await listing(c)).cards.some((e) => e.path === urls), 'the card is listed');
      check((await fetched(c, [urls])).cards.some((r) => r.data.includes('evil.example')), 'the card is fetched, URLs and all');
      eq(await c.snapshot(urls), null, 'the card is read');
      const hosts = new Set<string>([CARD_LAYOUT.entryHost, CARD_LAYOUT.homeHost]);
      for (const r of w.requests()) check(hosts.has(r.host) && !r.path.includes('zq.jpg') && !r.path.endsWith('/home') && !r.path.includes('zqsource'), `a request for a URL inside the card: ${r.method} ${r.host}${r.path}`);
      for (const r of w.connectorRequests()) check(r.host === null || hosts.has(r.host), `the connector named a request to ${r.host}${r.path}`);
      eq(wire(w), [LISTING, REPORT, `GET ${CARD_LAYOUT.homeHost}${urls}`], 'only the book and the card were requested');
    }),
  ];
}

/** The contacts suite (C§15): every case for the `dav` world, over the fresh CONTACTS_WORLD_SEED world of its own handles. */
export const contactsConformance: ConformanceSuite<ContactsConnector> = {
  category: 'contacts',
  fixtures: CONTACTS_WORLD_SEED,
  cases: (t) => [
    ...homeCases(t), ...listCases(t), ...multigetCases(t), ...snapshotCases(t), ...createCases(t), ...writeCases(t), ...refusalCases(t),
    ...redirectCases(t), ...errorCases(t), ...flowCases(t),
  ],
};
