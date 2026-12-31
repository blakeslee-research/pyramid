// The connector handles (GATEWAY-CONTRACTS C§4; GATEWAY-P4c plan §4, §5(e), §5(g), §7 W4; SEC-76, SEC-78, SEC-84,
// SEC-90, SEC-100, SEC-108). Everything ONE connector instance (one binding of one account, for one tool call) receives:
// frozen closures over INJECTED parts. Core only; on the live path, call-context.ts builds every mail call's handles here.
//
// The factory never reaches the network, a secret, the environment or storage itself: it is handed the bound route
// checker, the account and its writability, the egress functions (the DAV function for basic endpoints, the token
// vault's raw request for bearer endpoints), the IMAP session opener, the per-account cache methods, a logger, the clock
// and the deadline. None of those objects is reachable from the returned handles: every handle is a frozen closure.
//
// h.http(req), in this order (each refusal logs the route name and a closed rule only, never a value, and reaches NO
// egress and NO storage):
//  0. the instance has not ended (else internal{session_closed}); the request's own DATA properties are read ONCE into a
//     private record (an accessor property is refused unrun: request_unreadable), so neither a getter nor a later
//     mutation can make the checked value and the sent value differ; a byte body is copied by the checker;
//  1. checkRequest(bound, endpoint-of-route, record, forced values from the recorded decision) → a refusal throws
//     internal{route_refused | host_refused | gate_missing};
//  2. a header the endpoint declares as a secret header → internal{route_refused} (the core alone may set it);
//  3. a write route: the binding not writable → disabled{read_only}; writable but a read call → internal{route_refused};
//     S2, when the core supplies them (a REST write call): a write route outside the tool's write-route set
//     (writeRoutes) → internal{route_refused} (write_route_not_allowed), and one while the checked connector's write gate
//     is closed (writeGate: outside update and saveDraft) → internal{route_refused} (write_gate_closed);
//  4. the snapshot binding (requiresSnapshot / overwrites) is computed against the call state (C§3, SEC-108): the
//     recorded snapshot's decoded item and owner, its host (the request's own, never compared on a redirect hop) and its
//     collection (the raw pathname up to the end of the owner capture) must all equal the request's, and on an
//     overwriting route so must its raw pathname (`path`), byte for byte;
//  5. the route's inspector, over the MATCH's pathname, query and body (inspect.ts), with the snapshot's parsed value
//     only when the request matched it → its refusal;
//  6. the snapshot binding's refusal: internal{snapshot_missing} (rules snapshot_missing, snapshot_item, snapshot_owner,
//     snapshot_host, snapshot_collection, snapshot_path); on a `conditional: 'match'` route the If-Match rule (D4c-calendar,
//     C§23.5): a trimmed `*` → internal{route_refused} (if_match_wildcard), a value that does not name the snapshot's
//     entity-tag version (sameEtagVersion), or a snapshot recorded without a tag → internal{snapshot_missing}
//     (snapshot_etag); then an overwrite without the backed-up mark → internal{backup_missing};
//  7. the transport for the endpoint's auth: basic → the DAV egress function; bearer → the vault's raw request (a GET
//     exactly as before S2; from S2 also a POST or PATCH of a write route, which by step 3 exists only in a write call of
//     a writable binding, carrying the method, the checked body and the route's body kind, which alone fixes the content
//     type: BearerRequestOptions); any other auth ('none', 'custom') has NO transport in this deploy →
//     internal{route_refused}; a request the transport cannot carry exactly as checked (method, header, body, host) →
//     internal{route_refused};
//  7b. when the declaration sets limits.requestsPerCall: the request is counted (it passed every check above), and one
//     past the ceiling is refused → internal{route_refused}, rule requests_capped; a refused request is never counted;
//  8. a concurrency slot (limits.concurrency per instance), then the deadline (upstream_unavailable{deadline}); on a
//     `basic` endpoint the deadline refusal writes NO line (today's DAV client checked the deadline silently), the error
//     is still recorded;
//  9. send ONLY the match's outputs: its url (DAV) or target (bearer), its headers, its body, its response limit, and a
//     timeout of min(limits.requestMs, time left). The connector's original path, headers and body are never used. A
//     WRITE on a basic endpoint also passes the egress a redirect hook: each hop is re-checked as the same route's
//     request (the route's host rules, path rules, headers and body) and must name the same item, owner and
//     collection (a snapshot-bound route: the snapshot's; an unbound write: the request's own), each compared decoded
//     (the item and owner as the checker decoded the hop's captures, the collection's fixed segments percent-decoded),
//     never by host and never by raw spelling, so a redirect to another partition of the service, or to another spelling
//     of the same path, is followed and one to another resource is not (upstream_unavailable{redirect_rejected}, one
//     refusal line with rule redirect_refused). Reads follow redirects as before;
// 10. the response: the final URL re-validated (https, no port or userinfo, a host of the endpoint per checkHost) else
//     upstream_unavailable{redirect_rejected} (a write's final URL also passes the hop re-check); headers lowercased
//     without set-cookie and www-authenticate; the body as bytes. A bearer body is at most the route's limit (else
//     too_large); a DAV body is NOT measured again after the transport decoded it (an invalid byte decodes to U+FFFD,
//     which re-encodes larger; the DAV transport's own cap is the route limit, constants-tied.test.ts). An HTTP status
//     never throws (the connector maps it with the kit). The handle's own 429 retry is OFF in P4c (plan §4: the DAV client
//     and the vault already retry). A 2xx response on a `snapshot` route (owner from the path, entity tag from the
//     header) is RECORDED in the call state when the call state is a CallStateWriter (inspect.ts): route, decoded item
//     and owner, the request's own host in lower case, its raw pathname (`path`), its collection, the status, the ETag
//     header in strong form or null (strongEtagOrNull), the route's parser output, and the exact body text the
//     transport returned.
//
// The legacy DAV client (ConnectorInstanceInput.davLegacy, core only, set by the calendar and contacts call entries
// alone, through src/gateway/dav-call.ts): on `basic` endpoints the route checker accepts the three spellings today's
// CalDAV and CardDAV code sends (routes.ts CheckOptions.davLegacySpellings), on every request and every redirect hop of a
// write; a connector's `skip_malformed` event `{route, count}` naming a route of a basic endpoint is rendered as today's
// DAV client line (`warn upstream {reason: 'href_skipped', count}`, nothing else), outside MAX_LOG_EVENTS, at most once
// per response the handle returned on that route; and the CardDAV connector's two events are rendered as today's CardDAV
// lines (`card_href_skipped` {count} → `warn upstream {upstream: 'carddav', reason: 'card_href_skipped', count}`,
// `etag_lookup_failed` → `warn upstream {upstream: 'carddav', reason: 'etag_lookup_failed'}`), outside MAX_LOG_EVENTS,
// each at most once per response the handle returned through a `carddav` transport. Without it (every mail call)
// none applies and every event keeps its rendering (the two CardDAV codes are dropped).
//
// DAV header spelling (the equivalence recording pins `JSON.stringify(req.headers)`, so name case AND order reach the
// recording): the checker accepts lowercase names only; the DAV adapter re-spells them as today's client does (Depth,
// Content-Type, If-Match, If-None-Match; Prefer for completeness) in that fixed order, whatever order the connector used,
// and always passes a headers object (`{}` for a GET, as today). A string body is passed as the UTF-8 string the
// checker encoded (decoded back exactly; bytes that are not valid UTF-8 are refused, because the DAV egress carries a
// string and a lossy decode would send other bytes than were checked and inspected).
import type {
  AccountDescriptor, AccountId, CacheHandle, ConnectorHandles, ConnectorLog, ConnectorLogCode, ConnectorManifestDecl,
  Counter, EndpointAuth, HttpMethod, HttpRequest, HttpResponse, ImapAppendFlag, ImapFolderRole, ImapHandle, ImapReadSession,
  ImapSearchCriteria, ImapSessionKind, ImapStoreFlag, ImapWriteSession, InternalReason, Json, RecordedSnapshot, RouteBodyType,
} from './contract';
import type { DavHttpRequest, DavHttpResponse, DavService, LinkedHttpResponse } from '../core/egress';
import type { Logger } from '../core/log';
import { BridgeError } from '../core/errors';
import { sameEtagVersion, strongEtagOrNull } from '../core/etag';
import {
  apply, defineProperties, defineProperty, freeze, genuineByteLength as byteLengthOf, hasOwn, hasOwnProperty, isArray,
  isFiniteNumber, isInteger, keys, mapGet, mapHas, mapSet, max, min, newBytes, newMap, newSet,
  nullObject, objectPrototype, ownDescriptor, ownDescriptors, ownNames, ownSymbols, parseUrl, percentDecodeOrNull, protoOf, realmIntact,
  regExpTest, setAdd, setHas, utf8ByteLength, utf8Decode, utf8Encode,
} from '../core/intrinsics';
import { MAX_SET_UIDS, UID_MAX } from '../protocols/imap/commands';
import { MAILBOX_ROLES } from '../protocols/imap/folders';
import { isStateMethodMissing } from './account-state';
import {
  type CallStateView, type CallStateWriter, forcedValuesFor, INSPECTORS, type InspectorRegistry, NO_CALL_STATE, runInspector, runParser,
  type SnapshotState,
} from './inspect';
import { type BoundChecker, type CheckOptions, checkHost, checkRequest, copyBytes, type ForcedValues, type RouteMatch } from './routes';

// =====================================================================================================================
// Vocabularies and limits

/** The DAV headers today's client sends, lowercase → today's spelling, in today's order (egress DAV_REQUEST_HEADERS). */
export const DAV_HEADER_SPELLING: readonly (readonly [string, string])[] = Object.freeze([
  Object.freeze(['depth', 'Depth'] as const), Object.freeze(['content-type', 'Content-Type'] as const),
  Object.freeze(['if-match', 'If-Match'] as const), Object.freeze(['if-none-match', 'If-None-Match'] as const),
  Object.freeze(['prefer', 'Prefer'] as const),
]);
const DAV_SPELLING: Map<string, string> = new Map(DAV_HEADER_SPELLING.map(([l, s]) => [l, s]));
/** The methods the DAV egress carries. */
const DAV_METHODS: ReadonlySet<string> = new Set<HttpMethod>(['PROPFIND', 'REPORT', 'GET', 'PUT', 'DELETE']);
/** Response headers a connector never sees. */
const HIDDEN_RESPONSE_HEADERS: ReadonlySet<string> = new Set(['set-cookie', 'set-cookie2', 'www-authenticate', 'proxy-authenticate']);

/** C§4 cache key, value and TTL bounds. */
export const CACHE_KEY_RE = /^[a-z0-9:_-]{1,64}$/;
export const MAX_CACHE_VALUE_BYTES = 64 * 1024;
export const MAX_CACHE_TTL_SEC = 86_400;
/**
 * The `icloud` account's connector caches that map to today's bare storage keys (D§13.5, plan §5(j)): exactly these
 * (connector, key) pairs; every other key of every account is namespaced `<connector>:<key>` (stored as
 * `c:<account>:<connector>:<key>`), so two instances never share a key.
 */
export const LEGACY_CACHE_KEYS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'icloud-mail': Object.freeze(['mail:folders']),
  'icloud-calendar': Object.freeze(['dav:caldav']),
  'icloud-contacts': Object.freeze(['dav:carddav']),
});
const LEGACY_ACCOUNT = 'icloud';
/** Every bare legacy key (the values above). */
const LEGACY_KEY_SET: ReadonlySet<string> = new Set(Object.values(LEGACY_CACHE_KEYS).flat());
/** An own key of LEGACY_CACHE_KEYS (`constructor` or `__proto__` as a connector id is not one). */
const hasLegacyKeys = (id: string): boolean => hasOwnProperty(LEGACY_CACHE_KEYS, id);

/** C§4 log codes; anything else is dropped. */
export const CONNECTOR_LOG_CODES: readonly ConnectorLogCode[] = Object.freeze(['page', 'retry', 'fallback', 'skip_malformed', 'probe', 'mapping_gap', 'status']);
/**
 * The closed reason vocabulary of connector log events (stricter than C§4's regex, which would let a connector spell a
 * value in a "reason"): anything else drops the event.
 */
export const CONNECTOR_LOG_REASONS: readonly string[] = Object.freeze([
  'malformed', 'missing_field', 'unknown_value', 'unsupported', 'empty', 'truncated', 'not_found', 'limit', 'status',
  'timeout', 'fallback', 'probe_failed', 'probe_ok', 'unmapped',
]);
/** Most connector log events one instance may emit; later ones are dropped (bounds what numbers alone could carry). */
export const MAX_LOG_EVENTS = 64;
/** Most refusal lines one instance writes (one per route and rule), before its single `refusals_capped` line. */
export const MAX_REFUSAL_LINES = 16;
const LOG_CODES: ReadonlySet<string> = new Set(CONNECTOR_LOG_CODES);
const LOG_REASONS: ReadonlySet<string> = new Set(CONNECTOR_LOG_REASONS);
const LOG_NUMBER_BOUNDS: Readonly<Record<'status' | 'count' | 'ms', readonly [number, number]>> = Object.freeze({
  status: Object.freeze([100, 599] as const), count: Object.freeze([0, 1_000_000] as const), ms: Object.freeze([0, 600_000] as const),
});

/** Closed rules the handle itself refuses with (the checker's own rules are routes.ts REFUSAL_RULES). D4c-calendar added
 *  snapshot_host, snapshot_collection, snapshot_etag, if_match_wildcard, redirect_refused and snapshot_path. */
export const HANDLE_RULES = [
  'request_unreadable', 'header_secret', 'write_in_read_call', 'read_only', 'snapshot_missing', 'snapshot_item',
  'snapshot_owner', 'snapshot_host', 'snapshot_collection', 'snapshot_etag', 'if_match_wildcard', 'backup_missing',
  'transport_unavailable', 'transport_method', 'transport_header', 'transport_body', 'transport_host', 'deadline', 'final_url',
  'redirect_refused', 'response_too_large', 'ended', 'refusals_capped', 'requests_capped', 'snapshot_path',
  // S2 (REST writes): a write route outside the call's write-route set; a write route while the checked connector's write
  // gate is closed (outside a write-declared method).
  'write_route_not_allowed', 'write_gate_closed',
] as const;
export type HandleRule = (typeof HANDLE_RULES)[number];

const ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;

// =====================================================================================================================
// Injected parts

/** The DAV egress function and the DAV service of this connector (basic endpoints). */
export interface BasicTransport {
  readonly service: DavService;
  readonly davFetch: (req: DavHttpRequest) => Promise<DavHttpResponse>;
}
/**
 * What the handle passes the vault's raw request. A GET (every read route) passes exactly `{maxBytes, timeoutMs}`, as
 * before S2. A POST or PATCH (a bearer write route, S2) adds the method, the checked body (the route match's private
 * copy; a zero-length Uint8Array for an 'empty' route) and the route's body kind, from which the vault and its egress
 * set the one content type (json → application/json, mime-base64 → text/plain, empty → none). The handle never passes
 * abilities: the vault opened for the call carries the call's own (the egress's outer pin).
 */
export interface BearerRequestOptions {
  readonly maxBytes: number;
  readonly timeoutMs: number;
  readonly method?: 'POST' | 'PATCH';
  readonly body?: Uint8Array;
  readonly bodyType?: RouteBodyType;
}
/** The token vault's raw request (LinkedApi.request) and the host the vault pins (bearer endpoints). */
export interface BearerTransport {
  readonly host: string;
  readonly request: (path: string, o: BearerRequestOptions) => Promise<LinkedHttpResponse>;
}
export interface HandleTransports {
  readonly basic?: BasicTransport;
  readonly bearer?: BearerTransport;
}
/**
 * Opens one logged-in IMAP session of THIS account (the core's circuit, login quota, lease, TLS and login: in D4c-mail,
 * `withImapSession(deps, sctx, account, kind, (s) => work(s.imap))`) and runs `work` on its typed handle.
 */
export type ImapOpener = <T>(kind: ImapSessionKind, work: (s: ImapReadSession | ImapWriteSession) => Promise<T>) => Promise<T>;
/** The per-account cache methods (account-state.ts cacheGetFor / cachePutFor / cacheDeleteFor over the state stub). */
export interface AccountCachePort {
  get(account: AccountId, key: string): Promise<string | null>;
  put(account: AccountId, key: string, value: string, ttlSec: number): Promise<void>;
  delete(account: AccountId, key: string): Promise<void>;
}

export interface ConnectorInstanceInput<S> {
  /** The connector's declaration (route → endpoint, limits, secret headers); its id must equal the checker's. */
  readonly decl: ConnectorManifestDecl;
  /** bindSettings(compileManifest(decl, …), settings) for this binding. */
  readonly checker: BoundChecker;
  readonly account: AccountDescriptor;
  /** The binding is writable under policy (SEC-84). */
  readonly writable: boolean;
  /** The tool call's op class ('send' counts as 'write'): a read call never sends a write route or opens a write session. */
  readonly callKind: 'read' | 'write';
  /** The binding's validated settings (the manifest schema's output): plain data; handed out as a frozen copy. */
  readonly settings: S;
  readonly transports: HandleTransports;
  /** Only when the declaration has egress.imap. */
  readonly imap?: ImapOpener;
  readonly cache: AccountCachePort;
  readonly log: Logger;
  readonly correlationId: string;
  readonly now: () => number;
  readonly deadlineAt: number;
  readonly signal: AbortSignal;
  /** The call's shared expansion budget. */
  readonly budget: Counter;
  /**
   * The call state (inspect.ts). Default NO_CALL_STATE (every mail call). A CallStateWriter (createCallState, the
   * calendar and contacts calls) also receives the snapshots this instance records: its recordSnapshot is read once, here.
   */
  readonly call?: CallStateView | CallStateWriter;
  /** Default INSPECTORS (the production registry). */
  readonly inspectors?: InspectorRegistry;
  /**
   * Core only, never part of the contract and never reachable from ConnectorHandles: reproduce today's DAV client on the
   * declaration's `basic` endpoints (C§23.7 R2/R4/R5 and C§23.2 amendment A-C3). WHO SETS IT: the calendar and contacts
   * call entries (src/gateway/calendar-call.ts, src/gateway/contacts-call.ts, through src/gateway/dav-call.ts) alone,
   * with `true`; mail never. When true:
   *  - the route checker accepts the three legacy spellings behind their guards (routes.ts CheckOptions
   *    .davLegacySpellings) on every request of a basic endpoint and on every redirect hop of a write;
   *  - a `skip_malformed` event naming a declared route of a basic endpoint is rendered as today's DAV client line
   *    instead of the connector-event line: exactly two own data properties, `route` and `count` (an integer 1 to
   *    1,000,000), else the event is dropped; written as `warn upstream {reason: 'href_skipped', count}` (no call id,
   *    connector or route), outside MAX_LOG_EVENTS, at most once per response this instance returned on that route;
   *  - a `card_href_skipped` event (exactly one own data property `count`, an integer 1 to 1,000,000) is written as
   *    `warn upstream {upstream: 'carddav', reason: 'card_href_skipped', count}` and an `etag_lookup_failed` event (no
   *    fields) as `warn upstream {upstream: 'carddav', reason: 'etag_lookup_failed'}` (today's CardDAV lines, no call id),
   *    outside MAX_LOG_EVENTS, each at most once per response this instance returned through a `carddav` transport;
   *    malformed fields drop the event.
   *    Every other event keeps its rendering.
   * Read once, when the instance is built; absent or anything but `true`: neither.
   */
  readonly davLegacy?: boolean;
  /**
   * Core only, never part of the contract (C§21 A-M16): called with every error the handle ITSELF raises on the http
   * path, the very object it then throws: every refusal (`refuse`, any auth), the silent deadline refusal of a basic
   * endpoint, and the upstream_unavailable{network} the bearer or the DAV sender creates for a non-BridgeError thrown by
   * the transport (the DAV path since D4c-calendar, as the bearer path did). A BridgeError the transport throws passes
   * through unchanged WITHOUT a call (whoever built the transport records its own errors). Read once when the instance
   * is built; called synchronously, as a plain function (no `this`), its result ignored and anything it throws
   * swallowed, so it changes neither the error nor the refusal. Absent: no call (the iCloud mail path passes none).
   */
  readonly recordError?: (e: BridgeError) => void;
  /**
   * S2, core only (src/gateway/call-context.ts runRestMailCall, a write call): the names of the write routes THIS tool may
   * use (restWriteRoutes: mail_draft and mail_send the draft-create route only; mail_update the flag, move, modify and
   * trash routes only). A write route whose name is not listed → internal{route_refused}, rule write_route_not_allowed,
   * before any inspector or transport. Read once (copied) when the instance is built; a value that is not a genuine array
   * of strings → internal. Absent: no such restriction (iCloud, the DAV calls, read calls).
   */
  readonly writeRoutes?: readonly string[];
  /**
   * S2, core only (runRestMailCall, a write call): the write gate the checked connector enters for a write-declared method
   * (update, saveDraft) and leaves once its promise settled (session-scope.ts createWriteGate). A write route while the
   * gate is closed → internal{route_refused}, rule write_gate_closed, before any inspector or transport: a read method
   * (fetchMessage, threadRef, resolveContainer, …) never writes, as the IMAP session scope has always enforced for
   * iCloud. Its `isOpen` is read once when the instance is built and called as a plain function; anything else → internal.
   * Absent: no such check.
   */
  readonly writeGate?: { readonly isOpen: () => boolean };
}

export interface ConnectorInstance<S> {
  readonly handles: ConnectorHandles<S>;
  /** Ends the instance (the core calls it in `finally` after the connector call): every handle refuses from then on
   *  with internal{session_closed}, queued requests are refused, and the connector's signal is aborted. Idempotent. */
  end(): void;
}

// =====================================================================================================================
// Helpers

const internal = (reason: InternalReason): BridgeError => new BridgeError('internal', { reason });
const closedError = (): BridgeError => internal('session_closed');
/** A byte argument that is not a genuine Uint8Array (routes.ts copyBytes) is never handed to core code. */
const refuseBytes = (): never => { throw new BridgeError('internal'); };
const deadlineError = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'deadline' });
/** The checker options of an instance built with davLegacy (routes.ts CheckOptions; the only place the handle sets them). */
const DAV_LEGACY_CHECK: CheckOptions = Object.freeze({ davLegacySpellings: true });

/** The index of the `]` closing the class that opens at `src[i]` (escapes skipped), or -1 (routes.ts classEnd). */
function classEnd(src: string, i: number): number {
  for (let k = i + 1; k < src.length; k++) {
    if (src[k] === '\\') { k++; continue; }
    if (src[k] === ']') return k;
  }
  return -1;
}

/**
 * The index, in `pathname.split('/')`, of the path segment the capture `name` of the path pattern `src` occupies in
 * every match, or null. As routes.ts wholeSegmentOf (the encoded-slash rule, which the checker itself relies on for the
 * same reason: the pattern VM reports capture strings, not offsets), without its rule on '%': the capture is written right
 * after a literal '/' and is followed by a literal '/' or the end of the pattern; its body has no group, no alternative
 * and no '/' (and the dialect keeps '/' out of every class); every '/' before it is a plain top-level literal with no
 * quantifier. Then the capture's text is exactly that segment. The handle checks that again on every match.
 *
 * S5a: a NEGATIVE answer counts from the end. When the number of segments BEFORE the capture varies (the wide DAV routes of
 * the generic connectors, `/(?:SEG/){0,7}(?<owner>SEG)/...`), the answer is -2, the second-to-last segment, provided the
 * capture starts a segment (after a '/', or after a counted group that ends in one), stands outside every group, and what
 * follows it is one '/' and then a tail holding no '/' at all (nothing, or the item's segment): then every match ends
 * `/<owner>/<tail>`. A pattern with a fixed index answers it as before.
 */
function ownerSegmentOf(src: string, name: string): number | null {
  const open = `(?<${name}>`;
  const at = src.indexOf(open);
  if (at <= 0) return null;
  // Right after a literal '/', or (S5a) after `(?:…/){m,n}`; with no repetition the '/' before that group precedes it. The
  // handle checks on every match that the capture is the whole segment, so a pattern this misjudges binds nothing.
  const direct = src[at - 1] === '/';
  const brace = src.lastIndexOf('{', at - 1);
  if (!direct && !(src[at - 1] === '}' && brace >= 2 && src[brace - 1] === ')' && src[brace - 2] === '/')) return null;
  let depth = 0;
  let slashes = 0;
  // False once a '/' before the capture is in a group or quantified: the number of segments before it then varies.
  let fixed = direct;
  for (let i = 0; i < at; i++) {
    const c = src[i]!;
    if (c === '[') {
      const end = classEnd(src, i);
      if (end < 0) return null;
      i = end;
      continue;
    }
    let slash: boolean;
    if (c === '\\') {
      slash = src[i + 1] === '/';
      i++;
    } else if (c === '(') {
      depth++;
      continue;
    } else if (c === ')') {
      depth--;
      continue;
    } else {
      slash = c === '/';
    }
    if (!slash) continue;
    const next = src[i + 1];
    if (depth !== 0 || next === '?' || next === '*' || next === '+' || next === '{') fixed = false;
    slashes++;
  }
  if (depth !== 0) return null;
  let i = at + open.length;
  for (;; i++) {
    const c = src[i];
    if (c === undefined) return null;
    if (c === ')') break;
    if (c === '(' || c === '|' || c === '/') return null;
    if (c === '\\') {
      if (src[i + 1] === '/') return null;
      i++;
      continue;
    }
    if (c === '[') {
      const end = classEnd(src, i);
      if (end < 0) return null;
      i = end;
    }
  }
  const rest = src.slice(i + 1);
  if (rest !== '' && rest[0] !== '/' && !rest.startsWith('\\/')) return null;
  if (fixed) return slashes;
  return rest[0] === '/' && oneSegmentTail(rest.slice(1)) ? -2 : null;
}

/** True when the pattern text `tail` can match no '/': no literal '/' (the path dialect keeps '/' out of every class). */
function oneSegmentTail(tail: string): boolean {
  for (let i = 0; i < tail.length; i++) {
    const c = tail[i]!;
    if (c === '[') {
      const end = classEnd(tail, i);
      if (end < 0) return false;
      i = end;
      continue;
    }
    if (c === '/') return false;
    if (c === '\\') {
      if (tail[i + 1] === '/') return false;
      i++;
    }
  }
  return true;
}

// D4c-mail-1 (plan §2.9 item 3): every security decision below that uses a built-in uses the CAPTURED one from
// src/core/intrinsics.ts (descriptor reads, prototype checks, integer and finiteness tests, UTF-8 encoding and decoding,
// set and map lookups, freezing), so a connector that replaced the live global could not change the answer. Left on live
// built-ins, deliberately: String/Array prototype methods on the core's own values (`some`, `includes`, `toLowerCase`,
// iteration) and the URL accessors of a URL the captured constructor built (a connector cannot name a prototype, rule
// C4; intrinsics.ts "NOT COVERED"); `new AbortController`, `setTimeout` and `Promise` (lifetime plumbing, no decision).
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !isArray(v);

/** A deep-frozen copy of plain data (settings): null, booleans, finite numbers, strings, arrays, plain objects. */
function frozenCopy(v: unknown, depth = 0): unknown {
  if (depth > 32) throw new BridgeError('internal');
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return v;
  if (typeof v === 'number') {
    if (!isFiniteNumber(v)) throw new BridgeError('internal');
    return v;
  }
  if (v === undefined) return undefined;
  if (isArray(v)) return freeze(v.map((x) => frozenCopy(x, depth + 1)));
  if (typeof v === 'object') {
    const proto = protoOf(v) as unknown;
    if (proto !== objectPrototype && proto !== null) throw new BridgeError('internal');
    const out: Record<string, unknown> = {};
    for (const k of keys(v)) {
      const x = frozenCopy((v as Record<string, unknown>)[k], depth + 1);
      if (x !== undefined) defineProperty(out, k, { value: x, enumerable: true });
    }
    return freeze(out);
  }
  throw new BridgeError('internal');
}

/** Defines an enumerable getter whose function is itself frozen (Object.freeze does not freeze accessor functions). */
function withGetter<T extends object, K extends string, V>(o: T, name: K, get: () => V): T & { readonly [k in K]: V } {
  defineProperty(o, name, { get: freeze(get), enumerable: true, configurable: false });
  return o as T & { readonly [k in K]: V };
}

function utf8Bytes(s: string): number {
  return utf8ByteLength(s);
}

/** A connector-supplied value read ONCE as an own DATA property (an accessor is refused unrun; absent → undefined). */
function ownData(o: object, key: string): unknown {
  const d = ownDescriptor(o, key);
  if (d === undefined) return undefined;
  if (!hasOwn(d, 'value')) throw new BridgeError('internal');
  return d.value as unknown;
}

// ---- IMAP argument copies (D4c-mail-1, plan §2.2 "Argument copies", O9) ----
// Every argument a connector passes to an IMAP facade method is read once, through own data properties with the captured
// descriptor read, validated to the TYPE the session expects, and handed to the session as a fresh frozen copy, so a
// getter is never run and a mutation after the call started changes nothing the session sees. Range and syntax checks
// that the session itself makes (term length, date format, uid range of `uidBelow`, an empty flag list) stay with the
// session, so a well-typed argument meets exactly today's checks and errors. A refusal here is internal (no reason),
// thrown before the session is called.

const refuseArg = (): never => { throw new BridgeError('internal'); };
/** Most flags one call may list (each must be one of the closed set; the session de-duplicates). */
const MAX_FLAG_ARGS = 16;
const STORE_FLAG_SET: Set<string> = new Set(['\\Seen', '\\Flagged']);
const APPEND_FLAG_SET: Set<string> = new Set(['\\Seen', '\\Draft']);
const ROLE_SET: Set<string> = new Set(MAILBOX_ROLES);
/** Search criteria keys and the type of each (today's SearchCriteria). */
type ArgKind = 'string' | 'boolean' | 'integer';
type ArgKinds = Map<string, ArgKind>;
const SEARCH_KEYS: ArgKinds = new Map<string, ArgKind>([
  ['since', 'string'], ['before', 'string'], ['from', 'string'], ['to', 'string'], ['subject', 'string'], ['text', 'string'],
  ['unseen', 'boolean'], ['flagged', 'boolean'], ['uidBelow', 'integer'],
]);

const argString = (v: unknown): string => (typeof v === 'string' ? v : refuseArg());
const argNumber = (v: unknown): number => (typeof v === 'number' ? v : refuseArg());

/** A dense array of at most `maxLen` own data elements, each accepted by `ok`, as a fresh frozen array. */
function argArray<T>(v: unknown, maxLen: number, ok: (x: unknown) => x is T): readonly T[] {
  if (typeof v !== 'object' || v === null || !isArray(v)) return refuseArg();
  const n = ownData(v, 'length');
  if (typeof n !== 'number' || !isInteger(n) || n < 0 || n > maxLen) return refuseArg();
  const out: T[] = [];
  for (let i = 0; i < n; i++) {
    const x = ownData(v, `${i}`);
    if (!ok(x)) return refuseArg();
    defineProperty(out, i, { value: x, enumerable: true, writable: true, configurable: true });
  }
  return freeze(out);
}
const isUidArg = (x: unknown): x is number => typeof x === 'number' && isInteger(x) && x >= 1 && x <= UID_MAX;
const argUids = (v: unknown): readonly number[] => argArray(v, MAX_SET_UIDS, isUidArg);
const argFlags = <F extends string>(v: unknown, set: Set<string>): readonly F[] =>
  argArray(v, MAX_FLAG_ARGS, (x): x is F => typeof x === 'string' && setHas(set, x));

/**
 * A plain options object (Object.prototype or null prototype, no symbol keys), its keys among `allowed`, each read once;
 * `undefined` stays `undefined` (as today, the session then applies its default). A key whose value is undefined is
 * dropped. The copy is a frozen null-prototype object.
 */
function argRecord<T extends object>(v: unknown, allowed: ArgKinds): T | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== 'object' || v === null || isArray(v)) return refuseArg();
  const proto = protoOf(v) as unknown;
  if ((proto !== objectPrototype && proto !== null) || ownSymbols(v).length > 0) return refuseArg();
  const out = nullObject();
  for (const name of ownNames(v)) {
    const x = ownData(v, name);
    if (x === undefined) continue;
    const kind = mapGet(allowed, name);
    if (kind === undefined) return refuseArg();
    if (kind === 'integer' ? typeof x !== 'number' || !isInteger(x) : typeof x !== kind) return refuseArg();
    out[name] = x;
  }
  return freeze(out) as T;
}
const EXPECT_UID_VALIDITY: ArgKinds = new Map<string, ArgKind>([['expectUidValidity', 'integer']]);
const SNIPPET_BYTES: ArgKinds = new Map<string, ArgKind>([['snippetBytes', 'integer']]);
const PARTIAL_BYTES: ArgKinds = new Map<string, ArgKind>([['partialBytes', 'integer']]);
const FRESH: ArgKinds = new Map<string, ArgKind>([['fresh', 'boolean']]);
const argCriteria = (v: unknown): ImapSearchCriteria => (v === undefined ? refuseArg() : argRecord<ImapSearchCriteria>(v, SEARCH_KEYS) ?? refuseArg());

/**
 * The request's own DATA properties read ONCE each into a private record. An accessor property is never run: it makes
 * the request unreadable (a getter is connector code that could answer differently to each reader). An inherited
 * property is not read, as the checker does not read one. The headers object and the body are passed on as they are:
 * the checker refuses a headers object with a getter, a symbol or a non-plain prototype and copies the values it
 * accepts, and it accepts a byte body only as a genuine Uint8Array, which it copies (routes.ts copyBytes).
 */
function readOnce(req: unknown): Record<string, unknown> | null {
  if (!isObj(req)) return null;
  const out = nullObject();
  for (const k of ['route', 'method', 'path', 'host', 'headers', 'body']) {
    const v = ownData(req, k);
    if (v !== undefined) out[k] = v;
  }
  return out;
}

/** Response headers: lowercase, credentials and cookies removed, a null-prototype frozen record. */
function responseHeaders(h: Headers): Readonly<Record<string, string>> {
  const out = nullObject<Record<string, string>>();
  h.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (!setHas(HIDDEN_RESPONSE_HEADERS, lower)) out[lower] = value;
  });
  return freeze(out);
}

// =====================================================================================================================
// The realm tamper observation (D4c-mail-1, plan §2.9 item 4, as amended by the owner's decision of 2026-11-13: OBSERVE
// FIRST). The factory checks the realm at entry; a replaced captured built-in is LOGGED as one closed-code line and the
// handles are then built exactly as on a clean realm: nothing is refused, nothing thrown, no request changes. A later
// deploy makes it refuse, after clean logs.
//
// Volume: once per isolate. The check runs at every factory entry until it first finds the realm not intact, logs that
// one line, and is never run again in this isolate (a tampered realm stays tampered, so repeating the line per connector
// instance would only add volume). So the first occurrence is always logged, and the factory writes at most ONE
// `realm_tampered` line per isolate. While the realm is intact the cost is one realmIntact() per instance (a few dozen
// descriptor reads with captured functions, no allocation).

/** True once this isolate's factory logged a tampered realm (never reset: once per isolate). */
let realmTamperLogged = false;

/** Never throws (a throwing logger or check is swallowed). The line carries closed fields only: the correlation id, the
 *  connector id, `reason: 'realm_tampered'` and the NUMBER of changed entries (never their names or any value). */
function observeRealm(log: Logger, cid: unknown, decl: unknown): void {
  if (realmTamperLogged) return;
  try {
    const r = realmIntact();
    if (r.intact) return;
    realmTamperLogged = true;
    const id = isObj(decl) && typeof decl.id === 'string' ? decl.id : undefined;
    log.error('internal_error', {
      ...(typeof cid === 'string' ? { cid } : {}), ...(id !== undefined ? { connector: id } : {}),
      reason: 'realm_tampered', count: r.changed.length,
    });
  } catch {
    // Observation only: never fails the factory.
  }
}

// =====================================================================================================================
// The factory

/**
 * Builds the complete, frozen `ConnectorHandles` of one connector instance from injected parts. A wiring mistake (the
 * declaration and the checker disagree, a malformed account or settings, an unusable clock) throws internal here, before
 * any handle exists.
 */
export function createConnectorHandles<S>(input: ConnectorInstanceInput<S>): ConnectorInstance<S> {
  const { decl, checker, transports, cache, log, correlationId: cid } = input;
  observeRealm(log, cid, decl);
  const nowFn = input.now;
  const call = input.call ?? NO_CALL_STATE;
  const inspectors = input.inspectors ?? INSPECTORS;
  if (!isObj(decl) || typeof decl.id !== 'string' || !isObj(checker) || checker.id !== decl.id) throw new BridgeError('internal');
  if (typeof nowFn !== 'function' || typeof input.deadlineAt !== 'number' || !isFiniteNumber(input.deadlineAt)) throw new BridgeError('internal');
  if (input.callKind !== 'read' && input.callKind !== 'write') throw new BridgeError('internal');
  const connectorId = decl.id;
  const a = input.account;
  if (!isObj(a) || typeof a.id !== 'string' || !regExpTest(ACCOUNT_RE, a.id)) throw new BridgeError('internal');
  const accountId = a.id;
  const writable = input.writable === true;
  const writeCall = input.callKind === 'write';
  const requestMs = decl.limits.requestMs;
  const concurrency = decl.limits.concurrency;
  if (!isInteger(requestMs) || requestMs <= 0 || !isInteger(concurrency) || concurrency < 1) throw new BridgeError('internal');
  // The per-call request ceiling (LimitsDecl.requestsPerCall), when declared: a positive integer, else a wiring mistake.
  const requestCeiling: unknown = decl.limits.requestsPerCall;
  if (requestCeiling !== undefined && (!isInteger(requestCeiling) || (requestCeiling as number) < 1)) throw new BridgeError('internal');
  // S2: the call's write-route set and the checked connector's write gate (core only; absent: neither check), read once.
  let writeRouteSet: Set<string> | null = null;
  const writeRoutesIn: unknown = input.writeRoutes;
  if (writeRoutesIn !== undefined) {
    if (!isArray(writeRoutesIn)) throw new BridgeError('internal');
    writeRouteSet = newSet<string>();
    const n = ownData(writeRoutesIn, 'length');
    if (typeof n !== 'number' || !isInteger(n) || n < 0 || n > 64) throw new BridgeError('internal');
    for (let i = 0; i < n; i++) {
      const r = ownData(writeRoutesIn, `${i}`);
      if (typeof r !== 'string') throw new BridgeError('internal');
      setAdd(writeRouteSet, r);
    }
  }
  let gateOpen: (() => unknown) | null = null;
  const gateIn: unknown = input.writeGate;
  if (gateIn !== undefined) {
    const f = isObj(gateIn) ? ownData(gateIn, 'isOpen') : undefined;
    if (typeof f !== 'function') throw new BridgeError('internal');
    gateOpen = f as () => unknown;
  }

  // Route → endpoint, and each endpoint's secret headers, from the declaration.
  const routeEndpoint = newMap<string, string>();
  const secretHeaders = newMap<string, Set<string>>();
  const declaredRoutes = newSet<string>();
  // D4c-calendar: the routes of `basic` endpoints (the DAV rendering of skipped entries applies only to them), and, per
  // route that declares an owner capture, that capture's name and the fixed index of the path segment it occupies (null
  // when it is not one whole segment at a fixed index: such a route can neither record nor bind a snapshot).
  const basicRoutes = newSet<string>();
  const ownerSegments = newMap<string, { readonly name: string; readonly segment: number | null }>();
  for (const ep of decl.egress.http ?? []) {
    const secrets = newSet<string>();
    for (const name of ep.secretHeaders ?? []) setAdd(secrets, name);
    mapSet(secretHeaders, ep.name, secrets);
    for (const r of ep.routes) {
      mapSet(routeEndpoint, r.name, ep.name);
      setAdd(declaredRoutes, r.name);
      if (ep.auth === 'basic') setAdd(basicRoutes, r.name);
      const owner: unknown = r.owner;
      const path: unknown = r.path;
      if (typeof owner === 'string') {
        mapSet(ownerSegments, r.name, freeze({ name: owner, segment: typeof path === 'string' ? ownerSegmentOf(path, owner) : null }));
      }
    }
  }
  // The legacy DAV client (ConnectorInstanceInput.davLegacy), read once.
  const davLegacy = input.davLegacy === true;
  const checkOptions: CheckOptions | undefined = davLegacy ? DAV_LEGACY_CHECK : undefined;
  // The call state's snapshot recorder (a CallStateWriter's recordSnapshot), read once; absent for NO_CALL_STATE.
  const recorder: unknown = isObj(call) ? (call as Partial<CallStateWriter>).recordSnapshot : undefined;
  const recordSnapshot = typeof recorder === 'function'
    ? (s: RecordedSnapshot, text: string): void => { apply(recorder, call, [s, text]); }
    : null;
  // Responses this instance returned per route: each lets the connector report ONE skipped-entries event (davLegacy).
  const skipAllowance = newMap<string, number>();
  // Responses this instance returned through a `carddav` transport, and the CardDAV legacy lines written against them:
  // each response lets the connector report ONE card_href_skipped and ONE etag_lookup_failed event (davLegacy).
  let cardResponses = 0;
  let cardSkipLines = 0;
  let etagLookupLines = 0;

  // The instance's lifetime and the connector's own signal (derived, so a connector cannot alter the call's signal).
  let ended = false;
  const ac = new AbortController();
  const onAbort = (): void => ac.abort();
  if (input.signal.aborted) ac.abort();
  else input.signal.addEventListener('abort', onAbort, { once: true });

  // ---- logging (route names and closed codes only) ----
  // Refusal lines are bounded per instance (review finding B-F5), alongside the connector's own MAX_LOG_EVENTS: at most
  // one line per (declared route or none, rule), at most MAX_REFUSAL_LINES in all, then one closed `refusals_capped`
  // line and silence. The refusal itself (the thrown error) is never affected.
  const refusalSeen = newSet<string>();
  let refusalLines = 0;
  let refusalCapped = false;
  function logRefusal(route: string | null, code: string, rule: string): void {
    if (refusalCapped) return;
    const named = route !== null && setHas(declaredRoutes, route) ? route : null;
    const key = `${named ?? ''}|${rule}`;
    if (setHas(refusalSeen, key)) return;
    if (refusalLines >= MAX_REFUSAL_LINES) {
      refusalCapped = true;
      log.warn('upstream', { cid, code: 'log_capped', reason: 'refusals_capped' });
      return;
    }
    setAdd(refusalSeen, key);
    refusalLines++;
    log.warn('upstream', { cid, ...(named !== null ? { route: named } : {}), code, reason: rule });
  }
  // The error-recording hook (ConnectorInstanceInput.recordError), read once. Handed the object about to be thrown;
  // whatever it throws is swallowed. The connector never reaches the hook or learns whether it ran.
  const recordHook: unknown = input.recordError;
  function recordRaised(error: BridgeError): void {
    if (typeof recordHook !== 'function') return;
    try {
      (recordHook as (e: BridgeError) => void)(error);
    } catch {
      // swallowed: recording never changes the error or the refusal
    }
  }
  function refuse(route: string | null, error: BridgeError, rule: string): never {
    logRefusal(route, error.code === 'internal' ? (error.detail.reason ?? 'internal') : error.code, rule);
    recordRaised(error);
    throw error;
  }

  // ---- concurrency ----
  let inFlight = 0;
  const waiters: { resolve: () => void; reject: (e: BridgeError) => void }[] = [];
  function acquire(): Promise<void> {
    if (inFlight < concurrency) {
      inFlight++;
      return Promise.resolve();
    }
    return new Promise<void>((resolve, reject) => {
      const w = {
        resolve: () => { clearTimeout(timer); resolve(); },
        reject: (e: BridgeError) => { clearTimeout(timer); reject(e); },
      };
      const timer = setTimeout(() => {
        const i = waiters.indexOf(w);
        if (i >= 0) waiters.splice(i, 1);
        reject(deadlineError());
      }, max(0, input.deadlineAt - nowFn()));
      waiters.push(w);
    });
  }
  function release(): void {
    const next = waiters.shift();
    if (next !== undefined) next.resolve();   // the slot passes to the next waiter
    else inFlight--;
  }

  // ---- http ----
  /** Requests this instance accepted for sending (counted only when the declaration sets limits.requestsPerCall). */
  let accepted = 0;
  async function http(req: HttpRequest): Promise<HttpResponse> {
    if (ended) refuse(null, closedError(), 'ended');
    let record: Record<string, unknown> | null;
    try {
      record = readOnce(req);
    } catch {
      refuse(null, internal('route_refused'), 'request_unreadable');
    }
    const routeName = record !== null && typeof record.route === 'string' ? record.route : null;
    const endpoint = routeName === null ? '' : mapGet(routeEndpoint, routeName) ?? '';
    const outbound = call.outbound();
    const forced = forcedValuesFor(outbound);
    const r = checkRequest(checker, endpoint, record ?? req, forced, checkOptions);
    if (!r.ok) refuse(r.route, internal(r.reason), r.rule);
    const m: RouteMatch = r;

    // 2. Secret headers are the core's alone.
    const secrets = mapGet(secretHeaders, m.endpoint);
    if (secrets !== undefined && keys(m.headers).some((h) => setHas(secrets, h))) refuse(m.route, internal('route_refused'), 'header_secret');

    // 3. Mode.
    if (m.class === 'write') {
      if (!writable) refuse(m.route, new BridgeError('disabled', { reason: 'read_only' }), 'read_only');
      if (!writeCall) refuse(m.route, internal('route_refused'), 'write_in_read_call');
      // S2: only the write routes of this tool, and only from inside a write-declared method (the gate open).
      if (writeRouteSet !== null && !setHas(writeRouteSet, m.route)) refuse(m.route, internal('route_refused'), 'write_route_not_allowed');
      if (gateOpen !== null) {
        let open = false;
        try {
          open = apply(gateOpen, undefined, []) === true;
        } catch {
          open = false;
        }
        if (!open) refuse(m.route, internal('route_refused'), 'write_gate_closed');
      }
    }

    // 4. Snapshot binding (computed now, refused after the inspector, D§6.2 order): the four keys decide whether the
    // request is bound to the recorded snapshot (only then does the inspector see its parsed value); then the If-Match
    // rule of a conditional-match route, then the backed-up mark of an overwrite.
    let binding: { error: BridgeError; rule: HandleRule } | null = null;
    let parsedSnapshot: Json | null = null;
    if (m.requiresSnapshot || m.overwrites) {
      const s = call.snapshot();
      const keyRule = bindingKeyRefusal(m, s, true);
      if (keyRule !== null) {
        binding = { error: internal('snapshot_missing'), rule: keyRule };
      } else {
        const bound = s as SnapshotState;
        parsedSnapshot = bound.recorded.parsed;
        const tagRule = m.conditional === 'match' ? entityTagRefusal(m, bound.recorded) : null;
        if (tagRule === 'if_match_wildcard') binding = { error: internal('route_refused'), rule: tagRule };
        else if (tagRule !== null) binding = { error: internal('snapshot_missing'), rule: tagRule };
        else if (m.overwrites && bound.backedUp !== true) binding = { error: internal('backup_missing'), rule: 'backup_missing' };
      }
    }

    // 5. Inspector over the checked request.
    if (m.inspect !== null) {
      const o = runInspector(inspectors, m.inspect, {
        route: m.route, method: m.method, pathname: m.pathname, query: m.query, body: m.body,
      }, {
        outbound, self: a.selfAddresses, snapshot: parsedSnapshot,
        resolved: call.resolved(), composed: call.composed(),
        // S2: the call's draft-mode messages and thread references (a view without them: none, so a draft is refused).
        ...(typeof call.composedDrafts === 'function' ? { composedDrafts: call.composedDrafts() } : {}),
        ...(typeof call.threadRefs === 'function' ? { threadRefs: call.threadRefs() } : {}),
        // S2: the write targets the category recorded (a view without them: none recorded, no target rules).
        ...(typeof call.targets === 'function' ? { targets: call.targets() } : {}),
      }, nowFn);
      if (!o.ok) refuse(m.route, o.error, o.rule);
    }

    // 6. Snapshot refusal.
    if (binding !== null) refuse(m.route, binding.error, binding.rule);

    // 7. Transport preparation: exactly the match's outputs, or nothing.
    const send = prepare(m, forced);

    // 7b. The per-call request ceiling: counted here, once every check passed, synchronously and before the slot, so
    // requests queued behind the slot are counted too and the transport (and the vault's token work) is never reached
    // past it. Per instance: every route shares the one count.
    if (requestCeiling !== undefined) {
      if (accepted >= (requestCeiling as number)) refuse(m.route, internal('route_refused'), 'requests_capped');
      accepted++;
    }

    // 8. Slot and deadline. On a basic (DAV) endpoint a deadline refusal writes no line (today's DAV client checked the
    // deadline silently); it is still recorded through the hook.
    try {
      await acquire();
    } catch (e) {
      if (!ended && m.auth === 'basic') raiseSilently(e instanceof BridgeError ? e : closedError());
      refuse(m.route, e instanceof BridgeError ? e : closedError(), ended ? 'ended' : 'deadline');
    }
    try {
      if (ended) refuse(m.route, closedError(), 'ended');
      const left = input.deadlineAt - nowFn();
      if (input.signal.aborted || !(left > 0)) {
        if (m.auth === 'basic') raiseSilently(deadlineError());
        refuse(m.route, deadlineError(), 'deadline');
      }
      // 9-10. Send and read.
      return await send(min(requestMs, left));
    } finally {
      release();
    }
  }

  /** Throws `error` after recording it through the hook, with no refusal line (the silent deadline of a basic endpoint). */
  function raiseSilently(error: BridgeError): never {
    recordRaised(error);
    throw error;
  }

  /**
   * The first binding key a request fails against the recorded snapshot `s`, or null when it is bound, in this order:
   * snapshot_missing (no snapshot), snapshot_item, snapshot_owner (the decoded captures), snapshot_host (the request's own
   * host, in lower case), snapshot_collection (the raw pathname up to the end of the owner capture, collectionOf), then,
   * on an OVERWRITING route only, snapshot_path: the raw pathname must equal the reading's (`path`) byte for byte. An
   * escaped reserved character is not the character itself (`a%2Bb.ics` is not `a+b.ics`), so a respelled path can name,
   * on a server that keys resources by their raw path, a resource that was never read or backed up; an overwrite is what
   * could destroy one. A route that requires a reading without overwriting stays bound by the other keys alone (it may
   * address a sibling of the item read).
   * `own` is false on a redirect hop: the host is then judged by the route's host rules, the raw spelling is free, and
   * the hop must name the same resource: the item and owner as the checker decoded the hop's captures, and the
   * collection's fixed segments decoded (sameFixedSegments), else snapshot_collection.
   */
  function bindingKeyRefusal(m: RouteMatch, s: SnapshotState | null, own: boolean): 'snapshot_missing' | 'snapshot_item'
    | 'snapshot_owner' | 'snapshot_host' | 'snapshot_collection' | 'snapshot_path' | null {
    if (s === null || !isObj(s) || !isObj(s.recorded)) return 'snapshot_missing';
    const rec = s.recorded;
    if (m.item === null || rec.item !== m.item) return 'snapshot_item';
    if (m.owner === null || rec.owner !== m.owner) return 'snapshot_owner';
    if (!own) return sameFixedSegments(collectionOf(m), rec.collection) ? null : 'snapshot_collection';
    if (rec.host !== m.host.toLowerCase()) return 'snapshot_host';
    const collection = collectionOf(m);
    if (collection === null || rec.collection !== collection) return 'snapshot_collection';
    if (m.overwrites && rec.path !== m.pathname) return 'snapshot_path';
    return null;
  }

  /**
   * The If-Match rule of a conditional-match route (D4c-calendar, C§23.5), over the checked header value (the
   * checker already refused an absent, empty, untrimmed or, without the legacy option, non-ASCII one): a value that is `*`
   * once trimmed → if_match_wildcard; a snapshot recorded without an entity tag, or a value that does not name the
   * snapshot's version (sameEtagVersion, the old service's comparison: weak and strong forms of one opaque tag are the
   * same version, anything that is not a well-formed tag compares as an exact string) → snapshot_etag.
   */
  function entityTagRefusal(m: RouteMatch, rec: RecordedSnapshot): 'if_match_wildcard' | 'snapshot_etag' | null {
    const value: unknown = m.headers['if-match'];
    if (typeof value !== 'string') return 'snapshot_etag';
    if (value.trim() === '*') return 'if_match_wildcard';
    if (rec.etag === null || typeof rec.etag !== 'string' || !sameEtagVersion(value, rec.etag)) return 'snapshot_etag';
    return null;
  }

  /**
   * The collection of a match: its raw pathname up to the end of the route's owner capture, without a trailing slash
   * (`/123/calendars/a%40b/x.ics` → `/123/calendars/a%40b`), from the owner capture's fixed segment index (ownerSegmentOf);
   * null when the route has no owner capture that is one whole segment at a fixed index, or when that segment is not the
   * capture's text (the check is repeated on every match).
   */
  function collectionOf(m: RouteMatch): string | null {
    const o = mapGet(ownerSegments, m.route);
    if (o === undefined || o.segment === null) return null;
    const segs = m.pathname.split('/');
    const capture = m.captures[o.name];
    // S5a: a negative segment counts from the end (ownerSegmentOf); segment 0 is the empty text before the first '/'.
    const at = o.segment < 0 ? segs.length + o.segment : o.segment;
    if (at < 1 || at >= segs.length || capture === undefined || segs[at] !== capture.raw) return null;
    return segs.slice(0, at + 1).join('/');
  }

  /**
   * Whether the collection `hop` (collectionOf of a redirect hop's match) has the fixed path segments of the collection
   * `bound` (the snapshot's recorded collection, or the request's own): as many segments, and each one before the last
   * (the owner capture's, which the caller compares as the checker decoded it) equal raw or, percent-decoded, equal
   * decoded. A segment that differs raw and does not decode fails, closed (on the calendar routes these segments,
   * `/<digits>/calendars`, can hold no escape at all).
   */
  function sameFixedSegments(hop: string | null, bound: unknown): boolean {
    if (hop === null || typeof bound !== 'string') return false;
    const a = hop.split('/');
    const b = bound.split('/');
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length - 1; i++) {
      if (a[i] === b[i]) continue;
      const decoded = percentDecodeOrNull(a[i]!);
      if (decoded === null || decoded !== percentDecodeOrNull(b[i]!)) return false;
    }
    return true;
  }

  /**
   * Whether a redirect hop of a WRITE may be followed (the hook the DAV sender hands the egress). `next` (the target the
   * egress validated) is re-checked as the same route's request: its host against the route's host rules, its path and
   * query against the route's pattern and rules, with the same headers, body and forced values, and the legacy option of
   * this instance. Then it must name the same item, owner and collection: those of the recorded snapshot for a
   * snapshot-bound route (the backed-up mark included), the request's own for an unbound write (for one without an owner
   * capture: the same pathname). Item and owner are compared as the checker decoded the hop's captures (the legacy
   * option's injective decoding included), the collection by its fixed segments decoded (sameFixedSegments), never by
   * raw spelling, so `@` spelled `%40` is the same calendar. Hosts are never compared for equality, so another partition
   * of the service passes.
   */
  function hopAllowed(m: RouteMatch, forced: ForcedValues, next: unknown): boolean {
    const u: URL | null = typeof next === 'string' ? parseUrl(next) : null;
    if (u === null || u.protocol !== 'https:' || (u.port !== '' && u.port !== '443') || u.username !== '' || u.password !== '') return false;
    const prefix = `https://${u.hostname}`;
    const href = u.href;
    if (!href.startsWith(`${prefix}/`)) return false;
    const hop = checkRequest(checker, m.endpoint, {
      route: m.route, method: m.method, path: href.slice(prefix.length), host: u.hostname, headers: m.headers,
      ...(m.body !== null ? { body: m.body } : {}),
    }, forced, checkOptions);
    if (!hop.ok || hop.route !== m.route) return false;
    if (m.requiresSnapshot || m.overwrites) {
      const s = call.snapshot();
      if (bindingKeyRefusal(hop, s, false) !== null) return false;
      return !m.overwrites || (s as SnapshotState).backedUp === true;
    }
    const collection = collectionOf(m);
    if (collection === null) return hop.pathname === m.pathname && hop.item === m.item && hop.owner === m.owner;
    return hop.item === m.item && hop.owner === m.owner && sameFixedSegments(collectionOf(hop), collection);
  }

  /**
   * Records the snapshot a 2xx response on a `snapshot` route gave (D4c-calendar, C§23.5; SEC-108), when the
   * call state is a writer. Only the form every declaration uses records: the owner from the path, the entity tag from
   * the header (a JSON owner or tag records nothing, so a route bound to it is refused, fail closed), and a collection
   * collectionOf can name. The record: the route; the decoded item and owner; the request's OWN host in lower case and its
   * raw pathname (never a redirect's); the collection; the status; the ETag header in strong form, or null when the
   * response had none (a snapshot without a tag is still recorded); the route's parser output over the response bytes
   * (runParser; null without a parser); and, beside it, the body text exactly as the transport returned it. The writer
   * decides the backed-up mark (inherited only by the same reading; never set by recording).
   */
  function recordFrom(m: RouteMatch, status: number, headers: Readonly<Record<string, string>>, bytes: Uint8Array, text: string): void {
    if (recordSnapshot === null) return;
    const spec = m.snapshot;
    if (spec === null || spec.owner !== 'path' || spec.etag !== 'header' || m.item === null || m.owner === null) return;
    const collection = collectionOf(m);
    if (collection === null) return;
    const etagHeader: unknown = headers.etag;
    const parse: unknown = spec.parse;
    const parsed = typeof parse === 'string' ? runParser(inspectors, parse, bytes, nowFn) : null;
    recordSnapshot(freeze({
      route: m.route, item: m.item, owner: m.owner, host: m.host.toLowerCase(), collection, path: m.pathname, container: null,
      status, etag: strongEtagOrNull(typeof etagHeader === 'string' ? etagHeader : null), parsed,
    }), text);
  }

  type Sender = (timeoutMs: number) => Promise<HttpResponse>;

  function prepare(m: RouteMatch, forced: ForcedValues): Sender {
    const auth: EndpointAuth = m.auth;
    if (auth === 'basic') {
      const t = transports.basic;
      if (t === undefined) refuse(m.route, internal('route_refused'), 'transport_unavailable');
      if (!setHas(DAV_METHODS, m.method)) refuse(m.route, internal('route_refused'), 'transport_method');
      const headers: Record<string, string> = {};
      const names = keys(m.headers);
      if (names.some((n) => !mapHas(DAV_SPELLING, n))) refuse(m.route, internal('route_refused'), 'transport_header');
      for (const [lower, spelled] of DAV_HEADER_SPELLING) {
        const v = m.headers[lower];
        if (v !== undefined) headers[spelled] = v;
      }
      let body: string | undefined;
      if (m.body !== null) {
        try {
          // The captured decoder (review B-F3): a replaced TextDecoder must not make the wire carry another string than
          // the bytes the checker and the inspector saw.
          body = utf8Decode(m.body, { fatal: true, ignoreBOM: true });
        } catch {
          refuse(m.route, internal('route_refused'), 'transport_body');
        }
      }
      const service = t.service;
      const davFetch = t.davFetch;
      const write = m.class === 'write';
      return async (timeoutMs) => {
        // A write's redirect hops are re-checked one by one (hopAllowed); a read's are followed as before (no hook).
        let hopRefused = false;
        const onRedirect = write
          ? freeze((next: string): boolean => {
            let allowed = false;
            try {
              allowed = hopAllowed(m, forced, next);
            } catch {
              allowed = false;
            }
            if (!allowed) hopRefused = true;
            return allowed;
          })
          : undefined;
        let res: DavHttpResponse;
        try {
          res = await davFetch({
            service, method: m.method as DavHttpRequest['method'], url: m.url, headers,
            ...(body !== undefined ? { body } : {}), timeoutMs, maxResponseBytes: m.maxResponseBytes,
            ...(onRedirect !== undefined ? { onRedirect } : {}),
          });
        } catch (e) {
          if (hopRefused) refuse(m.route, new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' }), 'redirect_refused');
          // The transport's own BridgeError passes unchanged and unrecorded here; anything else becomes a network error
          // the handle raises and records, as on the bearer path. The thrown value itself is never handed on.
          if (e instanceof BridgeError) throw e;
          const wrapped = new BridgeError('upstream_unavailable', { reason: 'network' });
          recordRaised(wrapped);
          throw wrapped;
        }
        if (hopRefused) refuse(m.route, new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' }), 'redirect_refused');
        const finalUrl = acceptedFinalUrl(m, res.finalUrl);
        // A write that the transport answered from another URL than the one checked: that URL must pass the hop check too
        // (the hook already ran on every hop when the transport honours it; this is the second line).
        if (write && finalUrl !== parseUrl(m.url)?.href && !hopAllowed(m, forced, finalUrl)) {
          refuse(m.route, new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' }), 'redirect_refused');
        }
        // The text exactly as the transport returned it; NOT measured again (see the header, step 10).
        const text = typeof res.body === 'string' ? res.body : '';
        const bytes = utf8Encode(text);
        const resHeaders = responseHeaders(res.headers);
        if (m.snapshot !== null && res.status >= 200 && res.status <= 299) recordFrom(m, res.status, resHeaders, bytes, text);
        if (davLegacy) mapSet(skipAllowance, m.route, (mapGet(skipAllowance, m.route) ?? 0) + 1);
        if (davLegacy && service === 'carddav') cardResponses++;
        return freeze({ status: res.status, headers: resHeaders, body: bytes, finalUrl });
      };
    }
    if (auth === 'bearer') {
      const t = transports.bearer;
      if (t === undefined) refuse(m.route, internal('route_refused'), 'transport_unavailable');
      // S2, the bearer write rule: a GET carries no body and goes as before (exactly `{maxBytes, timeoutMs}`); a POST or
      // PATCH only on a write route with a body kind (the compiler admits no other), carrying the method, the checked body
      // and the body kind, which alone fixes the content type the egress sends. Every other method has no bearer transport.
      const get = m.method === 'GET';
      const write = (m.method === 'POST' || m.method === 'PATCH') && m.class === 'write' && m.bodyType !== null;
      if (!get && !write) refuse(m.route, internal('route_refused'), 'transport_method');
      if (keys(m.headers).length > 0) refuse(m.route, internal('route_refused'), 'transport_header');
      if (get && m.body !== null) refuse(m.route, internal('route_refused'), 'transport_body');
      if (write && (m.bodyType === 'empty') !== (m.body === null)) refuse(m.route, internal('route_refused'), 'transport_body');
      if (m.host !== t.host) refuse(m.route, internal('host_refused'), 'transport_host');
      const request = t.request;
      const options = (timeoutMs: number): BearerRequestOptions => (get
        ? { maxBytes: m.maxResponseBytes, timeoutMs }
        : {
          maxBytes: m.maxResponseBytes, timeoutMs, method: m.method as 'POST' | 'PATCH',
          body: m.body === null ? newBytes(0) : m.body, bodyType: m.bodyType as RouteBodyType,
        });
      return async (timeoutMs) => {
        let res: LinkedHttpResponse;
        try {
          res = await request(m.target, options(timeoutMs));
        } catch (e) {
          // The transport's own BridgeError passes unchanged and unrecorded here; anything else becomes a network error
          // the handle raises (and records). The thrown value itself is never handed on.
          if (e instanceof BridgeError) throw e;
          const wrapped = new BridgeError('upstream_unavailable', { reason: 'network' });
          recordRaised(wrapped);
          throw wrapped;
        }
        // Examined through internal slots only (a genuine Uint8Array, or an empty body as before for anything else).
        const n = byteLengthOf(res.bytes);
        const body = n === null ? newBytes(0) : res.bytes;
        if ((n ?? 0) > m.maxResponseBytes) refuse(m.route, new BridgeError('too_large'), 'response_too_large');
        // The vault's egress never follows a redirect, so the URL answered is the one sent.
        return freeze({ status: res.status, headers: responseHeaders(res.headers), body, finalUrl: m.url });
      };
    }
    // 'none' and 'custom' endpoints have no transport in this deploy (and a custom connector's secrets are attached by
    // the core alone; no handle reads one).
    return refuse(m.route, internal('route_refused'), 'transport_unavailable');
  }

  /** The final URL of a DAV exchange, if it is https on port 443 without userinfo and on a host of the endpoint. */
  function acceptedFinalUrl(m: RouteMatch, raw: unknown): string {
    const u: URL | null = typeof raw === 'string' ? parseUrl(raw) : null;
    if (u === null || u.protocol !== 'https:' || (u.port !== '' && u.port !== '443') || u.username !== '' || u.password !== ''
      || checkHost(checker, m.endpoint, u.hostname) !== null) {
      refuse(m.route, new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' }), 'final_url');
    }
    return u.href;
  }

  // ---- cache ----
  function storeKey(key: unknown): string {
    if (typeof key !== 'string' || !regExpTest(CACHE_KEY_RE, key)) throw internal('cache_refused');
    if (accountId === LEGACY_ACCOUNT && hasLegacyKeys(connectorId) && LEGACY_CACHE_KEYS[connectorId]!.includes(key)) return key;
    const namespaced = `${connectorId}:${key}`;
    // Review finding B-F6: a namespaced key must never spell a bare legacy key (the compiler already refuses the
    // connector ids `dav` and `mail`, routes.ts RESERVED_CONNECTOR_IDS; this is the second, independent guard).
    if (setHas(LEGACY_KEY_SET, namespaced)) throw internal('cache_refused');
    return namespaced;
  }
  const cacheHandle: CacheHandle = freeze({
    get: freeze(async (key: string): Promise<string | null> => {
      if (ended) throw closedError();
      const k = storeKey(key);
      try {
        const v = await cache.get(accountId, k);
        return typeof v === 'string' ? v : null;
      } catch (e) {
        if (isStateMethodMissing(e)) throw e;
        return null;
      }
    }),
    put: freeze(async (key: string, value: string, ttlSec: number): Promise<void> => {
      if (ended) throw closedError();
      const k = storeKey(key);
      if (typeof value !== 'string' || utf8Bytes(value) > MAX_CACHE_VALUE_BYTES) throw internal('cache_refused');
      if (typeof ttlSec !== 'number' || !isInteger(ttlSec) || ttlSec < 1 || ttlSec > MAX_CACHE_TTL_SEC) throw internal('cache_refused');
      try {
        await cache.put(accountId, k, value, ttlSec);
      } catch (e) {
        if (isStateMethodMissing(e)) throw e;
      }
    }),
    delete: freeze(async (key: string): Promise<void> => {
      if (ended) throw closedError();
      const k = storeKey(key);
      try {
        await cache.delete(accountId, k);
      } catch (e) {
        if (isStateMethodMissing(e)) throw e;
      }
    }),
  });

  // ---- log ----
  let logged = 0;
  function safeFields(f: unknown): { route?: string; status?: number; count?: number; durMs?: number; reason?: string } | null {
    if (f === undefined) return {};
    if (!isObj(f)) return null;
    const proto = protoOf(f) as unknown;
    if ((proto !== objectPrototype && proto !== null) || ownSymbols(f).length > 0) return null;
    const out: { route?: string; status?: number; count?: number; durMs?: number; reason?: string } = {};
    for (const name of ownNames(f)) {
      const d = ownDescriptor(f, name);
      if (d === undefined || !hasOwn(d, 'value')) return null;   // a getter is never run
      const v: unknown = d.value;
      if (v === undefined) continue;
      if (name === 'route') {
        if (typeof v !== 'string' || !setHas(declaredRoutes, v)) return null;
        out.route = v;
      } else if (name === 'reason') {
        if (typeof v !== 'string' || !setHas(LOG_REASONS, v)) return null;
        out.reason = v;
      } else if (name === 'status' || name === 'count' || name === 'ms') {
        const [lo, hi] = LOG_NUMBER_BOUNDS[name];
        // The captured integer test (review B-F3): a replaced Number.isInteger must not let a fraction reach a log line.
        if (typeof v !== 'number' || !isInteger(v) || v < lo || v > hi) return null;
        if (name === 'ms') out.durMs = v;
        else out[name] = v;
      } else {
        return null;
      }
    }
    return out;
  }
  /**
   * The fields of a `status` event (C§21 A-M14): EXACTLY two own data properties, `route` (a route of THIS declaration)
   * and `status` (an integer 100..599), on a plain object without symbols; anything else (a missing or extra key, even
   * one whose value is undefined, an accessor, another declaration's route) answers null and the event is dropped. The
   * line's `upstream` is the NAME of the declared endpoint the route belongs to, never a value the connector supplied.
   */
  function statusFields(f: unknown): { upstream: string; status: number } | null {
    if (!isObj(f)) return null;
    const proto = protoOf(f) as unknown;
    if ((proto !== objectPrototype && proto !== null) || ownSymbols(f).length > 0) return null;
    const names = ownNames(f);
    if (names.length !== 2 || !((names[0] === 'route' && names[1] === 'status') || (names[0] === 'status' && names[1] === 'route'))) return null;
    const r = ownDescriptor(f, 'route');
    const s = ownDescriptor(f, 'status');
    if (r === undefined || s === undefined || !hasOwn(r, 'value') || !hasOwn(s, 'value')) return null;   // a getter is never run
    const route: unknown = r.value;
    const status: unknown = s.value;
    if (typeof route !== 'string' || !setHas(declaredRoutes, route)) return null;
    const upstream = mapGet(routeEndpoint, route);
    if (upstream === undefined) return null;
    const [lo, hi] = LOG_NUMBER_BOUNDS.status;
    if (typeof status !== 'number' || !isInteger(status) || status < lo || status > hi) return null;
    return { upstream, status };
  }
  /**
   * The fields of a `skip_malformed` event under davLegacy (amendment A-C3, C§23.2): EXACTLY two own data properties, `route` (a
   * declared route of a basic endpoint) and `count` (an integer 1 to 1,000,000), on a plain object without symbols; else
   * null and the event is dropped (never rendered the generic way).
   */
  function skipFields(f: unknown): { route: string; count: number } | null {
    if (!isObj(f)) return null;
    const proto = protoOf(f) as unknown;
    if ((proto !== objectPrototype && proto !== null) || ownSymbols(f).length > 0) return null;
    const names = ownNames(f);
    if (names.length !== 2 || !((names[0] === 'route' && names[1] === 'count') || (names[0] === 'count' && names[1] === 'route'))) return null;
    const r = ownDescriptor(f, 'route');
    const c = ownDescriptor(f, 'count');
    if (r === undefined || c === undefined || !hasOwn(r, 'value') || !hasOwn(c, 'value')) return null;   // a getter is never run
    const route: unknown = r.value;
    const count: unknown = c.value;
    if (typeof route !== 'string' || !setHas(basicRoutes, route)) return null;
    if (typeof count !== 'number' || !isInteger(count) || count < 1 || count > LOG_NUMBER_BOUNDS.count[1]) return null;
    return { route, count };
  }
  /** True when `f` names, as an own data property `route`, a declared route of a basic endpoint: the events the DAV
   *  rendering applies to under davLegacy (every other event keeps its rendering). A getter is never run. */
  function namesBasicRoute(f: unknown): boolean {
    if (!isObj(f)) return false;
    const d = ownDescriptor(f, 'route');
    return d !== undefined && hasOwn(d, 'value') && typeof d.value === 'string' && setHas(basicRoutes, d.value);
  }
  /** Today's DAV client line for skipped multistatus entries (multistatus.ts), at most once per response this instance
   *  returned on the event's route, outside MAX_LOG_EVENTS: warn, `upstream`, then reason and count, nothing else. */
  function davSkipLine(f: unknown): void {
    const sf = skipFields(f);
    if (sf === null) return;
    const left = mapGet(skipAllowance, sf.route) ?? 0;
    if (left < 1) return;
    mapSet(skipAllowance, sf.route, left - 1);
    log.warn('upstream', { reason: 'href_skipped', count: sf.count });
  }
  /** The count of a `card_href_skipped` event under davLegacy: EXACTLY one own data property `count` (an integer 1 to
   *  1,000,000) on a plain object without symbols; else null and the event is dropped. A getter is never run. */
  function cardSkipCount(f: unknown): number | null {
    if (!isObj(f)) return null;
    const proto = protoOf(f) as unknown;
    if ((proto !== objectPrototype && proto !== null) || ownSymbols(f).length > 0) return null;
    const names = ownNames(f);
    if (names.length !== 1 || names[0] !== 'count') return null;
    const c = ownDescriptor(f, 'count');
    if (c === undefined || !hasOwn(c, 'value')) return null;
    const count: unknown = c.value;
    if (typeof count !== 'number' || !isInteger(count) || count < 1 || count > LOG_NUMBER_BOUNDS.count[1]) return null;
    return count;
  }
  /** No fields: absent, or a plain object without own properties or symbols. */
  function noFields(f: unknown): boolean {
    if (f === undefined) return true;
    if (!isObj(f)) return false;
    const proto = protoOf(f) as unknown;
    return (proto === objectPrototype || proto === null) && ownSymbols(f).length === 0 && ownNames(f).length === 0;
  }
  /** Today's CardDAV lines (the old src/contacts/carddav.ts list() and etagAfterWrite()), each at most once per response
   *  this instance returned through a `carddav` transport, outside MAX_LOG_EVENTS: warn, `upstream`, then upstream,
   *  reason (and count), nothing else. */
  function davCardLine(code: 'card_href_skipped' | 'etag_lookup_failed', f: unknown): void {
    if (code === 'card_href_skipped') {
      const count = cardSkipCount(f);
      if (count === null || cardSkipLines >= cardResponses) return;
      cardSkipLines++;
      log.warn('upstream', { upstream: 'carddav', reason: 'card_href_skipped', count });
      return;
    }
    if (!noFields(f) || etagLookupLines >= cardResponses) return;
    etagLookupLines++;
    log.warn('upstream', { upstream: 'carddav', reason: 'etag_lookup_failed' });
  }
  const logHandle: ConnectorLog = freeze({
    event: freeze((code: ConnectorLogCode, f?: unknown): void => {
      try {
        if (davLegacy && code === 'skip_malformed' && namesBasicRoute(f)) {
          if (!ended) davSkipLine(f);
          return;
        }
        if (davLegacy && (code === 'card_href_skipped' || code === 'etag_lookup_failed')) {
          if (!ended) davCardLine(code, f);
          return;
        }
        if (ended || logged >= MAX_LOG_EVENTS || typeof code !== 'string' || !setHas(LOG_CODES, code)) return;
        if (code === 'status') {
          // Rendered as the token vault's own line after a non-2xx final status (oauth/access.ts `get`): warn, `upstream`,
          // then cid, upstream, reason 'status', status, and nothing else (no connector, route or code field).
          const sf = statusFields(f);
          if (sf === null) return;
          logged++;
          log.warn('upstream', { cid, upstream: sf.upstream as NonNullable<Parameters<Logger['warn']>[1]>['upstream'], reason: 'status', status: sf.status });
          return;
        }
        const fields = safeFields(f);
        if (fields === null) return;
        logged++;
        log.info('upstream', { cid, connector: connectorId, code, ...fields });
      } catch {
        // dropped silently (C§4)
      }
    }),
  });

  // ---- imap ----
  let imapHandle: ImapHandle | undefined;
  const opener = input.imap;
  if (decl.egress.imap !== undefined && typeof opener === 'function') {
    const impl = async (kind: unknown, fn: unknown): Promise<unknown> => {
      if (ended) throw closedError();
      if (kind !== 'read' && kind !== 'write') throw internal('read_session');
      if (typeof fn !== 'function') throw new BridgeError('internal');
      if (kind === 'write') {
        if (!writable) throw new BridgeError('disabled', { reason: 'read_only' });
        if (!writeCall) throw internal('read_session');
      }
      const life = { open: true };
      try {
        return await opener(kind, async (s) => {
          if (ended) throw closedError();
          return (fn as (f: ImapReadSession | ImapWriteSession) => Promise<unknown>)(imapFacade(s, kind, life));
        });
      } finally {
        life.open = false;
      }
    };
    imapHandle = freeze(impl) as unknown as ImapHandle;
  }

  /**
   * A fresh frozen facade over the session handle: typed methods only, refused once `fn` returned or the instance ended.
   * Every argument is COPIED before the session sees it (see "IMAP argument copies" above): a getter is never run, a
   * wrong type is refused with internal before the session is called, and a mutation after the call started changes
   * nothing. The folder helpers are read members (on both facades), delegating to the session's own closures; the view
   * they answer is the session's deep-frozen one.
   */
  function imapFacade(s: ImapReadSession | ImapWriteSession, kind: ImapSessionKind, life: { open: boolean }): ImapReadSession | ImapWriteSession {
    const live = (): void => {
      if (!life.open || ended) throw closedError();
    };
    const wrap = <A extends unknown[], R>(f: (...args: A) => R) => freeze((...args: A): R => {
      live();
      return f(...args);
    });
    const read = {
      capability: wrap(() => s.capability()),
      hasCapability: wrap((name: string) => s.hasCapability(argString(name))),
      status: wrap((mailbox: string) => s.status(argString(mailbox))),
      examine: wrap((mailbox: string, o?: { expectUidValidity?: number }) => s.examine(argString(mailbox), argRecord(o, EXPECT_UID_VALIDITY))),
      search: wrap((c: ImapSearchCriteria, limit: number) => s.search(argCriteria(c), argNumber(limit))),
      fetchSummaries: wrap((uids: readonly number[], o?: { snippetBytes?: number }) => s.fetchSummaries(argUids(uids), argRecord(o, SNIPPET_BYTES))),
      fetchSize: wrap((uid: number) => s.fetchSize(argNumber(uid))),
      fetchBody: wrap((uid: number, o?: { partialBytes?: number }) => s.fetchBody(argNumber(uid), argRecord(o, PARTIAL_BYTES))),
      folders: wrap((o?: { fresh?: boolean }) => s.folders(argRecord(o, FRESH))),
      resolveFolder: wrap((input: string, field: string) => s.resolveFolder(argString(input), argString(field))),
      roleFolder: wrap((role: ImapFolderRole) => s.roleFolder(typeof role === 'string' && setHas(ROLE_SET, role) ? role : refuseArg())),
      forgetFolders: wrap(() => s.forgetFolders()),
    };
    withGetter(read, 'usable', () => life.open && !ended && s.usable);
    if (kind === 'read') return freeze(read) as unknown as ImapReadSession;
    const w = s as ImapWriteSession;
    return freeze(defineProperties({}, {
      ...ownDescriptors(read),
      select: { value: wrap((mailbox: string, o?: { expectUidValidity?: number }) => w.select(argString(mailbox), argRecord(o, EXPECT_UID_VALIDITY))), enumerable: true },
      storeFlags: { value: wrap((uids: readonly number[], op: '+' | '-', flags: readonly ImapStoreFlag[]) =>
        w.storeFlags(argUids(uids), op === '+' || op === '-' ? op : refuseArg(), argFlags<ImapStoreFlag>(flags, STORE_FLAG_SET))), enumerable: true },
      move: { value: wrap((uids: readonly number[], dest: string) => w.move(argUids(uids), argString(dest))), enumerable: true },
      // The message bytes reach core code only as a genuine copy (routes.ts copyBytes, as request bodies do).
      append: { value: wrap((mailbox: string, message: Uint8Array, flags: readonly ImapAppendFlag[]) =>
        w.append(argString(mailbox), copyBytes(message) ?? refuseBytes(), argFlags<ImapAppendFlag>(flags, APPEND_FLAG_SET))), enumerable: true },
    })) as ImapWriteSession;
  }

  // ---- the rest ----
  const counter = input.budget;
  const budget = freeze({
    expansionIterations: freeze(withGetter({
      take: freeze((n: number): boolean => !ended && typeof n === 'number' && isInteger(n) && n >= 0 && counter.take(n)),
    }, 'remaining', () => (ended ? 0 : counter.remaining))),
  });
  const account: AccountDescriptor = freeze({
    id: accountId,
    address: typeof a.address === 'string' ? a.address : null,
    selfAddresses: freeze(isArray(a.selfAddresses) ? a.selfAddresses.filter((x): x is string => typeof x === 'string') : []),
    timeZone: typeof a.timeZone === 'string' ? a.timeZone : 'UTC',
  });
  const settings = frozenCopy(input.settings) as Readonly<S>;
  const now = freeze((): number => {
    if (ended) throw closedError();
    return nowFn();
  });

  const handles: ConnectorHandles<S> = freeze({
    account,
    settings,
    mode: freeze({ read: true, write: writable && writeCall }),
    http: freeze(http),
    ...(imapHandle !== undefined ? { imap: imapHandle } : {}),
    cache: cacheHandle,
    log: logHandle,
    now,
    deadlineAt: input.deadlineAt,
    signal: ac.signal,
    budget,
  });

  function end(): void {
    if (ended) return;
    ended = true;
    input.signal.removeEventListener('abort', onAbort);
    for (const w of waiters.splice(0)) w.reject(closedError());
    ac.abort();
  }

  return freeze({ handles, end: freeze(() => end()) });
}
