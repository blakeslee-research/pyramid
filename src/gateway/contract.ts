// Gateway contract types (GATEWAY-CONTRACTS C§1 primitives; the C§4 IMAP session, account descriptor and cache types
// from P4b; and, from P4c D4c-0, the connector declaration, route specs, the rest of C§4, C§5 and the outbound-decision
// and recorded-snapshot types of C§2.2, in the section at the end of this file). Types only: this module has no runtime
// code and imports nothing, so core, categories and connectors can all depend on it.
//
// Amendments to C§4 made in P4b (GATEWAY-P4b plan §4(c), §9 item 6; to be folded into the design documents):
//  1. `ImapReadSession.usable`: true while the connection can still carry a command (today's `ImapClient.usable`).
//  2. `ImapReadSession.hasCapability(name)`: a synchronous check against the capabilities cached at login
//     (today's `ImapClient.hasCapability`); `capability()` stays and never sends a command.
//  3. `ImapMoveResult.newUids` is plain data, `[source uid, destination uid]` pairs, never a Map, so a result can cross a
//     later RPC boundary. The P4b handle converts today's `ImapClient.move` Map inside the handle.
// The P4b session handle also differed from C§4 in what it left to the session helpers: `folders`/`resolveFolder`
// stayed on today's session object (src/mail/session.ts). D4c-mail-1 (plan §2.2) adds them to `ImapReadSession` with
// exactly the signatures the session module provides (`folders`, `resolveFolder`, `roleFolder`, `forgetFolders`).

// ---------------------------------------------------------------------------------------------------------------------
// C§1 Conventions and shared primitives

export type Json = null | boolean | number | string | readonly Json[] | { readonly [k: string]: Json };
/** /^[a-z][a-z0-9-]{1,30}$/ (no '.', so global ids parse). */
export type AccountId = string;
/** /^[a-z][a-z0-9-]{0,23}$/, declared in config. */
export type Tag = string;
export type OpClass = 'read' | 'write' | 'send';
export type Targeting = 'fanout' | 'byId' | 'account';
export type LocalId = string & { readonly __local: unique symbol };
/** 'YYYY-MM-DDTHH:MM:SSZ' (timed, UTC) | 'YYYY-MM-DD' (all-day). */
export type RecurrenceId = string;
/** Shared per call. */
export interface Counter { take(n: number): boolean; readonly remaining: number }
export interface SourceLabel { readonly account: AccountId; readonly tags: readonly Tag[] }
/** Every agent-visible item; set by the core only (SEC-88). */
export type Sourced<T> = T & SourceLabel;

// ---------------------------------------------------------------------------------------------------------------------
// C§4 The account descriptor a connector receives (no label and no tags: a connector needs neither)

export interface AccountDescriptor {
  readonly id: AccountId;
  readonly address: string | null;
  readonly selfAddresses: readonly string[];
  readonly timeZone: string;
}

// ---------------------------------------------------------------------------------------------------------------------
// C§4 IMAP: the core runs circuit, login quota, lease, TLS and login (D§6.4); a connector only sees a session handle.

export type ImapSessionKind = 'read' | 'write';
export type ImapStoreFlag = '\\Seen' | '\\Flagged';
export type ImapAppendFlag = '\\Seen' | '\\Draft';

export interface ImapHandle {
  <T>(kind: 'read', fn: (s: ImapReadSession) => Promise<T>): Promise<T>;
  <T>(kind: 'write', fn: (s: ImapWriteSession) => Promise<T>): Promise<T>;
}
export type ImapSessionHandle = ImapReadSession | ImapWriteSession;

/** A read session: no command that changes the mailbox can be named (and the client refuses one, SEC-100). */
export interface ImapReadSession {
  /** Uppercase atoms, as cached after login; never sends a command. */
  capability(): Promise<readonly string[]>;
  /** Amendment 2: synchronous, against the capabilities cached after login. */
  hasCapability(name: string): boolean;
  /** Amendment 1: whether the connection can still carry a command. */
  readonly usable: boolean;
  status(mailbox: string): Promise<ImapMailboxStatus>;
  /** A mismatching UIDVALIDITY → stale_id. */
  examine(mailbox: string, o?: { expectUidValidity?: number }): Promise<ImapSelected>;
  /** In the examined (or selected) mailbox; newest first. */
  search(c: ImapSearchCriteria, limit: number): Promise<ImapSearchResult>;
  fetchSummaries(uids: readonly number[], o?: { snippetBytes?: number }): Promise<readonly ImapSummary[]>;
  fetchSize(uid: number): Promise<number | null>;
  /** null: the message no longer exists. */
  fetchBody(uid: number, o?: { partialBytes?: number }): Promise<Uint8Array | null>;
  // D4c-mail-1 (plan §2.2): the session's folder helpers, the same closures the session module builds, so the view memo
  // stays in the session (one folder-cache read per session). The view returned is deep-frozen.
  /** The folder list: the DO cache when present, else LIST (which refreshes the cache). `fresh` forces a LIST. */
  folders(o?: { fresh?: boolean }): Promise<ImapFolderView>;
  /** A user-supplied folder: a role keyword (case-insensitive) or an exact, selectable LIST name → the mailbox name.
   *  Unknown → not_found{field}; an unresolved role → unsupported{reason:'folder_role_missing'}. A miss against cached
   *  entries re-lists once before failing. */
  resolveFolder(input: string, field: string): Promise<string>;
  /** The mailbox holding `role`; unresolved → unsupported{reason:'folder_role_missing'} (after one fresh LIST). */
  roleFolder(role: ImapFolderRole): Promise<string>;
  /** Drops the cached folder list (a cached mailbox turned out not to exist). Never throws. */
  forgetFolders(): Promise<void>;
}

/** The roles the session resolves (today's MailboxRole, src/core/config.ts). */
export type ImapFolderRole = 'inbox' | 'sent' | 'drafts' | 'trash' | 'junk' | 'archive';
/** The session's folder view (today's FolderView, src/gateway/sessions/imap.ts), deep-frozen. */
export interface ImapFolderView {
  readonly entries: readonly ImapFolder[];
  /** Overrides, SPECIAL-USE, then names; null = no folder holds the role. */
  readonly roles: Readonly<Record<ImapFolderRole, string | null>>;
  /** True when the entries came from the DO cache rather than a LIST on this connection. */
  readonly fromCache: boolean;
}

export interface ImapWriteSession extends ImapReadSession {
  select(mailbox: string, o?: { expectUidValidity?: number }): Promise<ImapSelected>;
  storeFlags(uids: readonly number[], op: '+' | '-', flags: readonly ImapStoreFlag[]): Promise<void>;
  /** MOVE, else the UIDPLUS COPY fallback (UID EXPUNGE of exactly the copied UIDs, SEC-21). */
  move(uids: readonly number[], dest: string): Promise<ImapMoveResult>;
  append(mailbox: string, message: Uint8Array, flags: readonly ImapAppendFlag[]): Promise<ImapAppended | null>;
}

export interface ImapFolder { readonly name: string; readonly delimiter: string | null; readonly flags: readonly string[] }
export interface ImapSelected {
  readonly name: string; readonly mode: 'examine' | 'select'; readonly uidValidity: number; readonly exists: number | null;
}
export interface ImapMailboxStatus { readonly messages: number | null; readonly unseen: number | null; readonly uidValidity: number | null }
/** Today's SearchCriteria (src/protocols/imap/commands.ts). */
export interface ImapSearchCriteria {
  /** YYYY-MM-DD, SINCE inclusive, BEFORE exclusive. */
  readonly since?: string; readonly before?: string;
  readonly from?: string; readonly to?: string; readonly subject?: string; readonly text?: string;
  readonly unseen?: boolean; readonly flagged?: boolean; readonly uidBelow?: number;
}
/** Newest first. */
export interface ImapSearchResult { readonly uids: readonly number[]; readonly more: boolean; readonly total: number }
export interface ImapSummary {
  readonly uid: number; readonly flags: readonly string[] | null; readonly size: number | null;
  /** The raw INTERNALDATE string as received (the connector converts it with internalDateToIso), or null. */
  readonly internalDate: string | null;
  /** FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE fields. */
  readonly header: Uint8Array | null;
  readonly snippet: Uint8Array | null;
}
/** Amendment 3: today's MoveResult with the Map made plain data. */
export interface ImapMoveResult {
  readonly method: 'move' | 'copy'; readonly uidValidity: number | null;
  /** [source uid, destination uid]. */
  readonly newUids: readonly (readonly [number, number])[];
}
export interface ImapAppended { readonly uidValidity: number; readonly uid: number }

// ---------------------------------------------------------------------------------------------------------------------
// C§4 The per-account DO cache (namespaced through storageKeyFor; the `icloud` account keeps today's bare keys)

/**
 * P4c amendment (plan §5(j)): values are STRINGS, stored exactly as given. The `icloud` account maps `dav:caldav`,
 * `dav:carddav` and `mail:folders` to today's keys, whose stored values are raw strings; JSON-wrapping them would change
 * what is stored and break a one-step rollback's reads. A connector that caches structured data serializes it itself.
 */
export interface CacheHandle {
  /** key /^[a-z0-9:_-]{1,64}$/. */
  get(key: string): Promise<string | null>;
  /** ≤ 64 KiB (UTF-8 bytes), ttl 1..86 400. */
  put(key: string, value: string, ttlSec: number): Promise<void>;
  delete(key: string): Promise<void>;
}

// =====================================================================================================================
// P4c D4c-0 (GATEWAY-P4c plan §7 W1): the connector DECLARATION (C§3 minus `capabilities` and `create`, which arrive with
// the first category deploy), the rest of C§4, C§5, and the C§2.2 outbound-decision and recorded-snapshot types. Nothing
// on the live path uses these yet. Amendments to the contracts document applied here (plan §5, §9 item 1):
//  A1. `CacheHandle` values are strings (above).
//  A2. `HttpRequest.path` carries the path AND an optional already-encoded query (`/a/b?x=1&y=2`); there is no separate
//      `query` record. Graph paths must reach the egress byte-identical (the equivalence recording pins them); the
//      route checker parses the keys only to validate them, and the core appends forced keys afterwards.
//  A3. `HttpResponse.finalUrl`: the URL of the response returned, after any redirects (DAV discovery needs it).
//  A4. Type-level tightenings the C§3 rules imply: a route path source starts with '/'; header names are lowercase; a
//      route with `snapshot` declares `item` (and `owner` when the snapshot's owner is 'path'), and is a read GET; a
//      route with `requiresSnapshot` declares `item` and `owner`; `overwrites` requires `requiresSnapshot`; an endpoint's
//      auth mode agrees with the manifest's auth kind; `secretHeaders` only on a `custom` endpoint; a host is exactly
//      one of fixed / pattern / setting. `ConnectorDeclProblems` adds the literal-level checks (forbidden headers and
//      query keys, item/owner naming capture groups of the path, send recipes only on mail connectors).
//  A5. `settings` is typed structurally (`SettingsSchema<S>`, which every zod schema satisfies), because this module
//      imports nothing, not even zod's types.

/** The categories a connector can declare (C§2.4 `CATEGORIES` keys; `config/connectors.ts` CATEGORY_IDS). */
export type CategoryName = 'mail' | 'calendar' | 'contacts';

// ---------------------------------------------------------------------------------------------------------------------
// C§3 Auth

/** One vocabulary for manifests, config and the owner page (C§10). */
export type AuthKind = 'password' | 'oauth2' | 'custom';
export type PasswordProtocol = 'imap' | 'smtp' | 'http-basic';
export type OAuthProvider = 'microsoft' | 'google';
export interface OAuthScopes {
  readonly read: readonly string[]; readonly write: readonly string[]; readonly send?: readonly string[];
}
export interface PasswordAuthDecl { readonly kind: 'password'; readonly protocols: readonly PasswordProtocol[] }
export interface OAuth2AuthDecl { readonly kind: 'oauth2'; readonly provider: OAuthProvider; readonly scopes: OAuthScopes }
/** Declared secret slots, each /^[a-z][a-z0-9-]{1,30}$/. No registered connector uses this kind (SEC-78 test). */
export interface CustomAuthDecl { readonly kind: 'custom'; readonly slots: readonly string[] }
export type AuthDecl = PasswordAuthDecl | OAuth2AuthDecl | CustomAuthDecl;
/** The core send recipes; closed (D§6.6). */
export type SendRecipe = 'smtp' | 'graph-sendmail' | 'gmail-send';

// ---------------------------------------------------------------------------------------------------------------------
// C§3 Egress

/** Exactly one of: a fixed hostname; a pattern (`labels` regex source for ONE label, under a literal `suffix` of at
 *  least two labels, e.g. labels 'p[0-9]{1,3}-caldav', suffix 'icloud.com'); a settings key holding a hostname.
 *  A `setting` value is EITHER a bare hostname (a lowercase DNS name of at least two labels) OR an `https://` URL
 *  (at most 2048 printable ASCII characters; no userinfo, port, query or fragment; a path is ignored), from which the host
 *  is taken after the config model's owner-URL rule (`checkOwnerUrl`); either way the host passes the owner-host rule
 *  (SEC-77). Anything else fails to bind with a closed code and the value is never echoed. The extra-hosts setting
 *  (`extraHostsSetting`) holds bare hostnames only, as the config model's `hostList` does: a URL entry is refused. */
export type HostDecl =
  | { readonly fixed: string; readonly labels?: undefined; readonly suffix?: undefined; readonly setting?: undefined }
  | { readonly labels: string; readonly suffix: string; readonly fixed?: undefined; readonly setting?: undefined }
  | { readonly setting: string; readonly fixed?: undefined; readonly labels?: undefined; readonly suffix?: undefined };

/** How the core authenticates requests to an endpoint. */
export type EndpointAuth = 'bearer' | 'basic' | 'none' | 'custom';
/** The endpoint auth modes a manifest of auth kind K may declare (bearer needs oauth2, basic needs password, custom
 *  needs custom; `basic` additionally needs the `http-basic` protocol, checked when the manifest is compiled). */
export type EndpointAuthFor<K extends AuthKind> =
  K extends 'password' ? 'basic' | 'none' : K extends 'oauth2' ? 'bearer' | 'none' : K extends 'custom' ? 'custom' | 'none' : never;

/** A request header name: lowercase. */
export type HeaderName = Lowercase<string>;
/** Never caller-settable, and never a `secretHeaders` entry. */
export type ForbiddenHeaderName = 'authorization' | 'cookie' | 'host';
/** Never in `query.allowed`: the core adds them from the gate decision. */
export type ForbiddenQueryKey = 'sendUpdates' | 'sendNotifications';

interface HttpEndpointBase {
  /** Unique within the manifest. */
  readonly name: string;
  /** The entry host. */
  readonly host: HostDecl;
  /** Hosts a request may select (DAV partitions). */
  readonly alsoHosts?: readonly HostDecl[];
  /** Settings key: exact extra hosts for DAV hrefs and redirects. */
  readonly extraHostsSetting?: string;
  readonly routes: readonly RouteSpec[];
}
/** An HTTP endpoint whose auth mode is one of A (distributes over A). */
export type HttpEndpoint<A extends EndpointAuth = EndpointAuth> = A extends 'custom'
  ? HttpEndpointBase & {
    readonly auth: 'custom';
    /** Headers that may carry a value read through h.secret(); never authorization, cookie or host. */
    readonly secretHeaders?: readonly HeaderName[];
  }
  : HttpEndpointBase & { readonly auth: A; readonly secretHeaders?: undefined };

export interface ImapEgressDecl {
  /** Always port 993, implicit TLS. */
  readonly host: HostDecl;
}
export interface SmtpEgressDecl {
  readonly host: HostDecl;
  /** 465 implicit TLS, or 587 with mandatory STARTTLS. */
  readonly ports: readonly (465 | 587)[];
  /** Settings key choosing one of `ports`. */
  readonly portSetting?: string;
}
export interface EgressDecl<A extends EndpointAuth = EndpointAuth> {
  readonly http?: readonly HttpEndpoint<A>[];
  readonly imap?: ImapEgressDecl;
  readonly smtp?: SmtpEgressDecl;
}

/** Ceilings; settings may only lower them. */
export interface LimitsDecl {
  /**
   * Requests in flight per binding: the handles' slot ceiling (a request past it waits, first in first out). Amended
   * from 1 to 4 to 1 to 8, so that the two linked work-mail declarations can state exactly the fan-out of the
   * code they replace (graph-mail 7: the folder listing's first request and its six well-known folder reads, all started
   * at once; gmail-mail 5: Gmail's fan-out width). Under a ceiling of 4 their queued requests reached the token vault
   * later than today's did, which could start a second token refresh, rotate and write a refresh token and send requests
   * after a call had already failed; at today's fan-out nothing queues. Every other declaration keeps its value.
   */
  readonly concurrency: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
  /** IMAP lease ceiling (3 for iCloud and generic IMAP); settings.maxConnections may lower it. */
  readonly imapLeases?: 1 | 2 | 3;
  /** ≤ 20 (LIMITS.imapLoginsPerMinute). */
  readonly loginsPerMinute?: number;
  /** Per request, ≤ 30 000. */
  readonly requestMs: number;
  /** Default response cap for routes, ≤ 8 MiB. */
  readonly maxResponseBytes: number;
  /**
   * Most HTTP requests one connector instance (one tool call) may have ACCEPTED for sending, an integer 1 to 1 000
   * (compile problem limits_invalid otherwise). The handle counts a request when it has passed every check (route,
   * secret header, mode, inspector, snapshot binding, transport preparation), before it waits for a slot and before the
   * transport is called; a request the checker or another check refuses is not counted. The first request past the
   * ceiling is refused before the transport (so before any token is read) with internal{route_refused}, handle rule
   * `requests_capped`. Absent: no ceiling (only `concurrency` and the call's deadline bound the requests). Amendment of the
   * D4c-mail-3 build: the two linked work-mail declarations set it to the exact maximum the code they replace could send
   * in one tool call (graph-mail 66, gmail-mail 52), so a connector that loops can no longer drive one call into hundreds
   * of token refreshes and requests. Optional for now; the calendar and contacts steps must set it when their connectors
   * arrive.
   */
  readonly requestsPerCall?: number;
}

// ---------------------------------------------------------------------------------------------------------------------
// C§3 Routes

export type HttpMethod = 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE' | 'PROPFIND' | 'REPORT';
/** `write` routes exist only while the binding is writable under policy. */
export type RouteClass = 'read' | 'write';
/** A regex source matched against the percent-encoded path, compiled as ^(?:…)$ (SEC-98). Amendment A4: it starts with
 *  a literal '/', so it cannot begin with a wildcard. */
export type RoutePathSource = `/${string}`;
/** Closed; filled by the core from the recorded outbound decision. */
export type ForcedQuery = 'calendar.sendUpdates';
export interface QuerySpec {
  /** Keys the connector may send. Never a forced key, `sendUpdates` or `sendNotifications`. */
  readonly allowed: readonly string[];
  readonly forced?: Readonly<Record<string, ForcedQuery>>;
}
export interface SnapshotSpec {
  /** Where the owner key comes from: 'path' = the route's `owner` capture (decoded); {json} = a JSON pointer into the
   *  recorded body (Graph: '/calendar/id' of the expanded calendar). */
  readonly owner: 'path' | { readonly json: string };
  /** Where the concurrency token is: the ETag header or a JSON pointer. */
  readonly etag: 'header' | { readonly json: string };
  /** Inspector id whose parser reads the body; without it the recorded `parsed` is null. */
  readonly parse?: string;
}

interface RouteSpecBase {
  /** Unique within the manifest. */
  readonly name: string;
  /** Destructive methods carry their protection in the declaration; the route compiler refuses (closed codes, D4c-0
   *  review B-F1) any other shape: DELETE and PATCH need `conditional: 'match'`, `requiresSnapshot: true` and
   *  `overwrites: true`; PUT needs `conditional` ('create' with neither `requiresSnapshot` nor `overwrites`, or 'match'
   *  with both). A missing field is conditional_missing / requires_snapshot_missing / overwrites_missing; a contradictory
   *  one is conditional_binding. */
  readonly method: HttpMethod;
  readonly path: RoutePathSource;
  /** PUT, PATCH, DELETE and POST routes are always 'write' (route_class_mismatch otherwise); PROPFIND, REPORT and GET
   *  may be either. */
  readonly class: RouteClass;
  /** Query keys. A key equal to a core key (`sendUpdates`, `sendNotifications`) after lowercasing and removing `_` and
   *  `-` IS that core key, at compile time (query_key_forbidden) and at request time (query_core_key). */
  readonly query?: QuerySpec;
  /** Caller-settable request header names. */
  readonly headers?: readonly HeaderName[];
  /** A request body is a well-formed string or a GENUINE Uint8Array (its prototype exactly Uint8Array.prototype: no
   *  subclass, Proxy or other view; anything else is body_malformed). The core copies a byte body once without running
   *  any of its code, and that copy is what is measured against this limit, inspected and sent (D4c-0 review B-F2). */
  readonly maxBodyBytes?: number;
  /** Lowers the manifest's limits.maxResponseBytes for this route. */
  readonly maxResponseBytes?: number;
  /** Body inspector id from the category (C§5). */
  readonly inspect?: string;
  /** Amendment A-M15 (D4c-mail-3, C§21): names of capture groups of `path` inside which an uppercase `%2F` is accepted
   *  (an id that contains '/', through encodeURIComponent). Only on routes of `bearer` endpoints; each name a capture of
   *  the pattern whose class admits `%` (compile problems encoded_slash_not_bearer, encoded_slash_capture_unknown,
   *  encoded_slash_class). At request time every `%2F` must lie inside the raw text of a listed capture of the matched
   *  route, else path_encoded_separator as without it; never `%2f`, `%2E`, `%5C` or `%25`. */
  readonly encodedSlash?: readonly string[];
  /**
   * S2 (the reviewed bearer write rule): the body a write route of a `bearer` endpoint carries, which alone fixes the
   * request's content type (a bearer route lists no caller header, so a connector can never choose one):
   *  - 'json': a JSON object, sent as `application/json`;
   *  - 'mime-base64': base64 text of an RFC 5322 message, sent as `text/plain` (Graph's MIME form);
   *  - 'empty': no body at all (a zero-length body is refused unless the route says 'empty').
   * Required on every POST and PATCH route of a bearer endpoint (compile problem body_type_missing), refused on every
   * other route (body_type_unexpected); a bearer POST or PATCH also needs `class: 'write'` and an `inspect`
   * (write_route_uninspected), and PUT and DELETE never compile on a bearer endpoint (bearer_method_forbidden).
   */
  readonly bodyType?: RouteBodyType;
}
/** S2: the closed body kinds of a bearer write route (RouteSpecBase.bodyType). */
export type RouteBodyType = 'json' | 'mime-base64' | 'empty';
/**
 * P4c amendment A6 (route `conditional`, SEC-76/SEC-108): the precondition header a write route must carry, stated in
 * the declaration so a reader sees "this route can only create" rather than deducing it. 'create': the request carries
 * `if-none-match` with the exact value `*` and no `if-match` (the server refuses to overwrite an existing item); 'match':
 * it carries a non-empty `if-match` and no `if-none-match`. 'create' is only for unbound routes, 'match' only for
 * snapshot-bound ones; the route checker enforces both at request time, and at compile time that the route lists the
 * header it requires and not the opposite one, so a create route cannot be used to overwrite an item without its
 * snapshot and backup. Since the D4c-0 review (B-F1) it is REQUIRED on every PUT, PATCH and DELETE route
 * (conditional_missing): PATCH and DELETE are always 'match'.
 */
export type RouteConditional = 'create' | 'match';
/** A route bound to no snapshot. `item`/`owner` may still name capture groups (for logging and inspectors). */
export interface UnboundRouteSpec extends RouteSpecBase {
  readonly item?: string;
  readonly owner?: string;
  readonly snapshot?: undefined;
  readonly requiresSnapshot?: false;
  readonly overwrites?: false;
  /** Amendment A6: 'create' only. */
  readonly conditional?: 'create';
}
/** The item's snapshot route: a read GET whose `item` (and owner, when taken from the path) are capture groups. */
export type SnapshotRouteSpec = RouteSpecBase & {
  readonly method: 'GET';
  readonly class: 'read';
  readonly item: string;
  readonly requiresSnapshot?: false;
  readonly overwrites?: false;
  /** Amendment A6: never on a snapshot (GET) route. */
  readonly conditional?: undefined;
} & (
  | { readonly snapshot: SnapshotSpec & { readonly owner: 'path' }; readonly owner: string }
  | { readonly snapshot: SnapshotSpec & { readonly owner: { readonly json: string } }; readonly owner?: string }
);
/** A route sent only if its decoded `item` and `owner` captures equal the snapshot recorded last in this call; with
 *  `overwrites`, that snapshot was also stored as the backup in this call (SEC-108). */
export interface SnapshotBoundRouteSpec extends RouteSpecBase {
  readonly item: string;
  readonly owner: string;
  readonly snapshot?: undefined;
  readonly requiresSnapshot: true;
  /** Required `true` (overwrites_missing) on DELETE, PATCH and a 'match' PUT; it may be omitted only on a POST, PROPFIND
   *  or REPORT write route bound to a snapshot. */
  readonly overwrites?: boolean;
  /** Amendment A6: 'match' only; required on PUT, PATCH and DELETE (conditional_missing). */
  readonly conditional?: 'match';
}
export type RouteSpec = UnboundRouteSpec | SnapshotRouteSpec | SnapshotBoundRouteSpec;

// ---------------------------------------------------------------------------------------------------------------------
// C§3 The connector declaration (the manifest minus `capabilities` and `create`)

/** Structurally what the core needs of a settings schema; every zod schema satisfies it (amendment A5). */
export interface SettingsSchema<S> {
  safeParse(input: unknown): { readonly success: true; readonly data: S } | { readonly success: false };
}

/** D6a: the input fields a connector error may name (`detail.field`), per category: restated from each category's dto
 *  (MAIL_ERROR_FIELDS, CALENDAR_ERROR_FIELDS, CONTACTS_ERROR_FIELDS), as this module imports nothing. */
export type MailErrorFieldName = 'folder' | 'moveTo' | 'id' | 'ids' | 'replyToId' | 'forwardId' | 'cursor' | 'remove' | 'trash' | 'index';
export type CalendarErrorFieldName = 'calendarId' | 'eventId';
export type ContactsErrorFieldName = 'id';
/** The error field vocabulary of category C. */
export type ErrorFieldFor<C extends CategoryName> =
  C extends 'mail' ? MailErrorFieldName : C extends 'calendar' ? CalendarErrorFieldName : C extends 'contacts' ? ContactsErrorFieldName : never;
/**
 * D6a (P5 owed item "the per-method `field` restriction"): per connector method (a key: the method's name, /^[a-z][A-Za-z0-9]{0,39}$/,
 * or 'create' / 'capabilities'), the fields an error that method raises may name. An error of that method naming a field
 * outside its list is handled as an error outside the closed connector vocabulary (the bare internal error and one
 * `internal_error` line, reason connector_error); so is update's firstFatal. A method without a key is held to the
 * category's vocabulary only, as before D6a. Data only: arrays of field names, deep-frozen with the declaration.
 */
export type ConnectorErrorFields<C extends CategoryName = CategoryName> = { readonly [method: string]: readonly ErrorFieldFor<C>[] };

interface ConnectorDeclBase<C extends CategoryName, Cap extends string, S> {
  /** D6a: per method, the fields its errors may name (ConnectorErrorFields). Optional; checked by defineConnector. */
  readonly errorFields?: ConnectorErrorFields<C>;
  /** /^[a-z][a-z0-9-]{1,30}$/, a key of CONNECTORS. */
  readonly id: string;
  readonly category: C;
  /** 'Generic IMAP/SMTP server'. */
  readonly label: string;
  /** The category contract version it implements. */
  readonly contract: 1;
  /** Strict; per-binding settings. */
  readonly settings: SettingsSchema<S>;
  readonly limits: LimitsDecl;
  /** Mail connectors only (ConnectorDeclProblems). */
  readonly send?: SendRecipe;
  /** Mail connectors only. */
  readonly sentCopy?: 'client' | 'server';
  /** What is assumed when no probe has succeeded (D§14). */
  readonly baseCapabilities: readonly Cap[];
}
/** The declaration for auth kind K: its endpoints may only use the auth modes K allows. */
export type ConnectorDeclFor<K extends AuthKind, C extends CategoryName = CategoryName, Cap extends string = string, S = unknown> =
  ConnectorDeclBase<C, Cap, S> & {
    readonly auth: Extract<AuthDecl, { readonly kind: K }>;
    readonly egress: EgressDecl<EndpointAuthFor<K>>;
  };
/** C§3 `ConnectorManifest` minus `capabilities` and `create` (they arrive with the first category deploy). */
export type ConnectorManifestDecl<C extends CategoryName = CategoryName, Cap extends string = string, S = unknown> =
  { readonly [K in AuthKind]: ConnectorDeclFor<K, C, Cap, S> }[AuthKind];

// Literal-level checks for a declaration written as a literal (the kit's defineConnectorDecl applies them). Each
// problem is a message naming the route and the rule; a value of a wide type (`string`) is never reported, so these
// checks never refuse what they cannot see. The route checker re-checks everything at registration (plan §5(e)).
type DeclMsg<X, Prefix extends string> = [X] extends [never] ? never : X extends string ? `${Prefix}${X}` : never;
type EndpointsOf<D> = D extends { readonly egress: { readonly http?: infer H } } ? (H extends readonly (infer E)[] ? E : never) : never;
type RoutesOf<E> = E extends { readonly routes: readonly (infer R)[] } ? R : never;
type HeaderProblems<R, N extends string> = R extends { readonly headers: readonly (infer H)[] }
  ? DeclMsg<Extract<H, ForbiddenHeaderName>, `route ${N}: never caller-settable header `> : never;
type QueryProblems<R, N extends string> = R extends { readonly query: infer Q }
  ? Q extends { readonly allowed: readonly (infer A)[] }
    ? | DeclMsg<Extract<A, ForbiddenQueryKey>, `route ${N}: query key the core owns `>
      | (Q extends { readonly forced: infer F } ? DeclMsg<Extract<A, keyof F>, `route ${N}: forced query key also allowed `> : never)
    : never
  : never;
type CaptureProblem<R, N extends string, K extends 'item' | 'owner'> =
  R extends { readonly path: infer P extends string }
    ? R extends Readonly<Record<K, infer G extends string>>
      ? string extends P ? never : string extends G ? never
        : P extends `${string}(?<${G}>${string}` ? never : `route ${N}: ${K} ${G} is not a named capture group of its path`
      : never
    : never;
type RouteProblems<R> = R extends { readonly name: infer N extends string }
  ? HeaderProblems<R, N> | QueryProblems<R, N> | CaptureProblem<R, N, 'item'> | CaptureProblem<R, N, 'owner'>
  : never;
type EndpointProblems<E> = E extends { readonly name: infer N extends string }
  ? | (E extends { readonly secretHeaders: readonly (infer H)[] } ? DeclMsg<Extract<H, ForbiddenHeaderName>, `endpoint ${N}: forbidden secret header `> : never)
    | RouteProblems<RoutesOf<E>>
  : never;
type MailOnlyProblems<D> = D extends { readonly category: infer C extends string }
  ? 'mail' extends C ? never
    : | (D extends { readonly send: SendRecipe } ? `category ${C}: send is for mail connectors only` : never)
      | (D extends { readonly sentCopy: 'client' | 'server' } ? `category ${C}: sentCopy is for mail connectors only` : never)
  : never;
// D4c-mail-1: a literal base capability outside the declared category's vocabulary (C§9, CapabilityFor below). A wide
// category or a wide capability list reports nothing, like the other literal-level checks (a category union is checked
// against the union of its vocabularies, so it never reports more than a single category would).
type CapabilityProblems<D> = D extends { readonly category: infer C; readonly baseCapabilities: readonly (infer X)[] }
  ? [C] extends [CategoryName]
    ? CategoryName extends C ? never
      : string extends X ? never : DeclMsg<Exclude<X, CapabilityFor<C & CategoryName>>, `category ${C & string}: unknown base capability `>
    : never
  : never;
// D6a: a literal field in `errorFields` outside the declared category's error field vocabulary (ErrorFieldFor). A wide
// category or a wide field list reports nothing, like the checks above.
type ErrorFieldsIn<F> = F[keyof F] extends infer T ? T extends readonly (infer X)[] ? X : never : never;
type ErrorFieldProblems<D> = D extends { readonly category: infer C; readonly errorFields: infer F }
  ? [C] extends [CategoryName]
    ? CategoryName extends C ? never
      : string extends ErrorFieldsIn<F> ? never
        : DeclMsg<Exclude<ErrorFieldsIn<F>, ErrorFieldFor<C & CategoryName>>, `category ${C & string}: unknown error field `>
    : never
  : never;
/** never when declaration D passes every literal-level check; otherwise a union of messages. */
export type ConnectorDeclProblems<D> = EndpointProblems<EndpointsOf<D>> | MailOnlyProblems<D> | CapabilityProblems<D> | ErrorFieldProblems<D>;

// ---------------------------------------------------------------------------------------------------------------------
// C§4 The HTTP handle

export interface HttpRequest {
  /** A RouteSpec name of this manifest. */
  readonly route: string;
  /** Must equal the route's. */
  readonly method: HttpMethod;
  /** Amendment A2: the percent-encoded path, starting with '/', optionally followed by '?' and an already-encoded
   *  query string (`/v1.0/me/messages?$top=25&$select=id`). Forced keys are never in it; the core appends them. */
  readonly path: string;
  /** One of the endpoint's declared hosts; default its entry host. */
  readonly host?: string;
  /** Names lowercase, listed in the route. */
  readonly headers?: Readonly<Record<string, string>>;
  /** A string is sent as UTF-8. */
  readonly body?: Uint8Array | string;
}
export interface HttpResponse {
  readonly status: number;
  /** Lowercase names; set-cookie and www-authenticate removed. */
  readonly headers: Readonly<Record<string, string>>;
  /** At most the route's maxResponseBytes, else too_large. */
  readonly body: Uint8Array;
  /** Amendment A3: the absolute URL of the response returned, after any (re-validated) redirects. */
  readonly finalUrl: string;
}

// ---------------------------------------------------------------------------------------------------------------------
// C§4 The connector log

/** Amendment A-M14 (D4c-mail-3, C§21): `status`, a provider answered a declared route with a non-2xx status the connector
 *  maps to an error (`{route, status}`, status 100..599); the core renders it as the token vault's own line,
 *  `upstream {cid, upstream: <endpoint of the route>, reason: 'status', status}`.
 *  D4c-contacts: `card_href_skipped` (`{count}`) and `etag_lookup_failed` (no fields), the CardDAV connector's two
 *  legacy events; rendered ONLY under the core's davLegacy option (handles.ts), as today's CardDAV lines, and dropped
 *  everywhere else (they are not in CONNECTOR_LOG_CODES). */
export type ConnectorLogCode = 'page' | 'retry' | 'fallback' | 'skip_malformed' | 'probe' | 'mapping_gap' | 'status'
  | 'card_href_skipped' | 'etag_lookup_failed';
/** Nothing else is accepted; strings are closed sets or names. */
export interface SafeLogFields {
  readonly route?: string; readonly status?: number; readonly count?: number; readonly ms?: number;
  /** /^[a-z][a-z0-9_]{0,40}$/. */
  readonly reason?: string;
}
/** An unknown code or field is dropped silently. */
export interface ConnectorLog { event(code: ConnectorLogCode, f?: SafeLogFields): void }

// ---------------------------------------------------------------------------------------------------------------------
// C§4 Everything a connector instance receives: frozen closures built per binding (D§6.4)

export interface ConnectorMode { readonly read: boolean; readonly write: boolean }
export interface ConnectorHandles<S = unknown> {
  readonly account: AccountDescriptor;
  /** Parsed with the manifest schema; frozen. */
  readonly settings: Readonly<S>;
  /** Informational; enforcement lives in the handles. */
  readonly mode: ConnectorMode;
  /** Never throws on an HTTP status (map it with the kit's statusToError). */
  http(req: HttpRequest): Promise<HttpResponse>;
  /** Only if egress.imap is declared. One call-scoped session per tool call (plan §5(b)). */
  readonly imap?: ImapHandle;
  /** Only for auth kind 'custom', declared slots only. */
  secret?(slot: string): Promise<string>;
  readonly cache: CacheHandle;
  readonly log: ConnectorLog;
  /** Epoch ms; the kit's fake clock in tests. */
  now(): number;
  /** This binding's deadline (D§9.6), epoch ms. */
  readonly deadlineAt: number;
  readonly signal: AbortSignal;
  /** Shared per call (SEC-59). */
  readonly budget: { readonly expansionIterations: Counter };
}

/** The closed `internal` reasons of C§10 (connector bugs, deploy skew, state failures). */
export type InternalReason =
  | 'route_refused' | 'host_refused' | 'gate_missing' | 'inspector_refused' | 'snapshot_missing' | 'backup_missing'
  | 'read_session' | 'session_closed' | 'secret_slot' | 'cache_refused' | 'backup_failed' | 'state_unavailable'
  | 'state_method_missing' | 'policy_unavailable'
  /** D4c-mail-1 (plan §2.4): ctx.send refused bytes not composed for sending in this call, a missing `email` decision,
   *  or recipients other than the composed envelope's. */
  | 'gate_mismatch';

// ---------------------------------------------------------------------------------------------------------------------
// C§2.2 What the category records for the handle layer

/** The gate's decision for this call; inspectors, forced queries and send recipes read it, and refuse without it. */
export type OutboundDecision =
  | { readonly kind: 'email'; readonly recipients: readonly string[] }
  /** respond: the C§5 respond rule. */
  | { readonly kind: 'attendee'; readonly mode: 'write' | 'respond'; readonly allowed: readonly string[]; readonly notify: boolean };

/** A container the core resolved (C§2.3). */
export interface ResolvedContainer<E = Json> { readonly local: LocalId; readonly role: string | null; readonly entry: E }

/** What the handle layer recorded for the last request on a `snapshot` route in this call. */
export interface RecordedSnapshot {
  /** The snapshot route's name. */
  readonly route: string;
  /** The route's `item` capture, percent-decoded (Google: ev or ev_<start>). */
  readonly item: string;
  /** The decoded `owner` capture, or the body value at SnapshotSpec.owner.json (Graph: the expanded calendar id). */
  readonly owner: string;
  /**
   * Amendment A-C4 (D4c-calendar, C§23.5): the host the snapshot request was checked for and sent to, in lower case: the checked
   * request's own `host` (HttpRequest.host), or the endpoint's entry host when the request named none; never the host a
   * redirect ended on. A `requiresSnapshot` route is bound to it, as to `collection`, `item` and `owner`. A redirected
   * WRITE is re-checked hop by hop against the route's host rules and against item, owner and collection, NOT by host
   * equality, so that a redirect to another partition of the same service keeps working. The handle sets it on every
   * snapshot it records.
   */
  readonly host: string;
  /**
   * Amendment A-C4 (D4c-calendar, C§23.5): the raw (still percent-encoded) request pathname up to the end of the route's `owner`
   * capture, WITHOUT a trailing slash: the collection the item lives in, exactly as sent (CalDAV
   * `/123/calendars/a%40b/x.ics` → `/123/calendars/a%40b`). The request itself, on a `requiresSnapshot` route, is bound to
   * it byte for byte (the raw spelling must match, as the item, owner and host must). A redirect hop is not: its
   * collection is compared by its fixed segments (the ones before the owner capture), equal raw or equal once percent-decoded,
   * and its owner is compared decoded, as the checker decoded the hop's captures, so `@` spelled `%40` is the same
   * calendar; never by raw spelling and never by host equality. The handle sets it on every snapshot it records.
   */
  readonly collection: string;
  /**
   * Amendment A-C4 (D4c-calendar, C§23.5): the raw request pathname exactly as it was checked and sent, without the query, and
   * never a redirect's (CalDAV `/123/calendars/a%40b/x.ics`). A route that OVERWRITES is bound to it: the request's raw
   * pathname must equal it byte for byte, since an escaped reserved character is not the character itself (`a%2Bb.ics` is
   * not `a+b.ics`) and a respelled path could name a resource that was never read or backed up. A route that requires a
   * snapshot without overwriting is not bound to it (it may address a sibling of the item read), and a redirect hop is
   * never compared by raw path. A call context's backup compares the path decoded from the backup target with it. The
   * handle sets it on every snapshot it records.
   */
  readonly path: string;
  /** `owner` resolved against a fresh listing; null if not listed. */
  readonly container: ResolvedContainer | null;
  readonly status: number;
  readonly etag: string | null;
  /** The route's parser output (C§5), e.g. a ParticipantSet; null without a parser. */
  readonly parsed: Json;
}

// ---------------------------------------------------------------------------------------------------------------------
// C§5 Body inspectors and snapshot parsers

export type InspectorFormat = 'ics' | 'vcard' | 'json' | 'mime';
export interface InspectorSpec {
  readonly id: string;
  readonly format: InspectorFormat;
  /** true: refuses unless an outbound decision was recorded in this call. */
  readonly needsOutbound: boolean;
  /** Reads a recorded snapshot body for the category (participants, contact fields). Pure, total; null if unparseable. */
  parse?(body: Uint8Array): Json | null;
  /** Approves or refuses one outgoing request before credentials are attached. Pure. */
  check(req: InspectedRequest, cx: InspectionContext): InspectorVerdict;
}
/** The request as it will be sent: `path` without the query; `query` parsed and decoded, forced keys included. */
export interface InspectedRequest {
  readonly route: string; readonly method: HttpMethod; readonly path: string;
  readonly query: Readonly<Record<string, readonly string[]>>; readonly body: Uint8Array | null;
}
export interface InspectionContext {
  /** Recorded by the category in this call. */
  readonly outbound: OutboundDecision | null;
  /** The account's self addresses, normalized. */
  readonly self: ReadonlySet<string>;
  /** `parsed` of the snapshot recorded in this call, whose item and owner this request was checked to match (C§3). */
  readonly snapshot: Json | null;
  /** Container LocalIds the core resolved in this call. */
  readonly resolved: ReadonlySet<string>;
  /** sha-256 (hex) of every message ctx.compose produced in this call. */
  readonly composed: ReadonlySet<string>;
  /**
   * S2: true exactly when `bytes` equal, byte for byte, a `draft`-mode message ctx.compose produced in this call (a
   * send-mode message, another call's message or any other bytes: false). Pure and synchronous. Optional in the type so
   * that inspectors and tests of other categories need not supply it; an inspector that needs it treats its absence as
   * false (fail closed). The core (inspect.ts runInspector) always supplies it.
   */
  composedDraft?(bytes: Uint8Array): boolean;
  /**
   * S2: true exactly when `id` equals a thread reference recorded in this call (the value a connector's `threadRef`
   * returned through the checked connector). Optional and fail closed, as `composedDraft`.
   */
  threadRefOk?(id: string): boolean;
  /**
   * S2: true exactly when `id` equals a message LocalId the category recorded as a write target in this call
   * (CallContext.recordWriteTargets). PRESENT ONLY when the call state records write targets (a REST mail call's always
   * does: RestCallStateView). Fail closed: the flag, move, modify and trash inspectors refuse every request when it is
   * absent (S2 fix pass, ruling 1).
   */
  targetOk?(id: string): boolean;
}
export type InspectorRefusal = 'participant_mismatch' | 'forbidden_field' | 'forbidden_destination' | 'body_mismatch' | 'unparseable';
export type InspectorVerdict = { readonly ok: true } | { readonly ok: false; readonly reason: InspectorRefusal };
/** Addresses normalized. */
export interface ParticipantSet {
  readonly organizer: string | null;
  /** Union over every VEVENT (ICS). */
  readonly attendees: readonly string[];
  /** Per VEVENT (ICS) or for the one event (JSON), in document order: each participant's participation status. */
  readonly statuses: readonly Readonly<Record<string, string | null>>[];
}

// =====================================================================================================================
// D4c-mail-1 "realm" (plan §1.4, §2.4; GATEWAY-CONTRACTS C§2.1, C§2.2, C§3, C§9, C§15): the category module, the call
// context, the full connector manifest, the conformance kit and the capability vocabulary, as TYPES. From D4c-mail-2 on,
// the mail category, the call context and the IMAP connectors build on them, on the live path. As above, this module
// imports nothing, so zod schemas are typed structurally (DtoSchema, like SettingsSchema) and the policy and compose
// types are restated here and tied to their core definitions by test/unit/gateway/contract.test.ts. Amendments to C§2
// and C§3 made here (to be folded into the contracts document as C§19):
//  B1. `ConnectorManifest` nests the declaration by identity (`decl`) beside `capabilities` and `create`, instead of
//      spreading its fields, so the registry can check that a connector presents the very declaration it holds.
//  B2. `CallContext.quota` is single-key (today's semantics: no cap → counted, best effort; a cap → consumed, failing
//      closed); `quotaAllows` is the send variant that answers false instead of refusing. C§2.2's multi-scope form
//      (QuotaCharge, QuotaOutcome) stays a type for P6/P8.
//  B3. `CallContext.compose(mode, request)` composes in this call's registry; `releaseOnce` frees a claim after a
//      definite failure (today's Sent copy); `liveCapabilities()` evaluates the manifest's capabilities inside the call.
//  B4. `ConnectorMethodTable[m].optional` must agree with whether the method is optional in the connector interface, and
//      `output` must parse to the method's result type; `QuotaActionSpec.name` is one of the seven state-layer actions.
//  B5. The category's tool list is empty until P6 (`tools: readonly []`).
//  B6. `ConformanceTarget.connector(h)` creates the connector under test over handles from `handles()`.
//  E1 to E11. The D4c-mail-2 build amended these types further: see C§20 of the contracts document (E1 to E10, the mail
//      data model and method table, C§20.2; E11, the conformance suite, C§20.6).
//  A-M14, A-M15, A-M17. The D4c-mail-3 build ("linked mail, enforcing") amended these types further: see C§21 of the
//      contracts document (A-M14 the `status` connector log code, A-M15 `RouteSpec.encodedSlash`, A-M17 the conformance
//      world tags `ConformanceCase.world` and `ConformanceTarget.world`).

// ---------------------------------------------------------------------------------------------------------------------
// C§9 The capability vocabulary (closed per category)

export type MailCapability =
  | 'mail.containers.folders' | 'mail.containers.labels' | 'mail.ids.stable' | 'mail.search.substring'
  | 'mail.search.unread' | 'mail.search.flagged' | 'mail.search.ordered' | 'mail.update.move' | 'mail.draft' | 'mail.send'
  | 'mail.sentCopy.client' | 'mail.sentCopy.server';
export type CalendarCapability =
  | 'cal.list.clientExpand' | 'cal.list.serverExpand' | 'cal.search.text' | 'cal.recurrence.full'
  | `cal.recurrence.subset:${string}` | 'cal.scope.instance' | 'cal.concurrency.strong' | 'cal.concurrency.weak'
  | 'cal.respond' | 'cal.alarms' | 'cal.transparency';
export type ContactsCapability = 'contacts.provenance.marker' | 'contacts.birthday.partial' | 'contacts.labels.free';
/** The vocabulary of category C (a declaration's `baseCapabilities` are checked against it, ConnectorDeclProblems). */
export type CapabilityFor<C extends CategoryName> =
  C extends 'mail' ? MailCapability : C extends 'calendar' ? CalendarCapability : C extends 'contacts' ? ContactsCapability : never;

// ---------------------------------------------------------------------------------------------------------------------
// Shared shapes

/** Structurally what the core needs of a DTO schema (every zod schema satisfies it): the parse result, and on failure
 *  the issue paths only (SEC-79 logs the connector id and the path, never a value). */
export interface DtoSchema<T = unknown> {
  safeParse(input: unknown):
    | { readonly success: true; readonly data: T }
    | { readonly success: false; readonly error: { readonly issues: readonly { readonly path: readonly PropertyKey[] }[] } };
}

/** The seven per-UTC-day quota actions (src/state/state-keys.ts QUOTA_ACTIONS; src/config/schema.ts QuotaAction). */
export type QuotaActionName = 'send' | 'drafts' | 'mail-updates' | 'mail-trash' | 'calendar-writes' | 'contact-writes' | 'deletes';

// ---------------------------------------------------------------------------------------------------------------------
// C§2.1 The category module

/** A connector method's result type (the awaited return of a possibly optional method). */
export type ConnectorMethodResult<F> = NonNullable<F> extends (...args: never[]) => Promise<infer R> ? R : never;

/** One row of the method table: the op it needs, the DTO its result must parse as, whether it may be absent, and the
 *  capability without which the core never calls it. */
export interface ConnectorMethodSpec<R, Cap extends string, Optional extends boolean = boolean> {
  /** A method of a disabled op is never called (the core throws `disabled` first). */
  readonly op: OpClass;
  /** The result is parsed with this before category code sees it (SEC-79); category code only sees the parse output. */
  readonly output: DtoSchema<R>;
  /** Amendment B4: true exactly when the method is optional in the connector interface. */
  readonly optional: Optional;
  readonly requires?: Cap;
}
/** Which connector methods exist (every key of the connector interface, optional ones included). */
export type ConnectorMethodTable<Conn, Cap extends string> = {
  readonly [M in keyof Conn & string]-?: ConnectorMethodSpec<ConnectorMethodResult<Conn[M]>, Cap, {} extends Pick<Conn, M> ? true : false>;
};
/** The connector as category code sees it: each method wrapped by the core so that its result is the DTO parse output,
 *  a method of a disabled op throws `disabled`, and a method whose `requires` capability is absent throws
 *  `unsupported{reason:'capability_missing'}` (C§2.3). Optional methods may be undefined. */
export type Checked<Conn> = Readonly<Conn>;

export interface ContainerSpec {
  /** The connector method that lists them (it takes `{fresh?: boolean}`; today's tools never pass `fresh: true`, as a
   *  fresh listing would add a LIST the recorded behaviour does not have). */
  readonly list: string;
  /** Accepted in place of an id ('inbox', …). */
  readonly roleKeywords: readonly string[];
  /** The role of a listed entry (a validated DTO). */
  roleOf(entry: Json): string | null;
  /** 'exact': an exact name, single target only. */
  readonly nameMatch: 'exact' | 'none';
}
export interface IdKindSpec {
  /** /^[a-z]$/, unique across all categories. */
  readonly letter: string;
  readonly container?: ContainerSpec;
}
export interface QuotaActionSpec {
  /** Amendment B4: one of the state layer's actions (a new action ships in the DO one deploy before its first caller). */
  readonly name: QuotaActionName;
  readonly maxDaily: number;
}
export type OutboundKind = OutboundDecision['kind'];
export type BackupStrategy = 'snapshot' | 'providerVersioning' | 'refuse' | 'none';

export interface CategoryHooks<Cap extends string> {
  /** Checks that must hold for every connector (calendar: the D-1 RRULE guard). Throw BridgeError to refuse. */
  validate?(tool: string, input: Json, caps: ReadonlySet<Cap>): void;
  /** Per id kind: roles a write may never target, move into, or add as a label (mail: drafts, sent, outbox, system). */
  readonly protectedRoles: Readonly<Record<string, readonly string[]>>;
  /** Tools that open an outbound channel, and which (mail: mail_send → email). Drives the gate and draft-only. */
  readonly outbound: Readonly<Record<string, OutboundKind>>;
  /** Every write or send tool must appear here; a missing entry fails the registry test. */
  readonly backup: Readonly<Record<string, BackupStrategy>>;
  /** Body inspectors and snapshot parsers by id (C§5). */
  readonly inspectors: Readonly<Record<string, InspectorSpec>>;
}

export interface CategoryModule<C extends string, Conn, Cap extends string> {
  readonly id: C;
  readonly title: string;
  /** Contacts: send=false. */
  readonly ops: Readonly<Record<OpClass, boolean>>;
  /** The closed vocabulary (C§9). */
  readonly capabilities: readonly Cap[];
  readonly idKinds: Readonly<Record<string, IdKindSpec>>;
  readonly quotaActions: readonly QuotaActionSpec[];
  /** Every connector-facing schema, by name. */
  readonly dto: Readonly<Record<string, DtoSchema>>;
  readonly connectorMethods: ConnectorMethodTable<Conn, Cap>;
  /** Amendment B5: the tool specs (C§2.3) arrive with the new tool surface (P6); empty until then. */
  readonly tools: readonly [];
  readonly hooks: CategoryHooks<Cap>;
  /** One sentence for SERVER_INSTRUCTIONS. */
  readonly instructions: string;
  // Amendment E11 (C§20.6): no `conformance` member. A category's conformance suite (C§15, ConformanceSuite<Conn>) is
  // test material: the category owns its cases (src/categories/<id>/conformance.ts), but nothing reachable from the
  // Worker's entry module imports them, and the test kit joins each category of CATEGORIES to its suite
  // (test/kit/suites.ts).
}
/** The connector interface of a category module type. */
export type ConnectorOfModule<M> = M extends CategoryModule<string, infer Conn, string> ? Conn : never;
/** The capability vocabulary of a category module type. */
export type CapabilityOfModule<M> = M extends CategoryModule<string, unknown, infer Cap> ? Cap : never;

// ---------------------------------------------------------------------------------------------------------------------
// C§2.2 What category code receives (with the P4c amendments of plan §2.4)

export interface AccountSummary {
  readonly id: AccountId;
  readonly label: string;
  /** The effective tags of this binding. */
  readonly tags: readonly Tag[];
  readonly address: string | null;
  readonly selfAddresses: readonly string[];
  readonly timeZone: string;
}

/** One daily cap of the resolved policy (src/core/policy.ts PolicyCap). */
export interface CallPolicyCap {
  readonly scope: 'global' | `tag:${Tag}` | `account:${AccountId}`;
  readonly action: QuotaActionName;
  readonly limit: number;
}
/** The binding's resolved policy (src/core/policy.ts EffectivePolicy, restated; frozen). */
export interface CallPolicy {
  readonly readOnly: boolean;
  readonly draftOnly: boolean;
  /** The effective outbound allowlist: empty when invalid or draft-only. */
  readonly allowlist: { readonly set: ReadonlySet<string>; readonly invalid: boolean };
  readonly caps: readonly CallPolicyCap[];
}

/** C§2.2 multi-scope quota (P6/P8): not on CallContext yet (amendment B2). */
export interface QuotaCharge { readonly action: QuotaActionName; readonly n: number }
export type QuotaOutcome = { readonly ok: true } | { readonly ok: false; readonly action: QuotaActionName; readonly limit: number };
/** What a refused cap adds to daily_cap_reached (besides `limit`). */
export interface QuotaRefusalDetail { readonly reason?: string; readonly hint?: string }

/** The parts of an existing message a reply or forward uses (src/protocols/mime/compose.ts OriginalMessage, restated). */
export interface ComposeOriginal {
  readonly subject: string | null;
  readonly from: readonly string[];
  readonly replyTo: readonly string[];
  readonly to: readonly string[];
  readonly date: string | null;
  readonly messageIdHeader: string | null;
  readonly references: readonly string[] | string | null;
  readonly text: string;
}
/** What category code asks ctx.compose for (today's ComposeInput without mode, from, now and uuid, which the core
 *  fills: the account address, and one clock reading and one uuid per call). */
export interface ComposeRequest {
  readonly to: readonly string[];
  readonly cc?: readonly string[];
  readonly bcc?: readonly string[];
  readonly subject: string;
  readonly body: string;
  /** Exclusive with `forward`. */
  readonly reply?: ComposeOriginal;
  readonly forward?: ComposeOriginal;
  /** Default true; replies only. */
  readonly quoteOriginal?: boolean;
}
/** A message ctx.compose produced in this call (C§6.1 ComposedMessageDto's shape); never built by a connector. */
export interface ComposedMessage {
  readonly mode: 'send' | 'draft';
  /** RFC 5322, 7-bit, CRLF. The call context keeps its own private copy (the compose registry). */
  readonly bytes: Uint8Array;
  /** `<…>` exactly as in the Message-ID header; the send and draft forms of one call share it. */
  readonly messageIdHeader: string;
  readonly from: string;
  /** Normalized, de-duplicated To + Cc + Bcc: the gate decides on these. */
  readonly envelopeRecipients: readonly string[];
}
export interface SendRequest {
  readonly message: ComposedMessage;
  /** The gmail-send recipe's thread; absent or null otherwise. */
  readonly threadRef?: string | null;
}
/** false for graph-sendmail's 202 (D§6.6). A failure throws (outcome_unknown when the outcome is unknown). */
export interface SendOutcome { readonly confirmed: boolean }
export interface IdEncoder {
  /** `kind` must be one of this category's idKinds. */
  encode(kind: string, local: LocalId): string;
}
/**
 * D6a (P5 owed item "the category log interface"): the log a category operation writes through its call context
 * (CallContext.log; the calendar and contacts call contexts' `log`). `event` is the original narrow form (one `warn`
 * line, the correlation id, the fields of SafeLogFields; `gate` adds `decision: 'refused'`; `source` writes event
 * `upstream`). `line` writes ONE line exactly as described by a ToolLogLine, through the call's logger, with the call's
 * correlation id unless `cid: false`: it expresses every line the operations wrote through the service logger before
 * D6a (the removed MailOpsTrace, CalendarOpsTrace and ContactsOpsTrace), byte for byte. Every string of a ToolLogLine
 * comes from a closed vocabulary below; a member outside it (or a count that is not a non-negative safe integer) is
 * dropped from the line, as the logger drops an unknown field, never echoed. Neither member ever throws, and both write
 * nothing once the call has ended.
 */
export interface ToolLog {
  event(code: 'gate' | 'quota' | 'upstream' | 'source', f: SafeLogFields): void;
  /** D6a: one line as described (see ToolLogLine). */
  line(l: ToolLogLine): void;
}

/** D6a: the level of a ToolLog line (the logger's info / warn / error). */
export type ToolLogLevel = 'info' | 'warn' | 'error';
/** D6a: the event of a ToolLog line (src/core/log.ts LogEvent, the two a category operation writes). */
export type ToolLogEvent = 'gate' | 'upstream';
/** D6a: the `upstream` field (src/core/log.ts LogFields.upstream, the services a category operation names). S2 adds
 *  `graph` and `gmail` (a REST mail account's `sent` line names its provider). */
export type ToolLogUpstream = 'imap' | 'smtp' | 'caldav' | 'carddav' | 'graph' | 'gmail';
/** D6a: why a gate refused (core/gate.ts AttendeeGate and CalendarWriteCheck reasons, ical-map's participant_mismatch). */
export type ToolLogGateRefusal =
  | 'participants_not_allowlisted' | 'organizer_not_allowlisted' | 'draft_only' | 'shared_calendar' | 'participant_mismatch';
/**
 * D6a: the `decision` field of a gate line. 'refused' (mail, contacts); 'readonly' (a read-only calendar); the attendee
 * gate's 'none' / 'allow' / 'stripped'; `refused:<reason>` (calendar); and 'refused:' exactly, the calendar edit line's
 * form for a gate refusal without a reason (today's `refused:${reason ?? ''}`).
 */
export type ToolLogDecision =
  | 'refused' | 'readonly' | 'none' | 'allow' | 'stripped' | `refused:${ToolLogGateRefusal}` | 'refused:';
/** D6a: why a recurring series was skipped in a listing (protocols/ical/rrule-safety.ts UnsafeReason, and recurrence.ts's
 *  'library_error' and 'listing_budget'). */
export type ToolLogSeriesSkip =
  | 'rrule_malformed' | 'rrule_unsupported' | 'rrule_too_large' | 'rrule_unsatisfiable' | 'rrule_sparse' | 'rrule_start'
  | 'rrule_multiple' | 'series_too_large' | 'library_error' | 'listing_budget';
/** D6a: the `reason` field of a ToolLog line: exactly the reasons the category operations write. */
export type ToolLogReason =
  // mail: the send path, and the protected-folder refusal
  | 'sent' | 'sent_copy_claimed' | 'sent_copy_failed' | 'protected_folder'
  // calendar: the listing's skip lines (series and zones), the gate lines' operation and rule names
  | 'ical_skipped' | 'expansion_limit' | 'instance_limit' | `series_skipped:${ToolLogSeriesSkip}` | 'vtimezone_unsafe' | 'zone_cap'
  | 'create' | 'update' | 'delete' | 'respond' | 'calendar_write' | 'assert_participants'
  // contacts: the index and multiget lines, the gate lines (`gate`: a refusal without a reason, as today)
  | 'index_update_failed' | 'card_too_large' | 'card_etag_missing' | 'duplicate_contact_name' | 'contact_point_protected' | 'gate';

/** D6a: one ToolLog line. Members absent are absent from the line; the logger orders the fields, not this object. */
export interface ToolLogLine {
  readonly level: ToolLogLevel;
  readonly event: ToolLogEvent;
  readonly upstream?: ToolLogUpstream;
  readonly decision?: ToolLogDecision;
  readonly reason?: ToolLogReason;
  /**
   * The value a failure threw: the line's `code` is derived from it by the core, never written by the category: a
   * BridgeError's code (`instanceof`), else the old errName (the value's constructor name, or its `typeof`), exactly as
   * the send path's `sent_copy_failed` line wrote it. Absent: no `code`.
   */
  readonly codeOf?: unknown;
  /** A non-negative safe integer. */
  readonly count?: number;
  /** false: the line carries no correlation id (contacts' `card_too_large` line, as today). Absent: the call's `cid`. */
  readonly cid?: false;
}

export interface CallContext<Cap extends string> {
  readonly tool: string;
  readonly account: AccountSummary;
  /** The binding's capabilities as known before the call (D§14; in P4c its baseCapabilities). */
  readonly caps: ReadonlySet<Cap>;
  readonly policy: CallPolicy;
  readonly ids: IdEncoder;
  /** Wall clock, epoch ms. */
  readonly deadlineAt: number;
  readonly signal: AbortSignal;
  readonly budget: { readonly expansionIterations: Counter };
  readonly log: ToolLog;
  readonly idempotencyKey: string | null;
  /** The client-chosen id in that format, computed before the operation runs (C§11 deriveClientId). */
  clientId(format: 'base32hex' | 'uuid'): string;
  /**
   * Amendment B2: one single-key daily quota, today's semantics. No cap for `action` → counted, best effort (a failure
   * is logged and never blocks). A cap → consumed; a state failure → internal{state_unavailable}; refused →
   * daily_cap_reached{...detail, limit}. Several actions are separate calls in the category's order (not atomic).
   */
  quota(action: QuotaActionName, n: number, detail?: QuotaRefusalDetail): Promise<void>;
  /** Amendment B2, the send variant: as `quota`, but a refused cap answers false instead of throwing. */
  quotaAllows(action: QuotaActionName, n: number): Promise<boolean>;
  /** Records the gate's decision for this call; inspectors, forced queries and send recipes refuse without it. */
  outbound(d: OutboundDecision): void;
  /** Amendment B3: composes MIME (protocols/mime/compose.ts) with the account address and the call's one clock reading
   *  and one uuid (taken at the first compose), and registers a private copy of the bytes (the compose registry). */
  compose(mode: 'send' | 'draft', request: ComposeRequest): ComposedMessage;
  /** The last snapshot the handle layer recorded in this call (C§3), or null. Not used by mail. */
  snapshotOf(): RecordedSnapshot | null;
  /** Stores the snapshot recorded in this call as the backup (SEC-108). Not used by mail (backup strategy none). */
  backup(op: 'update' | 'delete'): Promise<number>;
  /** Runs the binding's send recipe. Refuses with internal{gate_mismatch} before connecting unless the bytes equal a
   *  `send`-mode message composed in this call, an `email` decision is recorded, and its recipients equal the message's
   *  envelope recipients exactly. */
  send(r: SendRequest): Promise<SendOutcome>;
  /** True the first time (purpose, key) is claimed in the DO (the Sent copy, D§10.1). */
  claimOnce(purpose: 'sent-append', key: string): Promise<boolean>;
  /** Amendment B3: frees a claim after a definite failure (today's Sent copy keeps it on an unknown outcome). */
  releaseOnce(purpose: 'sent-append', key: string): Promise<void>;
  /** Amendment B3: the manifest's capabilities evaluated inside this call (IMAP: from the call's session, no command). */
  liveCapabilities(): Promise<ReadonlySet<Cap>>;
  /**
   * S2 (REST writes): records, in the call state the handles hand the write inspectors, what the category itself decided
   * this call may change: the message LocalIds it asks the connector to update and the container LocalId it resolved as
   * their destination (null: none). The move and label inspectors then accept a write only for a recorded message and
   * only into a recorded destination (src/gateway/inspectors/rest-mail.ts). A write call only (internal{read_session}
   * otherwise); malformed input → internal{gate_mismatch}; may be called more than once (the records accumulate, bounded).
   * Optional: the contexts of other categories and the test fakes have none (a REST call without it records nothing, so
   * its inspectors refuse every update route: fail closed).
   */
  recordWriteTargets?(t: WriteTargets): void;
}

/** S2: what CallContext.recordWriteTargets records (plain data; copied by the core). */
export interface WriteTargets {
  /** The connector's message LocalIds the category asks to change, in its order. */
  readonly messages: readonly string[];
  /** The container LocalId the category resolved as their destination, or null (a flag change). */
  readonly destination: string | null;
}

// ---------------------------------------------------------------------------------------------------------------------
// C§3 The full connector manifest: the declaration plus `capabilities` and `create`

/** The code half a connector supplies (C§3). Both are called with the handles of one binding. */
export interface ConnectorImpl<Conn, Cap extends string = string, S = unknown> {
  /** May probe; read handles only. In P4c called only inside a call (ctx.liveCapabilities). */
  capabilities(h: ConnectorHandles<S>): Promise<readonly Cap[]>;
  /** No I/O; once per call per binding. */
  create(h: ConnectorHandles<S>): Conn;
}
/** Amendment B1: what the kit's defineConnector returns (frozen): the declaration by identity, and the code half. */
export interface ConnectorManifest<
  C extends CategoryName = CategoryName, Conn = unknown, Cap extends string = CapabilityFor<C>, S = unknown,
  D extends ConnectorManifestDecl = ConnectorManifestDecl<C, Cap, S>,
> extends ConnectorImpl<Conn, Cap, S> {
  readonly decl: D;
}
export type AnyConnectorManifest = ConnectorManifest<CategoryName, unknown, string, unknown>;

// ---------------------------------------------------------------------------------------------------------------------
// C§15 The conformance kit (types; the runner and fakes live under test/kit/ from D4c-mail-2)

export interface ConformanceCase {
  readonly name: string;
  /** The SEC item it checks. */
  readonly sec?: string;
  /** A capability the case needs; it may be skipped (with a reason) only when the manifest lacks it. */
  readonly needs?: string;
  /** Amendment A-M17 (D4c-mail-3, C§21): the world the case is written for; absent = every world. The runner skips a
   *  case whose world differs from the target's, without reporting it as not applicable. */
  readonly world?: 'imap' | 'http' | 'dav';
  run(): Promise<void>;
}
/** One call the fake handles recorded. */
export interface RecordedCall {
  /** 'http': h.http (name = the route); 'imap': a session method (name = the method); 'cache': a cache call. */
  readonly kind: 'http' | 'imap' | 'cache';
  readonly name: string;
  /** http: the target (path and query) as checked; imap: the mailbox argument, if any; else null. */
  readonly target: string | null;
  /** Null when it went through; else the closed rule that refused it. */
  readonly refused: string | null;
}
export interface ConformanceHandleOptions {
  readonly mode?: 'read' | 'write';
  readonly now?: number;
  readonly deadlineMs?: number;
  readonly outbound?: OutboundDecision;
}
export interface ConformanceTarget<Conn, World = unknown> {
  readonly manifest: AnyConnectorManifest;
  readonly settings: Json;
  /** Amendment A-M17 (D4c-mail-3, C§21): the world the handles serve, 'imap' (a scripted IMAP server) or 'http' (scripted
   *  provider APIs behind a bearer transport). Optional: absent means 'imap'. */
  readonly world?: 'imap' | 'http';
  /** Fresh handles over the author's wire script and the real route checker; `calls` records every request. */
  handles(o?: ConformanceHandleOptions): ConnectorHandles<unknown> & { readonly calls: readonly RecordedCall[]; readonly world: World };
  /** Amendment B6: the connector under test, created over handles from `handles()`. */
  connector(h: ConnectorHandles<unknown>): Conn;
}
export interface ConformanceSuite<Conn, World = unknown> {
  readonly category: string;
  /** Canonical containers and items, at least 3 pages of each list (plain data; the kit builds a mutable world). */
  readonly fixtures: Json;
  cases(t: ConformanceTarget<Conn, World>): readonly ConformanceCase[];
}
