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
// The P4b session handle also differs from C§4 in what it leaves to the session helpers: `folders`/`resolveFolder`
// stay on today's session object (src/mail/session.ts) until P4c, so they are not part of the handle types below.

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
  /** ISO instant. */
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
  /** Requests in flight per binding. */
  readonly concurrency: 1 | 2 | 3 | 4;
  /** IMAP lease ceiling (3 for iCloud and generic IMAP); settings.maxConnections may lower it. */
  readonly imapLeases?: 1 | 2 | 3;
  /** ≤ 20 (LIMITS.imapLoginsPerMinute). */
  readonly loginsPerMinute?: number;
  /** Per request, ≤ 30 000. */
  readonly requestMs: number;
  /** Default response cap for routes, ≤ 8 MiB. */
  readonly maxResponseBytes: number;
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
}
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

interface ConnectorDeclBase<C extends CategoryName, Cap extends string, S> {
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
/** never when declaration D passes every literal-level check; otherwise a union of messages. */
export type ConnectorDeclProblems<D> = EndpointProblems<EndpointsOf<D>> | MailOnlyProblems<D>;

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

export type ConnectorLogCode = 'page' | 'retry' | 'fallback' | 'skip_malformed' | 'probe' | 'mapping_gap';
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
  | 'state_method_missing' | 'policy_unavailable';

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
