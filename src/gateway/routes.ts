// The route-spec checker (GATEWAY-P4c plan §5(e), §7 W2; GATEWAY-CONTRACTS C§3, C§4; SEC-76, SEC-77, SEC-98, SEC-108).
// The boundary between a connector and the network: the core's `http` handle sends a request only if `checkRequest`
// matched it, and it sends exactly the URL the match returns (`RouteMatch.url`), never the connector's original strings.
// Pure: no I/O, no environment, no storage, no logging. Every outcome is a closed code; no value from a declaration, a
// setting or a request ever appears in a problem, a refusal or a thrown message (route and endpoint NAMES appear only
// when they are declared, valid names).
//
// Three steps:
//  1. compileManifest(decl, publicHostname): once per isolate. Validates the whole declaration (names, auth agreement,
//     hosts, the pattern dialect of every path, query/header/body/limit rules, snapshot and conditional rules, and that
//     no two routes of one endpoint with the same method can match the same path unless the pair is one of the two
//     allowed shapes). Any problem → NO checker (fail closed), with every problem listed.
//  2. bindSettings(compiled, settings): once per binding. Resolves setting-named hosts and the extras list against the
//     binding's validated settings. Any problem → no bound checker.
//  3. checkRequest(bound, endpoint, req, forced): per request. A RouteMatch (with the exact URL to send) or a refusal
//     with one closed InternalReason and one closed rule.
//
// CAPTURED BUILT-INS (D4c-mail-1 "realm", plan §2.9 item 3). Connector modules share this realm. Every security decision
// below that relies on a built-in a connector could reach by name (a free global or one of its statics) or that the
// intrinsics record holds (descriptor reads, percent and UTF-8 decoding, integer and array tests, freezing, the
// well-formedness test, Map / Set / WeakMap lookups that decide whether a checker, route, endpoint or key is known, and
// regular-expression execution) calls the function captured by src/core/intrinsics.ts when it loaded (first, before any
// connector code), never the live global or a method looked up on a possibly-replaced prototype. Left live, deliberately:
// String and Array prototype methods on the checker's own values (slice, indexOf, split, toLowerCase, replace, some,
// every, includes, map, filter, join, push, iterators of the checker's own Maps and Sets): they are not in the record
// (intrinsics.ts "NOT COVERED"), a connector cannot name a prototype (rule C4) and the connector write rules cover
// mutating calls; and the Set and Map tables built at module load, when the realm is still the captured one.
import {
  copyGenuineBytes, freeze, fromCharCode, genuineByteLength as genuineByteLengthOf, hasOwn, hasOwnProperty, isArray, isInteger, isWellFormed, keys,
  mapGet, mapSet, newMap, newSet, newWeakMap, nullObject, objectPrototype, ownDescriptor, ownNames, ownSymbols, parseIntRadix,
  percentDecode, percentDecodeOrNull, protoOf, regExpTest, setAdd, setHas, typedArrayByteLength, utf8Encode, weakMapGet,
  weakMapSet,
} from '../core/intrinsics';
import type {
  ConnectorManifestDecl, EndpointAuth, ForcedQuery, HttpMethod, HttpRequest, InternalReason, RouteBodyType, RouteClass, RouteConditional,
  SnapshotSpec,
} from './contract';
import {
  bindHostSet, bindMailHost, compileHostDecl, compilePattern, execPattern, type HostProblemCode, type HostRefusalRule, type HostSet, matchHost,
  PATH_ALPHABET, type CompiledHost, type CompiledPattern, type PatternProblemCode, patternsIntersect, SETTING_NAME_RE,
} from './hosts';

// =====================================================================================================================
// Limits and vocabularies

/** Longest path-plus-query accepted or produced (today's linked egress limit: '/' + 8190). */
export const MAX_TARGET = 8191;
/** Longest pathname (today's DAV href limit). */
export const MAX_PATHNAME = 2048;
/** Most `key=value` pairs in one query. */
export const MAX_QUERY_PAIRS = 64;
/** Most caller-set headers, longest header value, and most header bytes in one request. */
export const MAX_HEADERS = 16;
export const MAX_HEADER_VALUE = 1024;
export const MAX_HEADER_BYTES = 4096;
/** Largest body and response limit a route may declare (8 MiB). */
export const MAX_BODY_LIMIT = 8 * 1024 * 1024;
export const MAX_RESPONSE_LIMIT = 8 * 1024 * 1024;
/** Most endpoints, routes per endpoint and routes per declaration. */
export const MAX_ENDPOINTS = 8;
export const MAX_ROUTES_PER_ENDPOINT = 64;
export const MAX_ROUTES = 128;

const CONNECTOR_ID_RE = /^[a-z][a-z0-9-]{1,30}$/;
/** Route and endpoint names. */
export const NAME_RE = /^[a-z][a-z0-9-]{0,39}$/;
const SLOT_RE = /^[a-z][a-z0-9-]{1,30}$/;
const INSPECTOR_ID_RE = /^[a-z][a-z0-9-]{1,40}$/;
/** A header name: a lowercase token of letters, digits and hyphens. */
export const HEADER_NAME_RE = /^[a-z][a-z0-9-]{0,63}$/;
/** A query key: letters, digits and `$ _ . ~ -`; never percent-encoded. */
export const QUERY_KEY_RE = /^[A-Za-z0-9$_.~-]{1,64}$/;
/** A forced query value the core supplies. */
const FORCED_VALUE_RE = /^[A-Za-z0-9._~-]{1,64}$/;
/** RFC 6901 pointer, printable ASCII, ≤ 256 characters. */
const JSON_POINTER_RE = /^(?:\/(?:[^~/\x00-\x1f\x7f-\uffff]|~[01])*)+$/;

const METHODS: ReadonlySet<string> = new Set<HttpMethod>(['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'PROPFIND', 'REPORT']);
/** Methods that never carry a body. */
const BODYLESS: ReadonlySet<string> = new Set<HttpMethod>(['GET', 'DELETE']);
/** Methods that are always `write` routes (POST included: a POST may change state, so it is never a read route). Since
 *  D4c-mail-1 no POST route compiles on a non-bearer endpoint (post_route_unreviewed); on a bearer endpoint the reviewed
 *  bearer write rule (S2) admits POST and PATCH (see BEARER_WRITE_METHODS). A read POST still reports route_class_mismatch. */
const WRITE_METHODS: ReadonlySet<string> = new Set<HttpMethod>(['PUT', 'PATCH', 'DELETE', 'POST']);
/**
 * The reviewed bearer write rule (S2; security rule "REST writes"). On a `bearer` endpoint:
 *  - POST and PATCH compile only as class `write` (route_class_mismatch) with an `inspect` (write_route_uninspected) and a
 *    `bodyType` (body_type_missing). The body kind alone fixes the content type the handle sends: a bearer route lists no
 *    caller header (CALLER_HEADERS_BY_AUTH), so a connector can choose neither a content type nor any other header.
 *  - A PATCH must name a flag-only inspector (BEARER_FLAG_ONLY_INSPECTORS; patch_route_not_flag_only): a PATCH replaces
 *    properties in place, so the only one admitted is the one whose inspector allows read and flag state and nothing else.
 *  - PUT and DELETE never compile (bearer_method_forbidden): nothing is ever replaced or deleted through a provider API.
 * The snapshot rules of DAV writes (conditional, requiresSnapshot, overwrites: review finding B-F1) do not apply to a
 * bearer write: its protection is the inspector, the call's write ability at the egress and the handle's write-call rule.
 * Every non-bearer rule is unchanged (post_route_unreviewed stays for every other endpoint).
 */
export const BEARER_WRITE_METHODS: ReadonlySet<string> = new Set<HttpMethod>(['POST', 'PATCH']);
/** The methods that never compile on a bearer endpoint (bearer_method_forbidden). */
export const BEARER_FORBIDDEN_METHODS: ReadonlySet<string> = new Set<HttpMethod>(['PUT', 'DELETE']);
/** The inspectors a bearer PATCH route may name: those that admit read and flag state only. */
export const BEARER_FLAG_ONLY_INSPECTORS: ReadonlySet<string> = new Set(['graph-flags-patch']);
/** The body kinds of a bearer write route (contract RouteBodyType). */
export const ROUTE_BODY_TYPES: ReadonlySet<string> = new Set<RouteBodyType>(['json', 'mime-base64', 'empty']);
const ENDPOINT_AUTHS: ReadonlySet<string> = new Set<EndpointAuth>(['bearer', 'basic', 'none', 'custom']);
const FORCED_KINDS: ReadonlySet<string> = new Set<ForcedQuery>(['calendar.sendUpdates']);
/**
 * Query keys only the core may set, in their alias form (queryKeyForm): every spelling that lowercases and drops `_` and
 * `-` to one of these (`sendUpdates`, `SENDUPDATES`, `send_updates`, `send-Notifications`) is the core key.
 */
export const CORE_QUERY_KEYS: ReadonlySet<string> = new Set(['sendupdates', 'sendnotifications']);
/** The alias form of a query key: lowercased, without `_` and `-` (providers may accept snake_case or kebab-case aliases). */
const queryKeyForm = (k: string): string => k.toLowerCase().replace(/[_-]/g, '');
/**
 * Query keys that make many servers and frameworks treat a request as another HTTP method (`_method`, `X-HTTP-Method`,
 * `x-http-method-override`, `X_Method_Override`, …), in their alias form (queryKeyForm). A route may neither allow nor
 * force one (query_key_forbidden at compile time), and a request carrying one in any spelling or encoding is refused
 * (query_method_override), so the method checked is the method the provider acts on (plan §2.12).
 */
export const METHOD_OVERRIDE_QUERY_KEYS: ReadonlySet<string> = new Set(['method', 'httpmethod', 'xhttpmethod', 'xhttpmethodoverride', 'xmethodoverride']);
/**
 * The caller headers the DAV adapter can carry, lowercase, in its order: restated from src/gateway/handles.ts
 * DAV_HEADER_SPELLING (the checker imports no handle code, so the handles stay out of what it loads);
 * test/unit/gateway/constants-tied.test.ts ties the two.
 */
export const DAV_CALLER_HEADERS: readonly string[] = freeze(['depth', 'content-type', 'if-match', 'if-none-match', 'prefer']);
/**
 * The header allowlist per endpoint auth kind (plan §2.12; B-N1): the only names a route of such an endpoint may list.
 * `basic`: the five DAV names; `bearer`: none (the vault's raw request carries no caller header; a bearer write route's
 * content type is fixed by its `bodyType`, and PUT and DELETE never compile there: the reviewed bearer write rule,
 * BEARER_WRITE_METHODS); `custom` and `none`: none until those transports are designed.
 * FORBIDDEN_HEADERS still applies first, as a second line of defence.
 */
export const CALLER_HEADERS_BY_AUTH: ReadonlyMap<string, ReadonlySet<string>> = new Map<string, ReadonlySet<string>>([
  ['basic', new Set(DAV_CALLER_HEADERS)], ['bearer', new Set<string>()], ['custom', new Set<string>()], ['none', new Set<string>()],
]);
/**
 * Connector ids a declaration may not use: the first segments of today's bare cache keys (`dav:caldav`, `dav:carddav`,
 * `mail:folders`; src/state/state-keys.ts LEGACY_CACHE_KEYS). The handles namespace a connector's cache key as
 * `<connector>:<key>`, so a connector `dav` writing `caldav` would otherwise name the bare legacy key that today's DAV
 * discovery reads. Restated (this module imports no storage code); test/unit/gateway/constants-tied.test.ts ties it.
 */
export const RESERVED_CONNECTOR_IDS: ReadonlySet<string> = new Set(['dav', 'mail']);

/**
 * Header names a connector can never set nor list: credentials and cookies, the host, framing and hop-by-hop headers,
 * the user agent egress pins, proxy/forwarding headers and method overrides.
 */
export const FORBIDDEN_HEADERS: ReadonlySet<string> = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'cookie2', 'set-cookie', 'host', 'content-length', 'transfer-encoding',
  'connection', 'keep-alive', 'upgrade', 'te', 'trailer', 'expect', 'proxy-connection', 'user-agent', 'forwarded',
  'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'x-http-method-override', 'x-http-method',
  'x-method-override', 'cf-connecting-ip', 'cf-ipcountry', 'cf-ray', 'cf-visitor', 'cf-worker',
]);

const ROUTE_KEYS: ReadonlySet<string> = new Set(['name', 'method', 'path', 'class', 'query', 'headers', 'maxBodyBytes', 'maxResponseBytes',
  'inspect', 'item', 'owner', 'snapshot', 'requiresSnapshot', 'overwrites', 'conditional', 'encodedSlash', 'bodyType']);
const ENDPOINT_KEYS: ReadonlySet<string> = new Set(['name', 'host', 'alsoHosts', 'extraHostsSetting', 'auth', 'secretHeaders', 'routes']);

// =====================================================================================================================
// Compile problems

export const COMPILE_PROBLEM_CODES = [
  'declaration_malformed', 'connector_id_invalid', 'connector_id_reserved', 'auth_invalid', 'limits_invalid', 'egress_invalid', 'too_many_endpoints',
  'too_many_routes', 'mail_host_pattern', 'smtp_ports_invalid', 'port_setting_invalid',
  'endpoint_malformed', 'endpoint_unknown_field', 'endpoint_name_invalid', 'endpoint_name_duplicate', 'endpoint_auth_invalid',
  'endpoint_auth_mismatch', 'basic_without_http_basic', 'secret_headers_not_custom', 'secret_header_invalid',
  'secret_header_forbidden', 'entry_host_pattern', 'also_hosts_invalid', 'extra_hosts_setting_invalid', 'routes_invalid',
  'route_malformed', 'route_unknown_field', 'route_name_invalid', 'route_name_duplicate', 'route_method_invalid',
  'route_class_invalid', 'route_class_mismatch', 'post_route_unreviewed', 'route_path_invalid', 'query_malformed', 'query_key_invalid',
  'query_key_duplicate', 'query_key_forbidden', 'forced_kind_invalid', 'forced_key_allowed', 'headers_malformed',
  'header_name_invalid', 'header_duplicate', 'header_forbidden', 'header_auth_disallowed', 'body_limit_invalid', 'body_not_allowed',
  'response_limit_invalid', 'inspector_id_invalid', 'capture_unknown', 'snapshot_invalid', 'snapshot_shape',
  'requires_snapshot_captures', 'requires_snapshot_read_route', 'overwrites_without_snapshot', 'conditional_invalid',
  'conditional_binding', 'conditional_headers', 'overwrites_unconditional', 'conditional_missing', 'requires_snapshot_missing',
  'overwrites_missing', 'route_overlap', 'route_overlap_undecided',
  'encoded_slash_capture_unknown', 'encoded_slash_not_bearer', 'encoded_slash_class',
  // S2, the reviewed bearer write rule (BEARER_WRITE_METHODS).
  'bearer_method_forbidden', 'write_route_uninspected', 'patch_route_not_flag_only', 'body_type_missing', 'body_type_invalid',
  'body_type_unexpected', 'body_type_limit',
] as const;
export type CompileProblemCode = (typeof COMPILE_PROBLEM_CODES)[number] | HostProblemCode;

/** One problem: a closed code, the declared names it concerns (only when valid), and the dialect or host detail. */
export interface CompileProblem {
  readonly code: CompileProblemCode;
  readonly endpoint?: string;
  readonly route?: string;
  /** route_overlap: the other route. */
  readonly other?: string;
  /** route_path_invalid / host_label_pattern_invalid: the dialect code. */
  readonly pattern?: PatternProblemCode;
  /** Which host of an endpoint: 'entry', 'also', or 'imap' / 'smtp'. */
  readonly host?: 'entry' | 'also' | 'imap' | 'smtp';
}

/** Opaque handle of a compiled declaration; the checker itself is held privately and cannot be altered. */
export interface CompiledManifest {
  readonly id: string;
  readonly endpoints: readonly string[];
  readonly routes: readonly string[];
}
export type CompileResult =
  | { readonly ok: true; readonly manifest: CompiledManifest }
  | { readonly ok: false; readonly problems: readonly CompileProblem[] };

interface CRoute {
  readonly name: string;
  readonly endpoint: string;
  readonly method: HttpMethod;
  readonly cls: RouteClass;
  readonly pattern: CompiledPattern;
  readonly allowed: ReadonlySet<string>;
  readonly allowedLower: ReadonlySet<string>;
  readonly forced: readonly (readonly [string, ForcedQuery])[];
  readonly forcedLower: ReadonlySet<string>;
  readonly headers: ReadonlySet<string>;
  /** null: no body allowed. */
  readonly maxBodyBytes: number | null;
  readonly maxResponseBytes: number;
  readonly inspect: string | null;
  readonly item: string | null;
  readonly owner: string | null;
  readonly snapshot: SnapshotSpec | null;
  readonly requiresSnapshot: boolean;
  readonly overwrites: boolean;
  readonly conditional: RouteConditional | null;
  /** Amendment A-M15: each `encodedSlash` capture with the index of the pathname segment it occupies (in
   *  `pathname.split('/')`); empty when the route declares none (then no `%2F` is ever accepted on it). */
  readonly slashSegments: readonly (readonly [string, number])[];
  /** The route's path pattern with ASCII letters folded (foldedPattern), for the encoded-slash rule's sibling-route
   *  comparison; only on routes of `bearer` endpoints (the only ones that may declare `encodedSlash`), else null. */
  readonly folded: CompiledPattern | null;
  /** S2: the body kind of a bearer write route (BEARER_WRITE_METHODS), else null. */
  readonly bodyType: RouteBodyType | null;
  /** S2: the route's path source, for the encoded-slash rule's same-resource exception (encodedSlashRule). */
  readonly source: string;
}
interface CEndpoint {
  readonly name: string;
  readonly auth: EndpointAuth;
  readonly entry: CompiledHost;
  readonly also: readonly CompiledHost[];
  readonly extras: string | null;
}
interface ManifestInternals {
  readonly id: string;
  readonly publicHostname: string;
  readonly endpoints: ReadonlyMap<string, CEndpoint>;
  readonly routes: ReadonlyMap<string, CRoute>;
  readonly imap: CompiledHost | null;
  readonly smtp: CompiledHost | null;
}
const MANIFESTS = newWeakMap<CompiledManifest, ManifestInternals>();

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !isArray(v);
const own = (o: Record<string, unknown>, k: string): unknown => (hasOwnProperty(o, k) ? o[k] : undefined);
const isInt = (v: unknown, lo: number, hi: number): v is number => typeof v === 'number' && isInteger(v) && v >= lo && v <= hi;
/** Own enumerable keys whose value is not undefined. */
const definedKeys = (o: Record<string, unknown>): string[] => keys(o).filter((k) => o[k] !== undefined);
/** Captured Map.prototype.get on one of this module's own (genuine, read-only typed) Maps. */
const lookup = <K, V>(m: ReadonlyMap<K, V>, k: K): V | undefined => mapGet(m as Map<K, V>, k);

/**
 * Compiles a connector declaration into an immutable checker, or lists every problem (closed codes, declared names
 * only, never a pattern or value). `publicHostname` is the gateway's parsed PUBLIC_HOSTNAME ('' when unknown); hosts at
 * or under it are refused. Never throws.
 */
export function compileManifest(decl: ConnectorManifestDecl | unknown, publicHostname: string): CompileResult {
  const problems: CompileProblem[] = [];
  let internals: ManifestInternals | null = null;
  try {
    internals = compileInto(decl, typeof publicHostname === 'string' ? publicHostname : '', problems);
  } catch {
    problems.push({ code: 'declaration_malformed' });
  }
  if (problems.length > 0 || internals === null) {
    if (problems.length === 0) problems.push({ code: 'declaration_malformed' });
    return freeze({ ok: false, problems: freeze(problems.map((p) => freeze({ ...p }))) });
  }
  const manifest: CompiledManifest = freeze({
    id: internals.id,
    endpoints: freeze([...internals.endpoints.keys()]),
    routes: freeze([...internals.routes.keys()]),
  });
  weakMapSet(MANIFESTS, manifest, internals);
  return freeze({ ok: true, manifest });
}

function compileInto(decl: unknown, publicHostname: string, problems: CompileProblem[]): ManifestInternals | null {
  if (!isObj(decl)) {
    problems.push({ code: 'declaration_malformed' });
    return null;
  }
  const id = own(decl, 'id');
  if (typeof id !== 'string' || !regExpTest(CONNECTOR_ID_RE, id)) problems.push({ code: 'connector_id_invalid' });
  else if (setHas(RESERVED_CONNECTOR_IDS, id)) problems.push({ code: 'connector_id_reserved' });

  // Auth
  const auth = own(decl, 'auth');
  let authKind: 'password' | 'oauth2' | 'custom' | null = null;
  let httpBasic = false;
  if (isObj(auth)) {
    const kind = own(auth, 'kind');
    if (kind === 'password') {
      const protocols = own(auth, 'protocols');
      if (isArray(protocols) && protocols.every((p) => p === 'imap' || p === 'smtp' || p === 'http-basic')) {
        authKind = 'password';
        httpBasic = protocols.includes('http-basic');
      }
    } else if (kind === 'oauth2') {
      const provider = own(auth, 'provider');
      if ((provider === 'microsoft' || provider === 'google') && isObj(own(auth, 'scopes'))) authKind = 'oauth2';
    } else if (kind === 'custom') {
      const slots = own(auth, 'slots');
      if (isArray(slots) && slots.every((s) => typeof s === 'string' && regExpTest(SLOT_RE, s))) authKind = 'custom';
    }
  }
  if (authKind === null) problems.push({ code: 'auth_invalid' });

  // Limits
  const limits = own(decl, 'limits');
  const defaultResponse = isObj(limits) ? own(limits, 'maxResponseBytes') : undefined;
  // The request ceiling (requests in flight per binding) is an integer 1 to 8, as the contract's LimitsDecl.concurrency
  // types it (amended from 1 to 4).
  // The per-call request ceiling (requests one connector instance may have accepted for sending), when declared, is an
  // integer 1 to 1 000 (the contract's LimitsDecl.requestsPerCall; optional until the calendar and contacts steps).
  const perCall = isObj(limits) ? own(limits, 'requestsPerCall') : undefined;
  if (!isObj(limits) || !isInt(defaultResponse, 1, MAX_RESPONSE_LIMIT) || !isInt(own(limits, 'requestMs'), 1, 30_000)
    || !isInt(own(limits, 'concurrency'), 1, 8) || (perCall !== undefined && !isInt(perCall, 1, 1_000))) {
    problems.push({ code: 'limits_invalid' });
  }
  const responseCeiling = isInt(defaultResponse, 1, MAX_RESPONSE_LIMIT) ? defaultResponse : 1;

  // Egress
  const egress = own(decl, 'egress');
  if (!isObj(egress)) {
    problems.push({ code: 'egress_invalid' });
    return null;
  }
  const mailHost = (v: unknown, which: 'imap' | 'smtp'): CompiledHost | null => {
    const r = compileHostDecl(v, publicHostname);
    if (!r.ok) {
      problems.push({ code: r.code, host: which, ...(r.pattern !== undefined ? { pattern: r.pattern } : {}) });
      return null;
    }
    if (r.host.kind === 'pattern') {
      problems.push({ code: 'mail_host_pattern', host: which });
      return null;
    }
    return r.host;
  };
  let imap: CompiledHost | null = null;
  let smtp: CompiledHost | null = null;
  const imapDecl = own(egress, 'imap');
  if (imapDecl !== undefined) {
    if (!isObj(imapDecl)) problems.push({ code: 'egress_invalid' });
    else imap = mailHost(own(imapDecl, 'host'), 'imap');
  }
  const smtpDecl = own(egress, 'smtp');
  if (smtpDecl !== undefined) {
    if (!isObj(smtpDecl)) {
      problems.push({ code: 'egress_invalid' });
    } else {
      smtp = mailHost(own(smtpDecl, 'host'), 'smtp');
      const ports = own(smtpDecl, 'ports');
      // The duplicate test stays on the live Set: at most two ports, each already required to be 465 or 587.
      if (!isArray(ports) || ports.length === 0 || ports.length > 2 || new Set(ports).size !== ports.length
        || !ports.every((p) => p === 465 || p === 587)) problems.push({ code: 'smtp_ports_invalid' });
      const ps = own(smtpDecl, 'portSetting');
      if (ps !== undefined && (typeof ps !== 'string' || !regExpTest(SETTING_NAME_RE, ps))) problems.push({ code: 'port_setting_invalid' });
    }
  }

  const http = own(egress, 'http');
  const endpoints = newMap<string, CEndpoint>();
  const routes = newMap<string, CRoute>();
  const seenRouteNames = newSet<string>();
  const seenEndpointNames = newSet<string>();
  if (http !== undefined && !isArray(http)) {
    problems.push({ code: 'egress_invalid' });
  } else if (isArray(http)) {
    if (http.length > MAX_ENDPOINTS) problems.push({ code: 'too_many_endpoints' });
    let total = 0;
    for (const ep of http as unknown[]) {
      const compiled = compileEndpoint(ep, { authKind, httpBasic, publicHostname, responseCeiling, problems, seenRouteNames, seenEndpointNames });
      if (compiled === null) continue;
      total += compiled.routes.length;
      mapSet(endpoints, compiled.endpoint.name, compiled.endpoint);
      for (const r of compiled.routes) mapSet(routes, r.name, r);
    }
    if (total > MAX_ROUTES) problems.push({ code: 'too_many_routes' });
  }
  if (problems.length > 0 || typeof id !== 'string') return null;
  return freeze({ id, publicHostname, endpoints, routes, imap, smtp });
}

interface EndpointCx {
  readonly authKind: 'password' | 'oauth2' | 'custom' | null;
  readonly httpBasic: boolean;
  readonly publicHostname: string;
  readonly responseCeiling: number;
  readonly problems: CompileProblem[];
  readonly seenRouteNames: Set<string>;
  readonly seenEndpointNames: Set<string>;
}

function compileEndpoint(ep: unknown, cx: EndpointCx): { endpoint: CEndpoint; routes: CRoute[] } | null {
  const { problems } = cx;
  if (!isObj(ep)) {
    problems.push({ code: 'endpoint_malformed' });
    return null;
  }
  const rawName = own(ep, 'name');
  const name = typeof rawName === 'string' && regExpTest(NAME_RE, rawName) ? rawName : null;
  const at = name === null ? {} : { endpoint: name };
  const before = problems.length;
  if (name === null) problems.push({ code: 'endpoint_name_invalid' });
  else if (setHas(cx.seenEndpointNames, name)) problems.push({ code: 'endpoint_name_duplicate', ...at });
  else setAdd(cx.seenEndpointNames, name);
  if (definedKeys(ep).some((k) => !setHas(ENDPOINT_KEYS, k))) problems.push({ code: 'endpoint_unknown_field', ...at });

  const auth = own(ep, 'auth');
  if (typeof auth !== 'string' || !setHas(ENDPOINT_AUTHS, auth)) {
    problems.push({ code: 'endpoint_auth_invalid', ...at });
  } else if ((auth === 'bearer' && cx.authKind !== 'oauth2') || (auth === 'basic' && cx.authKind !== 'password')
    || (auth === 'custom' && cx.authKind !== 'custom')) {
    problems.push({ code: 'endpoint_auth_mismatch', ...at });
  } else if (auth === 'basic' && !cx.httpBasic) {
    problems.push({ code: 'basic_without_http_basic', ...at });
  }
  const secretHeaders = own(ep, 'secretHeaders');
  if (secretHeaders !== undefined) {
    if (auth !== 'custom') problems.push({ code: 'secret_headers_not_custom', ...at });
    if (!isArray(secretHeaders) || secretHeaders.length > MAX_HEADERS) {
      problems.push({ code: 'secret_header_invalid', ...at });
    } else {
      for (const h of secretHeaders as unknown[]) {
        if (typeof h !== 'string' || !regExpTest(HEADER_NAME_RE, h)) problems.push({ code: 'secret_header_invalid', ...at });
        else if (setHas(FORBIDDEN_HEADERS, h)) problems.push({ code: 'secret_header_forbidden', ...at });
      }
    }
  }

  // Hosts
  let entry: CompiledHost | null = null;
  const e = compileHostDecl(own(ep, 'host'), cx.publicHostname);
  if (!e.ok) problems.push({ code: e.code, host: 'entry', ...at, ...(e.pattern !== undefined ? { pattern: e.pattern } : {}) });
  else if (e.host.kind === 'pattern') problems.push({ code: 'entry_host_pattern', host: 'entry', ...at });
  else entry = e.host;
  const also: CompiledHost[] = [];
  const alsoDecl = own(ep, 'alsoHosts');
  if (alsoDecl !== undefined) {
    if (!isArray(alsoDecl) || alsoDecl.length > 16) {
      problems.push({ code: 'also_hosts_invalid', ...at });
    } else {
      for (const h of alsoDecl as unknown[]) {
        const r = compileHostDecl(h, cx.publicHostname);
        if (!r.ok) problems.push({ code: r.code, host: 'also', ...at, ...(r.pattern !== undefined ? { pattern: r.pattern } : {}) });
        else also.push(r.host);
      }
    }
  }
  const extras = own(ep, 'extraHostsSetting');
  if (extras !== undefined && (typeof extras !== 'string' || !regExpTest(SETTING_NAME_RE, extras))) problems.push({ code: 'extra_hosts_setting_invalid', ...at });

  // Routes. The header allowlist of the endpoint's auth kind; an unknown kind (already endpoint_auth_invalid) allows none.
  const callerHeaders: ReadonlySet<string> = (typeof auth === 'string' ? lookup(CALLER_HEADERS_BY_AUTH, auth) : undefined) ?? newSet<string>();
  const rawRoutes = own(ep, 'routes');
  const compiled: CRoute[] = [];
  if (!isArray(rawRoutes) || rawRoutes.length > MAX_ROUTES_PER_ENDPOINT) {
    problems.push({ code: 'routes_invalid', ...at });
  } else {
    for (const r of rawRoutes as unknown[]) {
      const c = compileRoute(r, name ?? '', callerHeaders, cx, auth);
      if (c !== null) compiled.push(c);
    }
    overlapProblems(compiled, at, problems);
  }
  if (problems.length > before || name === null || entry === null || typeof auth !== 'string') return null;
  const endpoint: CEndpoint = freeze({
    name, auth: auth as EndpointAuth, entry, also: freeze(also), extras: typeof extras === 'string' ? extras : null,
  });
  return { endpoint, routes: compiled };
}

function compileRoute(r: unknown, endpoint: string, callerHeaders: ReadonlySet<string>, cx: EndpointCx, auth: unknown): CRoute | null {
  const { problems } = cx;
  if (!isObj(r)) {
    problems.push({ code: 'route_malformed', ...(endpoint !== '' ? { endpoint } : {}) });
    return null;
  }
  const rawName = own(r, 'name');
  const name = typeof rawName === 'string' && regExpTest(NAME_RE, rawName) ? rawName : null;
  const at = { ...(endpoint !== '' ? { endpoint } : {}), ...(name !== null ? { route: name } : {}) };
  const before = problems.length;
  const p = (code: CompileProblemCode, extra: Partial<CompileProblem> = {}): void => { problems.push({ code, ...at, ...extra }); };

  if (name === null) p('route_name_invalid');
  else if (setHas(cx.seenRouteNames, name)) p('route_name_duplicate');
  else setAdd(cx.seenRouteNames, name);
  if (definedKeys(r).some((k) => !setHas(ROUTE_KEYS, k))) p('route_unknown_field');

  const method = own(r, 'method');
  const methodOk = typeof method === 'string' && setHas(METHODS, method);
  if (!methodOk) p('route_method_invalid');
  // The reviewed bearer write rule (S2, BEARER_WRITE_METHODS) for bearer endpoints. Everywhere else no POST route
  // compiles, in any class (plan §2.12): post_route_unreviewed, unchanged.
  const bearer = auth === 'bearer';
  const bearerWrite = bearer && methodOk && setHas(BEARER_WRITE_METHODS, method);
  if (methodOk && method === 'POST' && !bearer) p('post_route_unreviewed');
  if (bearer && methodOk && setHas(BEARER_FORBIDDEN_METHODS, method)) p('bearer_method_forbidden');
  const cls = own(r, 'class');
  if (cls !== 'read' && cls !== 'write') p('route_class_invalid');
  else if (methodOk && setHas(WRITE_METHODS, method) && cls !== 'write') p('route_class_mismatch');

  const pc = compilePattern(own(r, 'path'), 'path');
  if (!pc.ok) p('route_path_invalid', { pattern: pc.code });
  const captures = pc.ok ? pc.pattern.captures : [];

  // Encoded slash (amendment A-M15): the captures inside which an uppercase `%2F` is accepted (a provider id that
  // contains '/', through encodeURIComponent). A list of 1 to 8 distinct names (MAX_CAPTURES, hosts.ts), else
  // route_malformed; only on a `bearer` endpoint (encoded_slash_not_bearer: DAV and every other kind never accept one);
  // each name a capture of this route's path (encoded_slash_capture_unknown); each capture a WHOLE path segment at a
  // fixed index whose classes all admit '%' (encoded_slash_class, wholeSegmentOf below).
  const es = own(r, 'encodedSlash');
  const slashSegments: (readonly [string, number])[] = [];
  if (es !== undefined) {
    if (!isArray(es) || es.length === 0 || es.length > 8 || !es.every((n) => typeof n === 'string')
      || es.some((n, i) => es.indexOf(n) !== i)) {
      p('route_malformed');
    } else {
      if (auth !== 'bearer') p('encoded_slash_not_bearer');
      const src = own(r, 'path');
      for (const n of es as string[]) {
        if (!captures.includes(n)) {
          // A path that did not compile is already route_path_invalid; its names cannot be judged.
          if (pc.ok) p('encoded_slash_capture_unknown');
          continue;
        }
        const seg = typeof src === 'string' ? wholeSegmentOf(src, n) : null;
        if (seg === null) p('encoded_slash_class');
        else slashSegments.push(freeze([n, seg] as const));
      }
    }
  }

  // Query
  const allowed = newSet<string>();
  const allowedLower = newSet<string>();
  const forced: [string, ForcedQuery][] = [];
  const forcedLower = newSet<string>();
  const query = own(r, 'query');
  if (query !== undefined) {
    if (!isObj(query) || definedKeys(query).some((k) => k !== 'allowed' && k !== 'forced')) {
      p('query_malformed');
    } else {
      const a = own(query, 'allowed');
      if (!isArray(a) || a.length > MAX_QUERY_PAIRS) {
        p('query_malformed');
      } else {
        for (const k of a as unknown[]) {
          if (typeof k !== 'string' || !regExpTest(QUERY_KEY_RE, k)) { p('query_key_invalid'); continue; }
          const lower = k.toLowerCase();
          const form = queryKeyForm(k);
          if (setHas(CORE_QUERY_KEYS, form) || setHas(METHOD_OVERRIDE_QUERY_KEYS, form)) { p('query_key_forbidden'); continue; }
          if (setHas(allowedLower, lower)) { p('query_key_duplicate'); continue; }
          setAdd(allowed, k);
          setAdd(allowedLower, lower);
        }
      }
      const f = own(query, 'forced');
      if (f !== undefined) {
        if (!isObj(f)) {
          p('query_malformed');
        } else {
          for (const k of keys(f)) {
            const kind = f[k];
            if (!regExpTest(QUERY_KEY_RE, k)) { p('query_key_invalid'); continue; }
            if (setHas(METHOD_OVERRIDE_QUERY_KEYS, queryKeyForm(k))) { p('query_key_forbidden'); continue; }
            if (typeof kind !== 'string' || !setHas(FORCED_KINDS, kind)) { p('forced_kind_invalid'); continue; }
            const lower = k.toLowerCase();
            if (setHas(allowedLower, lower)) { p('forced_key_allowed'); continue; }
            if (setHas(forcedLower, lower)) { p('query_key_duplicate'); continue; }
            forced.push([k, kind as ForcedQuery]);
            setAdd(forcedLower, lower);
          }
        }
      }
    }
  }

  // Headers: FORBIDDEN_HEADERS first (the second line of defence), then the allowlist of the endpoint's auth kind.
  const headers = newSet<string>();
  const hdrs = own(r, 'headers');
  if (hdrs !== undefined) {
    if (!isArray(hdrs) || hdrs.length > MAX_HEADERS) {
      p('headers_malformed');
    } else {
      for (const h of hdrs as unknown[]) {
        if (typeof h !== 'string' || !regExpTest(HEADER_NAME_RE, h)) p('header_name_invalid');
        else if (setHas(FORBIDDEN_HEADERS, h)) p('header_forbidden');
        else if (!setHas(callerHeaders, h)) p('header_auth_disallowed');
        else if (setHas(headers, h)) p('header_duplicate');
        else setAdd(headers, h);
      }
    }
  }

  // Body and response limits
  const mb = own(r, 'maxBodyBytes');
  let maxBodyBytes: number | null = null;
  if (mb !== undefined) {
    if (!isInt(mb, 0, MAX_BODY_LIMIT)) p('body_limit_invalid');
    else if (mb > 0 && methodOk && setHas(BODYLESS, method)) p('body_not_allowed');
    else if (mb > 0) maxBodyBytes = mb;
  }
  const mr = own(r, 'maxResponseBytes');
  if (mr !== undefined && !isInt(mr, 1, cx.responseCeiling)) p('response_limit_invalid');
  const inspect = own(r, 'inspect');
  if (inspect !== undefined && (typeof inspect !== 'string' || !regExpTest(INSPECTOR_ID_RE, inspect))) p('inspector_id_invalid');

  // The bearer write rule's body kind and inspector (BEARER_WRITE_METHODS). `bodyType` is required on a bearer POST or
  // PATCH and refused anywhere else; 'empty' takes no body limit, 'json' and 'mime-base64' a positive one.
  const bt = own(r, 'bodyType');
  let bodyType: RouteBodyType | null = null;
  if (bt !== undefined) {
    if (typeof bt !== 'string' || !setHas(ROUTE_BODY_TYPES, bt)) p('body_type_invalid');
    else if (!bearerWrite) p('body_type_unexpected');
    else bodyType = bt as RouteBodyType;
  }
  if (bearerWrite) {
    if (bt === undefined) p('body_type_missing');
    if (inspect === undefined) p('write_route_uninspected');
    else if (method === 'PATCH' && typeof inspect === 'string' && !setHas(BEARER_FLAG_ONLY_INSPECTORS, inspect)) p('patch_route_not_flag_only');
    if (bodyType === 'empty' && maxBodyBytes !== null) p('body_type_limit');
    if ((bodyType === 'json' || bodyType === 'mime-base64') && maxBodyBytes === null) p('body_type_limit');
  }

  // Captures, snapshot, conditional
  const item = own(r, 'item');
  const owner = own(r, 'owner');
  for (const c of [item, owner]) if (c !== undefined && (typeof c !== 'string' || !captures.includes(c))) p('capture_unknown');
  const rs = own(r, 'requiresSnapshot');
  const ow = own(r, 'overwrites');
  if ((rs !== undefined && typeof rs !== 'boolean') || (ow !== undefined && typeof ow !== 'boolean')) p('route_malformed');
  const requiresSnapshot = rs === true;
  const overwrites = ow === true;
  const snap = own(r, 'snapshot');
  let snapshot: SnapshotSpec | null = null;
  if (snap !== undefined) {
    snapshot = snapshotSpec(snap);
    if (snapshot === null) p('snapshot_invalid');
    else if (method !== 'GET' || cls !== 'read' || item === undefined || requiresSnapshot || overwrites
      || (snapshot.owner === 'path' && owner === undefined)) p('snapshot_shape');
  }
  if (requiresSnapshot) {
    if (item === undefined || owner === undefined) p('requires_snapshot_captures');
    if (cls !== 'write') p('requires_snapshot_read_route');
  }
  if (overwrites && !requiresSnapshot) p('overwrites_without_snapshot');
  const cond = own(r, 'conditional');
  let conditional: RouteConditional | null = null;
  if (cond !== undefined) {
    if (cond !== 'create' && cond !== 'match') {
      p('conditional_invalid');
    } else {
      conditional = cond;
      if (cond === 'create' && (method !== 'PUT' || requiresSnapshot || overwrites)) p('conditional_binding');
      if (cond === 'match' && (!(method === 'PUT' || method === 'PATCH' || method === 'DELETE') || !requiresSnapshot)) p('conditional_binding');
      const need = cond === 'create' ? 'if-none-match' : 'if-match';
      const opposite = cond === 'create' ? 'if-match' : 'if-none-match';
      if (!setHas(headers, need) || setHas(headers, opposite)) p('conditional_headers');
    }
  }
  if (overwrites && (method === 'PUT' || method === 'DELETE' || method === 'PATCH') && conditional !== 'match') p('overwrites_unconditional');
  // Destructive methods (review finding B-F1): the protection never depends on a flag the author sets about their own
  // route. DELETE and PATCH are always `conditional: 'match'` + `requiresSnapshot` + `overwrites`; a PUT is always
  // conditional: 'create' (no snapshot, no overwrite: the server refuses to replace an existing item) or 'match' (with
  // both). A missing field is its own closed code; a contradictory one is conditional_binding (above). Not on a bearer
  // endpoint: there PUT and DELETE never compile and a PATCH is held to the bearer write rule instead.
  if (!bearer && (method === 'PUT' || method === 'PATCH' || method === 'DELETE')) {
    if (cond === undefined) p('conditional_missing');
    const bound = method !== 'PUT' || cond === 'match';
    if (bound && !requiresSnapshot) p('requires_snapshot_missing');
    if (bound && !overwrites) p('overwrites_missing');
  }

  if (problems.length > before || name === null || !pc.ok || !methodOk || (cls !== 'read' && cls !== 'write')) return null;
  return freeze({
    name, endpoint, method: method as HttpMethod, cls, pattern: pc.pattern,
    allowed, allowedLower, forced: freeze(forced.map((x) => freeze(x))), forcedLower, headers, maxBodyBytes,
    maxResponseBytes: typeof mr === 'number' ? mr : cx.responseCeiling,
    inspect: typeof inspect === 'string' ? inspect : null,
    item: typeof item === 'string' ? item : null, owner: typeof owner === 'string' ? owner : null,
    snapshot, requiresSnapshot, overwrites, conditional, slashSegments: freeze(slashSegments),
    folded: auth === 'bearer' ? foldedPattern(own(r, 'path') as string) : null,
    bodyType,
    source: own(r, 'path') as string,
  });
}

/** The index of the `]` closing the class that opens at `src[i]` (escapes skipped), or -1. */
function classEnd(src: string, i: number): number {
  for (let k = i + 1; k < src.length; k++) {
    if (src[k] === '\\') { k++; continue; }
    if (src[k] === ']') return k;
  }
  return -1;
}

const isAsciiLetter = (c: string | undefined): c is string => c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
const otherCase = (c: string): string => (c >= 'a' && c <= 'z' ? c.toUpperCase() : c.toLowerCase());

/**
 * The body of the class `[body]` (a class of a path pattern that COMPILED) with ASCII letters folded. A plain class
 * gains the other case of every letter it lists (a letter range gains the other-case range), so it accepts
 * X ∪ other-case(X). A negated class `[^X]` is rebuilt as `[^Y]`, Y being X without each letter whose other case X does
 * not also list, so it accepts the complement of (X ∩ other-case(X)), which is again X's complement ∪ its other-case
 * image. Escapes (`\d` and identity escapes of non-letters) and digit ranges are kept as written. The class syntax is the
 * dialect's (hosts.ts Parser.charClass): an item is an escape, a range `a-z` / `A-Z` / `0-9` between two plain
 * characters of the same kind, or one character.
 */
function foldedClassBody(body: string): string {
  const negated = body[0] === '^';
  const items: { readonly text: string; readonly letters: readonly string[] }[] = [];
  for (let j = negated ? 1 : 0; j < body.length;) {
    if (body[j] === '\\') {
      items.push({ text: body.slice(j, j + 2), letters: [] });
      j += 2;
    } else if (body[j + 1] === '-' && j + 2 < body.length) {
      const lo = body.charCodeAt(j);
      const hi = body.charCodeAt(j + 2);
      const letters: string[] = [];
      if (isAsciiLetter(body[j])) for (let k = lo; k <= hi; k++) letters.push(fromCharCode(k));
      items.push({ text: body.slice(j, j + 3), letters });
      j += 3;
    } else {
      // A lone '-' is written `\-`, so that no item placed next to it can form a range the original did not have.
      items.push({ text: body[j] === '-' ? '\\-' : body[j]!, letters: isAsciiLetter(body[j]) ? [body[j]!] : [] });
      j += 1;
    }
  }
  const listed = items.flatMap((x) => x.letters);
  if (!negated) return items.map((x) => x.text).join('') + listed.map(otherCase).join('');
  return `^${items.filter((x) => x.letters.length === 0).map((x) => x.text).join('')}${listed.filter((l) => listed.includes(otherCase(l))).join('')}`;
}

/**
 * The route's path pattern with ASCII letters folded, compiled; null when it does not compile (then the encoded-slash
 * rule refuses, fail closed). A literal letter `x` becomes the class `[xX]`; every class is folded by foldedClassBody;
 * escapes, group openers with their capture names, quantifiers and every other character are copied as written. A
 * literal and a one-letter class are one VM instruction each and a class stays one class, so the program has the same
 * shape and weight as the original and compiles whenever it does. Matches exactly the inputs that equal, up to ASCII
 * letter case, an input the original matches; in particular every input the original matches.
 */
function foldedPattern(src: string): CompiledPattern | null {
  let out = '';
  for (let i = 0; i < src.length;) {
    const c = src[i]!;
    if (c === '\\') {
      out += src.slice(i, i + 2);
      i += 2;
    } else if (c === '[') {
      const end = classEnd(src, i);
      if (end < 0) return null;
      out += `[${foldedClassBody(src.slice(i + 1, end))}]`;
      i = end + 1;
    } else if (src.startsWith('(?<', i)) {
      const close = src.indexOf('>', i);
      if (close < 0) return null;
      out += src.slice(i, close + 1);
      i = close + 1;
    } else {
      out += isAsciiLetter(c) ? `[${c}${otherCase(c)}]` : c;
      i += 1;
    }
  }
  const r = compilePattern(out, 'path');
  return r.ok ? r.pattern : null;
}

/**
 * The encoded_slash_class rule (amendment A-M15, as built). `src` is a path pattern that COMPILED and `name` one of its
 * captures. Returns the index (in `pathname.split('/')`) of the segment the capture occupies in every match, or null
 * when the capture is not eligible. Eligible exactly when:
 *  - it is a whole path segment: written right after a literal '/' and followed by a literal '/' or the end of the
 *    pattern (so it is never part of a segment, never next to another capture, and never inside a group);
 *  - its body has no group, no alternative and no '/' (so it never matches a raw '/'; the dialect already keeps '/' out
 *    of every class), and at least one class, every class admitting '%' (`\d` does not);
 *  - every '/' before it is a plain top-level literal with no quantifier (so its segment index is fixed).
 * Then the capture's span in a matched pathname is exactly that segment, which is what checkRequest relies on (the VM
 * reports capture strings, not offsets). In the dialect `<` appears only in a named group's opener, so the opener found
 * is the capture's.
 */
function wholeSegmentOf(src: string, name: string): number | null {
  const open = `(?<${name}>`;
  const at = src.indexOf(open);
  if (at <= 0 || src[at - 1] !== '/') return null;
  let depth = 0;
  let slashes = 0;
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
    if (depth !== 0 || next === '?' || next === '*' || next === '+' || next === '{') return null;
    slashes++;
  }
  if (depth !== 0) return null;
  let i = at + open.length;
  let classes = 0;
  for (;; i++) {
    const c = src[i];
    if (c === undefined) return null;
    if (c === ')') break;
    if (c === '(' || c === '|' || c === '/') return null;
    if (c === '\\') {
      if (src[i + 1] === '/' || src[i + 1] === 'd') return null;
      i++;
      continue;
    }
    if (c === '[') {
      const end = classEnd(src, i);
      if (end < 0) return null;
      const probe = compilePattern(`/${src.slice(i, end + 1)}`, 'path');
      if (!probe.ok || execPattern(probe.pattern, '/%').captures === null) return null;
      classes++;
      i = end;
    }
  }
  if (classes === 0) return null;
  const rest = src.slice(i + 1);
  if (rest !== '' && rest[0] !== '/' && !rest.startsWith('\\/')) return null;
  return slashes;
}

function pointerOrFixed(v: unknown, fixed: string): v is string | { json: string } {
  if (v === fixed) return true;
  if (!isObj(v) || definedKeys(v).join(',') !== 'json') return false;
  const j = own(v, 'json');
  return typeof j === 'string' && j.length <= 256 && regExpTest(JSON_POINTER_RE, j);
}

function snapshotSpec(v: unknown): SnapshotSpec | null {
  if (!isObj(v) || definedKeys(v).some((k) => k !== 'owner' && k !== 'etag' && k !== 'parse')) return null;
  const o = own(v, 'owner');
  const e = own(v, 'etag');
  const parse = own(v, 'parse');
  if (!pointerOrFixed(o, 'path') || !pointerOrFixed(e, 'header')) return null;
  if (parse !== undefined && (typeof parse !== 'string' || !regExpTest(INSPECTOR_ID_RE, parse))) return null;
  return freeze({
    owner: o === 'path' ? 'path' : freeze({ json: (o as { json: string }).json }),
    etag: e === 'header' ? 'header' : freeze({ json: (e as { json: string }).json }),
    ...(typeof parse === 'string' ? { parse } : {}),
  });
}

/**
 * Exactly-one-route semantics: two routes of one endpoint with the same method whose path languages intersect are a
 * problem, except (i) two plain reads (no inspector, no forced query; a snapshot read may overlap a plain read) and
 * (ii) a PUT pair of an unbound `conditional: 'create'` route and a snapshot-bound `conditional: 'match'` route, which
 * the request-time precondition-header check keeps apart.
 */
function overlapProblems(routes: readonly CRoute[], at: { endpoint?: string }, problems: CompileProblem[]): void {
  for (let i = 0; i < routes.length; i++) {
    for (let j = i + 1; j < routes.length; j++) {
      const a = routes[i]!;
      const b = routes[j]!;
      if (a.method !== b.method) continue;
      const meet = patternsIntersect(a.pattern, b.pattern);
      if (meet === false) continue;
      // A pair that may meet (true, or null: undecided within the budget) is allowed only in one of the two shapes.
      const plainRead = (x: CRoute): boolean => x.cls === 'read' && x.inspect === null && x.forced.length === 0;
      if (plainRead(a) && plainRead(b)) continue;
      const createOf = (x: CRoute): boolean => x.conditional === 'create' && !x.requiresSnapshot;
      const matchOf = (x: CRoute): boolean => x.conditional === 'match' && x.requiresSnapshot;
      if (a.method === 'PUT' && ((createOf(a) && matchOf(b)) || (createOf(b) && matchOf(a)))) continue;
      problems.push({ ...at, code: meet === null ? 'route_overlap_undecided' : 'route_overlap', route: b.name, other: a.name });
    }
  }
}

// =====================================================================================================================
// Binding settings

export interface BindProblem {
  readonly code: HostProblemCode | 'checker_unknown';
  readonly endpoint?: string;
  readonly host?: 'imap' | 'smtp';
}
/** Opaque handle of a checker bound to one binding's settings. */
export interface BoundChecker {
  readonly id: string;
}
export type BindResult =
  | { readonly ok: true; readonly checker: BoundChecker }
  | { readonly ok: false; readonly problems: readonly BindProblem[] };
interface BoundInternals {
  readonly m: ManifestInternals;
  readonly hosts: ReadonlyMap<string, HostSet>;
  readonly imap: string | null;
  readonly smtp: string | null;
}
const BOUND = newWeakMap<BoundChecker, BoundInternals>();

/**
 * Binds a compiled declaration to one binding's VALIDATED settings (the manifest schema's output): resolves the hosts
 * that settings name and the extras list. A setting-derived host must pass the same shape and owner-host rules as a
 * fixed one. Any problem → no checker. Never throws.
 */
export function bindSettings(compiled: CompiledManifest, settings: unknown): BindResult {
  const m = weakMapGet(MANIFESTS, compiled);
  if (m === undefined) return freeze({ ok: false, problems: freeze([freeze({ code: 'checker_unknown' as const })]) });
  const problems: BindProblem[] = [];
  const hosts = newMap<string, HostSet>();
  try {
    for (const ep of m.endpoints.values()) {
      const r = bindHostSet(ep.entry, ep.also, ep.extras, settings, m.publicHostname);
      if (r.ok) mapSet(hosts, ep.name, r.set);
      else problems.push({ code: r.code, endpoint: ep.name });
    }
    const mail = (h: CompiledHost | null, which: 'imap' | 'smtp'): string | null => {
      if (h === null) return null;
      const r = bindMailHost(h, settings, m.publicHostname);
      if (r.ok) return r.host;
      problems.push({ code: r.code, host: which });
      return null;
    };
    const imap = mail(m.imap, 'imap');
    const smtp = mail(m.smtp, 'smtp');
    if (problems.length > 0) return freeze({ ok: false, problems: freeze(problems.map((p) => freeze(p))) });
    const checker: BoundChecker = freeze({ id: m.id });
    weakMapSet(BOUND, checker, freeze({ m, hosts, imap, smtp }));
    return freeze({ ok: true, checker });
  } catch {
    return freeze({ ok: false, problems: freeze([freeze({ code: 'host_decl_invalid' as const })]) });
  }
}

/** Every exact host a bound checker reaches, per endpoint, and its IMAP/SMTP hosts (for the manifest-hosts test). */
export interface BoundHosts {
  readonly endpoints: Readonly<Record<string, { readonly entry: string; readonly exact: readonly string[]; readonly patterns: number }>>;
  readonly imap: string | null;
  readonly smtp: string | null;
}
export function boundHosts(checker: BoundChecker): BoundHosts | null {
  const b = weakMapGet(BOUND, checker);
  if (b === undefined) return null;
  const endpoints: Record<string, { entry: string; exact: readonly string[]; patterns: number }> = nullObject<Record<string, never>>();
  for (const [name, set] of b.hosts) endpoints[name] = freeze({ entry: set.entry, exact: set.exact, patterns: set.patterns.length });
  return freeze({ endpoints: freeze(endpoints), imap: b.imap, smtp: b.smtp });
}

/**
 * Whether `host` is one of the endpoint's hosts for this binding (exact, setting, extras or a label-pattern match),
 * each passing the owner-host rules. For redirect targets and DAV hrefs (SEC-76: every redirect re-validated). Returns
 * null when accepted, else the closed rule.
 */
export function checkHost(checker: BoundChecker, endpoint: string, host: unknown): HostRefusalRule | 'checker_unknown' | null {
  const b = weakMapGet(BOUND, checker);
  const set = b === undefined || typeof endpoint !== 'string' ? undefined : lookup(b.hosts, endpoint);
  if (set === undefined) return 'checker_unknown';
  try {
    return matchHost(set, host);
  } catch {
    return 'host_malformed';
  }
}

// =====================================================================================================================
// The request target (path plus optional query)

export const TARGET_RULES = [
  'path_not_string', 'path_too_long', 'path_control', 'path_non_ascii', 'path_fragment', 'path_backslash', 'path_char',
  'path_not_rooted', 'path_scheme_relative', 'path_percent_invalid', 'path_encoded_separator', 'path_encoded_dot',
  'path_double_encoding', 'path_noncanonical_escape', 'path_encoded_control', 'path_dot_segment', 'path_empty_segment',
  'query_empty', 'query_second_question', 'query_char', 'query_percent_invalid', 'query_encoded_control',
  'query_too_many', 'query_empty_pair', 'query_no_value', 'query_key_invalid',
] as const;
export type TargetRule = (typeof TARGET_RULES)[number];

/** A canonical target split into its parts; nothing is normalized (the parts concatenate back to the input). */
export interface ParsedTarget {
  readonly pathname: string;
  /** The raw query after '?', or null when there is none. */
  readonly query: string | null;
  /** Each `key=value` pair in order: the key DECODED (it must decode to a QUERY_KEY_RE key), the value raw. */
  readonly pairs: readonly (readonly [string, string])[];
  /** Only with the `encodedSlash` option (amendment A-M15): the offset in `pathname` of every uppercase `%2F` it
   *  tolerated, in order (empty when there is none). Absent without the option. */
  readonly encodedSlashes?: readonly number[];
}
/** parseTarget options. `encodedSlash`: tolerate an uppercase `%2F` in the pathname (and report where), for a route
 *  that declares `encodedSlash` captures; checkRequest then requires each one inside such a capture. `davLegacySpellings`:
 *  accept the legacy DAV path spellings R2 and R4 behind their guards (CheckOptions.davLegacySpellings, which is the only
 *  way checkRequest sets it: on routes of `basic` endpoints only). Absent: today's rules exactly. */
export interface TargetOptions { readonly encodedSlash?: boolean; readonly davLegacySpellings?: boolean }
export type TargetResult = { readonly ok: true; readonly target: ParsedTarget } | { readonly ok: false; readonly rule: TargetRule };

const PATH_CHARS: ReadonlySet<string> = new Set(PATH_ALPHABET);
/** The query alphabet: the path alphabet minus ';', which some servers read as a pair separator (parameter smuggling). */
const QUERY_CHARS: ReadonlySet<string> = new Set([...PATH_ALPHABET].filter((c) => c !== ';'));
const HEX = /^[0-9A-Fa-f]{2}$/;
/** An escape of an unreserved character (letters, digits, '-', '.', '_', '~'): never produced by a canonical encoder. */
const isUnreservedCode = (v: number): boolean => (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x5a) || (v >= 0x61 && v <= 0x7a)
  || v === 0x2d || v === 0x2e || v === 0x5f || v === 0x7e;

/**
 * Scans the escapes of `s`; returns the first problem class or null. With `legacy` (the opt-in legacy DAV spellings,
 * CheckOptions.davLegacySpellings) two path escapes are not refused here: an escaped unreserved character (R2) and an
 * escaped '%' (R4, which legacyPathRule then judges on the pathname decoded once). Every other rule is unchanged: '%2F',
 * '%5C' and '%2E' (in either case) are refused with or without it.
 */
function escapeProblem(s: string, part: 'path' | 'query', legacy = false): TargetRule | null {
  for (let i = s.indexOf('%'); i >= 0; i = s.indexOf('%', i + 1)) {
    const hex = s.slice(i + 1, i + 3);
    if (!regExpTest(HEX, hex)) return part === 'path' ? 'path_percent_invalid' : 'query_percent_invalid';
    const v = parseIntRadix(hex, 16);
    if (v < 0x20 || v === 0x7f) return part === 'path' ? 'path_encoded_control' : 'query_encoded_control';
    if (part === 'path') {
      if (v === 0x2f || v === 0x5c) return 'path_encoded_separator';
      if (v === 0x2e) return 'path_encoded_dot';
      if (v === 0x25 && !legacy) return 'path_double_encoding';
      if (isUnreservedCode(v) && !legacy) return 'path_noncanonical_escape';
    }
  }
  return null;
}

function decodes(s: string): boolean {
  return percentDecodeOrNull(s) !== null;
}

// ---- The legacy DAV spellings (CheckOptions.davLegacySpellings; C§23.7 R2/R4; decision 41 and the no-change rule) ----

/** The bytes `s` names: each escape its byte, every other character its code (callers pass ASCII text whose every '%'
 *  starts a valid escape: a pathname that passed the character and escape rules, or a capture of one, checked first). */
function escapedBytes(s: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) === 0x25) {
      out.push(parseIntRadix(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      out.push(s.charCodeAt(i));
    }
  }
  return out;
}

/** The value of one hexadecimal digit's character code, or -1. */
function hexDigit(c: number | undefined): number {
  if (c === undefined) return -1;
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x37;
  if (c >= 0x61 && c <= 0x66) return c - 0x57;
  return -1;
}

/** The length of the valid UTF-8 sequence that begins at `bytes[i]` (1 for ASCII), or 0 when none begins there (the
 *  shortest form only: no overlong form, no surrogate, nothing above U+10FFFF). */
function validSequenceLength(bytes: readonly number[], i: number): number {
  const b0 = bytes[i]!;
  if (b0 < 0x80) return 1;
  let n = 0;
  let lo = 0x80;
  let hi = 0xbf;
  if (b0 >= 0xc2 && b0 <= 0xdf) n = 2;
  else if (b0 >= 0xe0 && b0 <= 0xef) { n = 3; if (b0 === 0xe0) lo = 0xa0; if (b0 === 0xed) hi = 0x9f; }
  else if (b0 >= 0xf0 && b0 <= 0xf4) { n = 4; if (b0 === 0xf0) lo = 0x90; if (b0 === 0xf4) hi = 0x8f; }
  if (n === 0 || i + n > bytes.length) return 0;
  for (let k = 1; k < n; k++) {
    const b = bytes[i + k]!;
    if (b < (k === 1 ? lo : 0x80) || b > (k === 1 ? hi : 0xbf)) return 0;
  }
  return n;
}

/** `bytes[start..end)` decoded: each valid UTF-8 sequence its character; each byte that begins none becomes `invalid(b)`
 *  ('' drops it, as a decoder that strips invalid bytes does). */
function decodeBytes(bytes: readonly number[], start: number, end: number, invalid: (b: number) => string): string {
  let out = '';
  for (let i = start; i < end;) {
    const n = validSequenceLength(bytes, i);
    if (n === 0 || i + n > end) {
      out += invalid(bytes[i]!);
      i++;
      continue;
    }
    const b0 = bytes[i]!;
    let cp = n === 1 ? b0 : n === 2 ? b0 & 0x1f : n === 3 ? b0 & 0x0f : b0 & 0x07;
    for (let k = 1; k < n; k++) cp = cp * 64 + (bytes[i + k]! & 0x3f);
    out += cp > 0xffff ? fromCharCode(0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 0x3ff)) : fromCharCode(cp);
    i += n;
  }
  return out;
}

/** The length of the sequence a lead byte announces (C2 to DF: 2, E0 to EF: 3, F0 to F4: 4); 1 for any other byte. */
function announcedLength(b: number): number {
  return b >= 0xf0 && b <= 0xf4 ? 4 : b >= 0xe0 && b <= 0xef ? 3 : b >= 0xc2 && b <= 0xdf ? 2 : 1;
}

/** The code point a decoder that trusts the announced length and checks no continuation byte computes for the lead byte
 *  at `bytes[i]`: the lead's low bits, then the low six bits of each following byte it announces (whatever those bytes
 *  are, '/' included); -1 when `bytes[i]` announces no longer sequence or the path ends first. */
function lowBitsValue(bytes: readonly number[], i: number): number {
  const b0 = bytes[i]!;
  const n = announcedLength(b0);
  if (n === 1 || i + n > bytes.length) return -1;
  let cp = n === 2 ? b0 & 0x1f : n === 3 ? b0 & 0x0f : b0 & 0x07;
  for (let k = 1; k < n; k++) cp = cp * 64 + (bytes[i + k]! & 0x3f);
  return cp;
}

/** `bytes[start..end)` as a decoder reads them that, at a byte beginning no valid UTF-8 sequence, drops that byte and
 *  the bytes it announces (announcedLength; never past `end`): each valid sequence is its character. */
function dropAnnounced(bytes: readonly number[], start: number, end: number): string {
  let out = '';
  for (let i = start; i < end;) {
    const n = validSequenceLength(bytes, i);
    if (n === 0 || i + n > end) {
      i += announcedLength(bytes[i]!);
      continue;
    }
    out += decodeBytes(bytes, i, i + n, () => '');
    i += n;
  }
  return out;
}

/**
 * The guards of the legacy DAV spellings, run INSTEAD of the UTF-8 decode check, on a pathname that already passed every
 * character rule and escapeProblem with `legacy`. Null when acceptable, else the rule today's checker refuses such a path
 * with. On the bytes the pathname names (decoded once; a byte 2F can only be a literal '/', since '%2F' is refused, and no
 * byte is 5C, since '\' and '%5C' are refused):
 *  - R2, at every byte that begins no valid UTF-8 sequence (a stray byte; path_percent_invalid otherwise):
 *     a. it is not C0, C1 or F5 to FF, bytes that only ever occur in overlong or out-of-range forms;
 *     b. it is not E0 followed by 80 to 9F, nor F0 followed by 80 to 8F (overlong three- and four-byte forms);
 *     c. the code point a decoder that trusts the announced length computes from it (lowBitsValue) is not '.', '/' or
 *        '\'. Derivation (re-derivable by computing lowBitsValue for every lead byte C2 to F4 followed by every sequence,
 *        of the announced length, of bytes an accepted path can hold: 20 to 7E except 5C, and 80 to FF): C2 to DF give at
 *        least 80, E1 to EF at least 1000, F1 to F4 at least 40000; E0 and F0 give ASCII only when the low six bits of
 *        the first following byte are 0 or 1 (for F0: 0, then 0 or 1 for the second); with a, b and the escape rules
 *        the bytes refused here are exactly E0 40 then 2E 2F 6E 6F AE AF EE EF, E0 41 then 9C DC, F0 40 40 or F0 40 80
 *        then 2E 2F 6E 6F AE AF EE EF, and F0 40 41 or F0 40 81 then 9C DC (in Latin-1: a, b and c refuse 'à@' or 'àA'
 *        and 'ð@' only when followed so, plus every name with the bytes C0, C1 or F5 to FF: 'À', 'Á', 'õ' to 'ÿ').
 *     So no decoder, however lenient about overlong forms or continuation bytes, reads a stray byte as '/', '\' or '.'.
 *     d. its segment, with every stray byte removed (as a decoder that strips invalid bytes reads it), is neither empty
 *        or spaces only before any ';', nor dot-like (dotLikeSegment: '.', '..', '...', '..;x', fullwidth dots), so no
 *        stripping server can find an empty or dot segment the checker did not see (`..%E9` is refused);
 *     e. read by a decoder that drops each stray byte together with the bytes it announces (dropAnnounced), neither its
 *        segment nor any segment of the whole path (where such a byte can swallow a following '/') is dot-like
 *        (`%C2a..` is refused: such a decoder reads it as `..`).
 *    Valid UTF-8 never meets any of these, so the option refuses no path that is accepted without it.
 *    Deliberately NOT refused: a stray lead byte whose announced bytes reach a '/' (`caf%E9/`, `caf%E91/x.ics`, the
 *    ordinary shape of a Latin-1 name), and a segment that only the drop-announced reading leaves empty (`%E9t%E9`).
 *    A server that swallows the announced bytes (dropping them, replacing them with one character, or computing one
 *    from their low bits) could then merge two segments into one, or see an empty segment, and so resolve a resource
 *    other than the one the route's captures name: on the calendar routes, for an item route a name directly in the
 *    same calendar home, joined from the calendar name and the item name as that server reads them (so still ending in
 *    the item's final 's'); for a collection route the calendar named without that byte and what follows it (or with
 *    one character in their place). A server that drops a stray byte alone, or replaces it one for one, sees the
 *    checked segments (though, like every lenient reading, it reads another name in each: `caf%E9.ics` as `caf.ics`).
 *    No reading finds a '/' or '\' that was not written, nor a '.' or '..' segment; no accepted path holds an escaped
 *    separator, dot or control character, or an overlong form. A length-trusting decoder can still compute another
 *    ASCII character, a control character included, from E0 40, E0 41 or F0 40 and what follows (E0 40 80 is U+0000).
 *    The old client sent exactly these bytes to the same server. The snapshot binding compares legacyCaptureValue, an
 *    injective decoding, so two spellings never bind as one.
 *    CardDAV (D4c-contacts; the derivations re-checked, nothing changed): the card routes have the calendar routes' shape
 *    with `carddavhome` for `calendars` and a `.vcf` item for an `.ics` one, and every rule here and under R4 is per
 *    byte, per segment or per whole path: none reads the extension or a fixed segment, and the fixed segments
 *    (`/<digits>/carddavhome/`) hold no escape, so a stray byte or a '%' only ever sits in the book or item capture. The
 *    lead-byte table of c, the refused bytes and the examples hold as written. A server that swallows announced bytes
 *    reads, on an item route (`card-get`, `card-etag`, `card-create`, `card-put`, `card-delete`:
 *    `/<digits>/carddavhome/<book>/<name>.vcf`), a name directly in the CardDAV home joined from the book and item names,
 *    still ending in the item's final 'f' (a stray byte announces at most three following bytes, and the item ends in the
 *    four ASCII bytes `.vcf`, so the last is never swallowed); on a collection route (`book-list`, `multiget`:
 *    `/<digits>/carddavhome/<book>/`), the book named without that byte and what follows it, or with one character in
 *    their place. test/unit/gateway/routes-dav-spellings.test.ts holds a corpus of card paths.
 *  - R4: every '%' on those bytes (it can only come from an escaped '%') is judged by what follows it, and the path is
 *    judged as a server that decodes twice reads it ("decoded again": every escape that a accepts becomes its character,
 *    every other byte stays itself; an escape never spans a '/'):
 *     a. two hexadecimal digits: they must name a printable ASCII character other than '/', '.', '\' and '%' (else
 *        path_double_encoding). Decoded again, each such place is exactly that one character: no '/', '\', dot,
 *        percent sign, control character or byte outside ASCII (a '?', '#' or ';' can be one: see e and Not covered).
 *     b. 'u' or 'U' (path_double_encoding, whatever comes after it, the end of a segment or path included): the one
 *        non-standard escape introducer. A server that decodes twice and also honours `%uXXXX` escapes reads `%u002e`
 *        as '.' and `%u002f` as '/'. No other character after a '%' introduces an escape form.
 *     c. anything else (no digit, one hexadecimal digit and then something that is not one, a non-hexadecimal
 *        character, another '%', the end of the segment or path): that '%' is no escape (a strict server reads a
 *        literal '%', a server that decodes again leaves it as it is) and is accepted, except that it is refused
 *        (path_double_encoding) when its next byte begins no valid UTF-8 sequence (a stray byte, R2), or its next byte
 *        is a hexadecimal digit and the byte after that is a stray byte (a server that strips invalid bytes, or drops
 *        them with the bytes they announce, and then decodes a second time would join the '%' to what follows the
 *        stray byte: `%25%E92F` would read `%2F`, '/'), or by d.
 *     d. the bytes after a '%' that c accepts, decoded again, may not begin with two hexadecimal digits, nor with 'u' or
 *        'U' (path_double_encoding): a server that decodes a third time would read an escape assembled from pieces
 *        (`home%25%2532F..%25%2532Fother` is `home%2F..%2Fother` after its second decoding and `home/../other` after
 *        its third; `%252%2546` is `%2F` after its second; `%25%2575002e` is `%u002e`). With a, b and d, no '%' left
 *        after the second decoding begins an escape (a makes none; each that c leaves is followed by its followers
 *        decoded again), so every further decoding, standard or `%u`-honouring, reads exactly the second's path.
 *     e. every segment that holds such a '%', decoded again and read with its stray bytes dropped (as R2 d reads one) and
 *        with them and the bytes they announce dropped (as R2 e), may not be dot-like (dotLikeSegment: a server that
 *        trims spaces or strips a ';' parameter reads a dot segment), nor, with the stray bytes dropped, empty or
 *        spaces only before any ';' (path_double_encoding): `%2520..` reads ` ..`, `%2520.%253B` reads ` .;`,
 *        `%2520%2520.` reads `  .`, `..;%2541` reads `..;A`, `%2520` reads ` `. And when the path holds such a '%' and a
 *        stray byte, the WHOLE path decoded again, read with each stray byte and the bytes it announces dropped
 *        (dropAnnounced, where such a byte can swallow a following '/' and merge two segments) and split at '/', may hold
 *        no dot-like segment (path_double_encoding): `%F1%2541/a..%3Bx.ics` is F1 41 2F 61 2E 2E 3B ... after the second
 *        decoding, which that reading reads as `..;x.ics` (its once-decoded twin `%F1%41/a..%3Bx.ics` is refused by R2
 *        e). Without a stray byte no reading swallows a '/', so the segments of the whole path are those judged one by
 *        one. A segment without such a '%' reads the same once or twice decoded; it is judged as without the option, and
 *        by R2 and the whole-path reading above where the path holds a stray byte.
 *    So in a path that holds an escaped '%', no reading by any number of decodings (with or without trimming spaces,
 *    stripping a ';' parameter, dropping stray bytes alone, or dropping them with the bytes they announce) finds a '/',
 *    '\' or control character not written, nor a dot-like segment that the checker did not see as one (a literal `...`
 *    or `..;x` segment, accepted without the option, stays accepted where no stray byte is in the path); no segment that
 *    holds an escaped '%' reads as empty or spaces only with its stray bytes dropped; and a server that decodes any
 *    number of times beyond the first reads the second decoding's path.
 *    Refused: `%252F`, `%25%32%46`, `%25%32%35`, `%250D`, `%25C0%25AF` (a); `%25u002e`, `%25U002E`, `%25%75002e`, `%25u` at
 *    the end of a segment (b); `%25%E92F`, `%252%E9F` (c, stray byte); `%25%2532F`, `%252%2546`, `%25%2541%2542`
 *    (`%AB` after the second decoding), `%25%2575` (d); `%2520..`, `%2520.%253B`, `%2520%2520.`, `..;%2541`, `%2520`
 *    as a whole segment, `%F1%2541/a..%3Bx.ics`, `%F1%2541/a.%3Bx.ics` (e). Accepted: `%2540`, the '@' of
 *    `abc%2540google.com.ics`, `a%2541`, `a%257E`, `a%2520b` (a); `100%25.ics`, `50%25off.ics`, `pct%25-3.ics`,
 *    `100%257`, `%25a/`, a name ending in `%25`, `%25%25`, `%25%2541` (c, and not d: one hexadecimal digit after the
 *    second decoding): ordinary names the old client served.
 *    Not covered: a server that decodes twice and then takes a '?' or '#' it produced (`%253F`, `%2523`) as the start
 *    of a query or a fragment reads a shorter path (as the old client's requests read to it). Deliberately not refused:
 *    a segment without an escaped '%' in a path without a stray byte is judged as without the option (`..;x` and `...`
 *    are accepted with the option as without it, also beside a segment that holds `%25`); and, as R2 allows, a segment
 *    that only the drop-announced reading of the whole path leaves empty or spaces only (`%E9ab/%2541/`, where E9
 *    swallows `ab`; `%F1%2541/a%2520/`, which that reading reads as ` `): a server reading so merges or empties
 *    segments as described under R2.
 */
function legacyPathRule(pathname: string): TargetRule | null {
  const bytes = escapedBytes(pathname);
  let segStart = 0;
  let strayInSegment = false;
  let strayInPath = false;
  for (let i = 0; i <= bytes.length;) {
    if (i === bytes.length || bytes[i] === 0x2f) {
      if (strayInSegment) {
        const stripped = decodeBytes(bytes, segStart, i, () => '');
        const semi = stripped.indexOf(';');
        const head = semi < 0 ? stripped : stripped.slice(0, semi);
        if (head.split(' ').join('') === '' || dotLikeSegment(stripped)) return 'path_percent_invalid';
        if (dotLikeSegment(dropAnnounced(bytes, segStart, i))) return 'path_percent_invalid';
      }
      segStart = i + 1;
      strayInSegment = false;
      i++;
      continue;
    }
    const n = validSequenceLength(bytes, i);
    if (n > 0) {
      i += n;
      continue;
    }
    const b = bytes[i]!;
    const next = bytes[i + 1];
    if (b === 0xc0 || b === 0xc1 || b >= 0xf5) return 'path_percent_invalid';
    if (b === 0xe0 && next !== undefined && next >= 0x80 && next <= 0x9f) return 'path_percent_invalid';
    if (b === 0xf0 && next !== undefined && next >= 0x80 && next <= 0x8f) return 'path_percent_invalid';
    const low = lowBitsValue(bytes, i);
    if (low === 0x2e || low === 0x2f || low === 0x5c) return 'path_percent_invalid';
    strayInSegment = true;
    strayInPath = true;
    i++;
  }
  if (strayInPath && dropAnnounced(bytes, 0, bytes.length).split('/').some(dotLikeSegment)) return 'path_percent_invalid';
  /** R4's "decoded again": the byte that `bytes[j..]` begins with (an escape a accepts is its character, any other byte
   *  itself) and where the next one begins (`j` must be inside the path). */
  const decodedAgain = (j: number): readonly [number, number] => {
    const hi = bytes[j] === 0x25 ? hexDigit(bytes[j + 1]) : -1;
    const lo = hi >= 0 ? hexDigit(bytes[j + 2]) : -1;
    return lo >= 0 ? [hi * 16 + lo, j + 3] : [bytes[j]!, j + 1];
  };
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0x25) continue;
    const c1 = bytes[i + 1];
    if (c1 === 0x75 || c1 === 0x55) return 'path_double_encoding';
    const hi = hexDigit(c1);
    const lo = hexDigit(bytes[i + 2]);
    if (hi >= 0 && lo >= 0) {
      const v = hi * 16 + lo;
      if (v < 0x20 || v > 0x7e || v === 0x2f || v === 0x2e || v === 0x5c || v === 0x25) return 'path_double_encoding';
    } else if (c1 !== undefined && validSequenceLength(bytes, i + 1) === 0) {
      return 'path_double_encoding';
    } else if (hi >= 0 && bytes[i + 2] !== undefined && validSequenceLength(bytes, i + 2) === 0) {
      return 'path_double_encoding';
    } else if (i + 1 < bytes.length) {
      // d: decoded again, the followers may not begin an escape.
      const [first, next] = decodedAgain(i + 1);
      if (first === 0x75 || first === 0x55) return 'path_double_encoding';
      if (hexDigit(first) >= 0 && next < bytes.length && hexDigit(decodedAgain(next)[0]) >= 0) return 'path_double_encoding';
    }
  }
  // e: each segment that holds a '%', decoded again, read with its stray bytes dropped and with them and the bytes they
  // announce dropped; and, when any segment holds one, the whole path decoded again and read with the stray bytes and
  // the bytes they announce dropped (where such a byte can swallow a following '/').
  let percentInPath = false;
  for (let s = 0; s < bytes.length;) {
    let end = s;
    let percent = false;
    while (end < bytes.length && bytes[end] !== 0x2f) {
      if (bytes[end] === 0x25) percent = true;
      end++;
    }
    if (percent) {
      percentInPath = true;
      const twice: number[] = [];
      for (let j = s; j < end;) {
        const [c, next] = decodedAgain(j);
        twice.push(c);
        j = next;
      }
      const stripped = decodeBytes(twice, 0, twice.length, () => '');
      const semi = stripped.indexOf(';');
      const head = semi < 0 ? stripped : stripped.slice(0, semi);
      if (head.split(' ').join('') === '' || dotLikeSegment(stripped) || dotLikeSegment(dropAnnounced(twice, 0, twice.length))) {
        return 'path_double_encoding';
      }
    }
    s = end + 1;
  }
  if (percentInPath && strayInPath) {
    const twice: number[] = [];
    for (let j = 0; j < bytes.length;) {
      const [c, next] = decodedAgain(j);
      twice.push(c);
      j = next;
    }
    if (dropAnnounced(twice, 0, twice.length).split('/').some(dotLikeSegment)) return 'path_double_encoding';
  }
  return null;
}

/**
 * A capture's decoded value under the legacy DAV spellings, for a raw capture that percentDecode refused; null when its
 * text is not ASCII with every '%' starting a valid escape (then capture_encoding, as without the option). The bytes are
 * decoded as UTF-8, except that every byte which does not begin a valid sequence becomes the lone surrogate U+DC00 + that
 * byte (U+DC80 to U+DCFF) and decoding resumes at the next byte. Injective (encoding each character back as UTF-8, and
 * each such surrogate as its byte, gives the bytes again), and never equal to a value decoded from UTF-8, which holds no
 * lone surrogate; so the snapshot binding on decoded `item` and `owner` stays exact.
 */
function legacyCaptureValue(raw: string): string | null {
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c > 0x7e) return null;
    if (c === 0x25 && (hexDigit(raw.charCodeAt(i + 1)) < 0 || hexDigit(raw.charCodeAt(i + 2)) < 0)) return null;
  }
  const bytes = escapedBytes(raw);
  return decodeBytes(bytes, 0, bytes.length, (b) => fromCharCode(0xdc00 + b));
}

/**
 * Parses `HttpRequest.path` (amendment A2: the percent-encoded path, optionally '?' and an encoded query). NOTHING is
 * normalized: a target that is not already canonical is refused, so the string checked is the string sent. Refused:
 * not a string; longer than MAX_TARGET (or a pathname longer than MAX_PATHNAME); any control character (CR, LF, NUL,
 * TAB, DEL), space or non-ASCII; '#'; '\'; any other character outside the RFC 3986 path/query set; not starting with
 * '/'; starting with '//' (scheme-relative); a ';' in the query; an invalid escape or one decoding to invalid UTF-8 (overlong forms
 * included); an escaped '/', '\', '.', '%' (double encoding), unreserved character, or control character in the path;
 * a '.' or '..' segment; an empty segment other than a trailing one; a second '?'; an empty query; an empty pair; a pair
 * without '='; a key that does not DECODE to a QUERY_KEY_RE key (so `%24top` is the key `$top`, and `send%55pdates` is
 * the core key `sendUpdates`); more than MAX_QUERY_PAIRS pairs. Never throws.
 *
 * With `o.encodedSlash` (amendment A-M15) exactly one thing differs: a target refused ONLY because of uppercase `%2F`
 * escapes in its pathname is accepted, with their offsets in `encodedSlashes`. Precisely: when the strict parse refuses
 * with path_encoded_separator, the pathname is parsed again with every uppercase `%2F` read as the ordinary escape
 * `%2B` (same length, no '/', so every other rule sees the same segments and positions); if that passes, the ORIGINAL
 * strings are returned with the offsets, else the strict refusal (today's rule) is returned. So lowercase `%2f`, `%5C`,
 * `%2E`, `%25`, and every other problem keep their strict outcome, and the query is never affected (a query value
 * already admits `%2F`; a key that decodes to '/' is query_key_invalid as before).
 *
 * With `o.davLegacySpellings` (the legacy DAV spellings; checkRequest passes it only on routes of `basic` endpoints, and
 * only under CheckOptions.davLegacySpellings) exactly three things differ, all in the PATH: an escaped unreserved
 * character is accepted (R2); a byte sequence that is not UTF-8 is accepted unless legacyPathRule's R2 guard refuses it;
 * an escaped '%' is accepted when legacyPathRule's R4 guard admits it (R4). Nothing is normalized either way.
 */
export function parseTarget(path: unknown, o?: TargetOptions): TargetResult {
  const strict = parseStrict(path, o !== undefined && o.davLegacySpellings === true);
  if (o === undefined || o.encodedSlash !== true) return strict;
  if (strict.ok) return freeze({ ok: true, target: freeze({ ...strict.target, encodedSlashes: freeze([] as number[]) }) });
  if (strict.rule !== 'path_encoded_separator' || typeof path !== 'string') return strict;
  const q = path.indexOf('?');
  const pathname = q < 0 ? path : path.slice(0, q);
  const offsets: number[] = [];
  for (let i = pathname.indexOf('%2F'); i >= 0; i = pathname.indexOf('%2F', i + 3)) offsets.push(i);
  if (offsets.length === 0) return strict;
  const relaxed = parseStrict(pathname.split('%2F').join('%2B') + (q < 0 ? '' : path.slice(q)), o.davLegacySpellings === true);
  if (!relaxed.ok) return strict;
  return freeze({ ok: true, target: freeze({ ...relaxed.target, pathname, encodedSlashes: freeze(offsets) }) });
}

function parseStrict(path: unknown, legacy = false): TargetResult {
  const bad = (rule: TargetRule): TargetResult => freeze({ ok: false, rule });
  if (typeof path !== 'string') return bad('path_not_string');
  if (path.length === 0 || path.length > MAX_TARGET) return bad(path.length === 0 ? 'path_not_rooted' : 'path_too_long');
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return bad('path_control');
    if (c > 0x7e) return bad('path_non_ascii');
    if (c === 0x23) return bad('path_fragment');
    if (c === 0x5c) return bad('path_backslash');
  }
  if (!path.startsWith('/')) return bad('path_not_rooted');
  if (path.startsWith('//')) return bad('path_scheme_relative');
  const q = path.indexOf('?');
  const pathname = q < 0 ? path : path.slice(0, q);
  const query = q < 0 ? null : path.slice(q + 1);
  if (pathname.length > MAX_PATHNAME) return bad('path_too_long');
  for (const ch of pathname) if (!setHas(PATH_CHARS, ch)) return bad('path_char');
  const pe = escapeProblem(pathname, 'path', legacy);
  if (pe !== null) return bad(pe);
  const segs = pathname.split('/').slice(1);
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!;
    if (s === '.' || s === '..') return bad('path_dot_segment');
    if (s === '' && i < segs.length - 1) return bad('path_empty_segment');
  }
  if (legacy) {
    const lr = legacyPathRule(pathname);
    if (lr !== null) return bad(lr);
  } else if (!decodes(pathname)) {
    return bad('path_percent_invalid');
  }
  const pairs: [string, string][] = [];
  if (query !== null) {
    if (query.length === 0) return bad('query_empty');
    if (query.includes('?')) return bad('query_second_question');
    for (const ch of query) if (!setHas(QUERY_CHARS, ch)) return bad('query_char');
    const qe = escapeProblem(query, 'query');
    if (qe !== null) return bad(qe);
    const parts = query.split('&');
    if (parts.length > MAX_QUERY_PAIRS) return bad('query_too_many');
    for (const part of parts) {
      if (part.length === 0) return bad('query_empty_pair');
      const eq = part.indexOf('=');
      if (eq < 0) return bad('query_no_value');
      const rawKey = part.slice(0, eq);
      const value = part.slice(eq + 1);
      // Provider paging links encode keys (`%24select`): a key is compared in its decoded form, which must itself be a
      // plain key, so every spelling of a key (and of a core or forced key) is the same key.
      if (!decodes(rawKey) || !decodes(value)) return bad('query_percent_invalid');
      const key = percentDecode(rawKey);
      if (!regExpTest(QUERY_KEY_RE, key)) return bad('query_key_invalid');
      pairs.push([key, value]);
    }
  }
  return freeze({
    ok: true,
    target: freeze({ pathname, query, pairs: freeze(pairs.map((p) => freeze(p))) }),
  });
}

// =====================================================================================================================
// The per-request check

/** The closed rules a request is refused by (logged with the route name; never a value). */
export const REFUSAL_RULES = [
  ...TARGET_RULES,
  'checker_unknown', 'request_malformed', 'route_unknown', 'route_endpoint_mismatch', 'method_mismatch', 'path_unmatched',
  'capture_encoding', 'query_core_key', 'query_method_override', 'query_forced_key', 'query_key_case', 'query_key_unknown', 'headers_malformed',
  'headers_too_many', 'headers_too_large', 'header_name_invalid', 'header_name_case', 'header_forbidden', 'header_not_listed',
  'header_value_invalid', 'header_value_crlf', 'header_value_control', 'header_value_non_ascii', 'header_value_empty',
  'header_value_whitespace', 'header_value_too_long', 'conditional_header', 'body_not_allowed', 'body_malformed',
  'body_too_large', 'host_malformed', 'host_forbidden', 'host_not_declared', 'forced_value_missing',
  'forced_value_invalid', 'target_too_long', 'internal_error',
  // S2: a bearer write route whose bodyType is 'json' or 'mime-base64' was sent without a body (or an empty one).
  'body_missing',
] as const;
export type RefusalRule = (typeof REFUSAL_RULES)[number];

export interface RouteRefusal {
  readonly ok: false;
  /** route_refused, host_refused, or gate_missing (a forced query without the core's decision value). */
  readonly reason: Extract<InternalReason, 'route_refused' | 'host_refused' | 'gate_missing'>;
  readonly rule: RefusalRule;
  /** The route name, only when it is a declared route of this checker. */
  readonly route: string | null;
}

/** A capture of the route's path pattern: as sent (percent-encoded) and percent-decoded (for snapshot comparison). */
export interface Capture { readonly raw: string; readonly decoded: string }

/** Values the core supplies for forced query keys, by kind (from the recorded outbound decision). */
export type ForcedValues = Readonly<Partial<Record<ForcedQuery, string>>>;

export interface RouteMatch {
  readonly ok: true;
  readonly endpoint: string;
  readonly route: string;
  readonly method: HttpMethod;
  readonly class: RouteClass;
  readonly auth: EndpointAuth;
  /** The host to connect to (the entry host when the request named none). */
  readonly host: string;
  /** THE STRING TO SEND: the path plus query exactly as checked, with the forced pairs appended. */
  readonly target: string;
  /** `https://` + host + target: what the handle passes to egress (DAV: as `url`; linked: `target` as `path`). */
  readonly url: string;
  /** The pathname as sent (no query). */
  readonly pathname: string;
  /** Decoded query values per key, forced pairs included (the inspector's view, C§5 InspectedRequest.query). */
  readonly query: Readonly<Record<string, readonly string[]>>;
  readonly captures: Readonly<Record<string, Capture>>;
  /** The decoded `item` / `owner` captures, when the route declares them. */
  readonly item: string | null;
  readonly owner: string | null;
  /** The validated header copy to send. */
  readonly headers: Readonly<Record<string, string>>;
  /** The body bytes to send (a private copy: a string is encoded once, a genuine Uint8Array is copied by copyBytes), or
   *  null. This copy is the one measured; the inspector gets its own copy of it. */
  readonly body: Uint8Array | null;
  readonly maxBodyBytes: number | null;
  readonly maxResponseBytes: number;
  readonly inspect: string | null;
  readonly snapshot: SnapshotSpec | null;
  readonly requiresSnapshot: boolean;
  readonly overwrites: boolean;
  readonly conditional: RouteConditional | null;
  /** S2: the route's body kind (bearer write routes only, else null); it alone fixes the content type the handle sends. A
   *  'json' or 'mime-base64' match always carries a non-empty body; an 'empty' match never carries one. */
  readonly bodyType: RouteBodyType | null;
}
export type CheckResult = RouteMatch | RouteRefusal;

function refuse(rule: RefusalRule, route: string | null, reason: RouteRefusal['reason'] = 'route_refused'): RouteRefusal {
  return freeze({ ok: false, reason, rule, route });
}

/** UTF-8 length of a well-formed string. */
function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff) { n += 4; i++; }
    else n += 3;
  }
  return n;
}

/** The value rules of one caller header. `latin1` (the legacy DAV spelling R5: an entity tag with Latin-1 characters,
 *  echoed in `if-match`; set only for that header under CheckOptions.davLegacySpellings on a `basic` endpoint) also
 *  admits U+00A0 to U+00FF; the C1 controls U+0080 to U+009F stay refused (header_value_control), as does everything
 *  above U+00FF, every C0 control, DEL, CR and LF. */
function headerValueRule(v: string, latin1 = false): RefusalRule | null {
  if (regExpTest(/[\r\n]/, v)) return 'header_value_crlf';
  if (regExpTest(/[\x00-\x08\x0b-\x1f\x7f]/, v)) return 'header_value_control';
  if (latin1) {
    if (regExpTest(/[\x80-\x9f]/, v)) return 'header_value_control';
    if (regExpTest(/[^\t\x20-\x7e\xa0-\xff]/, v)) return 'header_value_non_ascii';
  } else if (regExpTest(/[^\t\x20-\x7e]/, v)) return 'header_value_non_ascii';
  if (v.length === 0) return 'header_value_empty';
  if (regExpTest(/^[\t ]|[\t ]$/, v)) return 'header_value_whitespace';
  if (v.length > MAX_HEADER_VALUE) return 'header_value_too_long';
  return null;
}

// Byte bodies (review finding B-F2). A connector-supplied object is examined only with intrinsics captured when
// src/core/intrinsics.ts loaded (first, before any connector code): none of them runs code of the object (a getter, an
// overridden method, a Proxy trap, a species constructor), and nothing is read through the object's own or inherited
// properties. The two exports below keep their names and exact behaviour and delegate to that module's equivalents
// (isGenuineUint8Array, genuineByteLength, copyGenuineBytes); test/unit/gateway/constants-tied.test.ts proves the
// answers equal the checker's former implementation over subclasses, Proxies, other views, detached and resizable buffers.

/** The internal byte length of a genuine Uint8Array (0 when its buffer is detached), else null. Runs no code of `v`. */
export function genuineByteLength(v: unknown): number | null {
  return genuineByteLengthOf(v);
}

/**
 * A private copy of a genuine Uint8Array's bytes (only the view's own range: a view with an offset copies its window; a
 * view over a shared or resizable buffer is copied into a fresh, fixed-length, unshared buffer), or null when `v` is not
 * a genuine Uint8Array or cannot be copied (a detached buffer, a view out of bounds of a shrunk buffer). `new
 * Uint8Array(typedArray)` reads the source's internal slots only. Every byte body the gateway measures, inspects, sends
 * or hands to core code is such a copy, made from the connector's object exactly once.
 */
export function copyBytes(v: unknown): Uint8Array | null {
  return copyGenuineBytes(v);
}

const REQUEST_FIELDS = ['route', 'method', 'path', 'host', 'headers', 'body'] as const;
type RequestFields = Partial<Record<(typeof REQUEST_FIELDS)[number], unknown>>;
/** The request's own DATA properties, each read once; an accessor property (whose getter would run connector code and
 *  could answer differently each time) makes the request malformed (null). Inherited properties are not read. */
function requestFields(req: object): RequestFields | null {
  const out: RequestFields = nullObject<RequestFields>();
  for (const k of REQUEST_FIELDS) {
    const d = ownDescriptor(req, k);
    if (d === undefined) continue;
    // An OWN `value` (the `in` operator would also see a `value` inherited from Object.prototype).
    if (!hasOwn(d, 'value')) return null;
    const v: unknown = d.value;
    if (v !== undefined) out[k] = v;
  }
  return out;
}

const ENCODED_SLASH_OPTION: TargetOptions = freeze({ encodedSlash: true });

/** `s` with every run of '/' collapsed to one and a trailing '/' dropped (what a normalizing server would address). */
function collapsedPath(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) if (s[i] !== '/' || out[out.length - 1] !== '/') out += s[i];
  return out.length > 1 && out[out.length - 1] === '/' ? out.slice(0, -1) : out;
}

/**
 * The request rule of amendment A-M15, run right after the route's pattern matched a pathname in which parseTarget
 * tolerated uppercase `%2F` escapes at `offsets`. Returns null when every one is acceptable, else
 * path_encoded_separator (today's reason for every such request). Acceptable exactly when:
 *  1. each `%2F` lies inside the segment of a capture the route declared (compile-time: a whole segment at a fixed
 *     index, so the segment IS the capture's matched span; checked against the VM's capture string too);
 *  2. no declared capture holding one decodes to nothing but '/' (an id that is only `%2F` would address the parent);
 *  3. with those capture segments percent-decoded (every escape in them, so `%2F` becomes '/' and `%24` '$'), the
 *     pathname has no '.' or '..' segment, and no declared capture, decoded, has a dot-like segment (dotLikeCapture:
 *     `...`, `..%20`, `..;x`, fullwidth dots; a segment that merely contains a dot is fine);
 *  4. neither that decoded pathname nor its collapsed form (runs of '/' as one, no trailing '/') matches ANOTHER route
 *     of the same endpoint, of any method, exactly OR up to ASCII letter case (the route's `folded` pattern): an id such
 *     as `x/childFolders`, `x/ChildFolders`, `x/$Value` or `INBOX/` would address a sibling route on a server that
 *     decodes and reads segment names case-insensitively. Cost: two linear VM runs per route and form, at most
 *     4 × MAX_ROUTES_PER_ENDPOINT.
 * The decoded forms are only compared, never sent: the target is sent exactly as given.
 */
function encodedSlashRule(m: ManifestInternals, route: CRoute, pathname: string, offsets: readonly number[],
  captures: Readonly<Record<string, string>>): RefusalRule | null {
  const segs = pathname.split('/');
  const starts: number[] = [];
  let at = 0;
  for (const s of segs) { starts.push(at); at += s.length + 1; }
  const declared: number[] = [];
  for (const [name, k] of route.slashSegments) {
    if (k >= segs.length || segs[k] !== captures[name]) return 'path_encoded_separator';
    declared.push(k);
  }
  for (const o of offsets) {
    let k = 0;
    while (k + 1 < starts.length && starts[k + 1]! <= o) k++;
    if (!declared.includes(k) || o + 3 > starts[k]! + segs[k]!.length) return 'path_encoded_separator';
  }
  const decodedSegs = segs.map((s, k) => {
    if (!declared.includes(k) || !s.includes('%2F')) return s;
    let d: string;
    try {
      d = percentDecode(s);
    } catch {
      return null;
    }
    return d.split('/').join('') === '' ? null : d;
  });
  if (decodedSegs.includes(null)) return 'path_encoded_separator';
  const decoded = decodedSegs.join('/');
  if (decoded.split('/').some((s) => s === '.' || s === '..')) return 'path_encoded_separator';
  if (dotLikeCapture(route, captures)) return 'path_encoded_separator';
  const collapsed = collapsedPath(decoded);
  for (const other of m.routes.values()) {
    if (other.endpoint !== route.endpoint || other.name === route.name) continue;
    // S2: a READ route is not compared with a WRITE route of the very same path source (Graph's message-meta and the
    // message-flags PATCH address the same resource): such a match only repeats the route's own match, which the rule
    // skips, so read verdicts stay exactly as before the write routes existed. A write route is compared with every
    // sibling, its read twin included, so an id that collapses onto another message is never written.
    if (route.cls === 'read' && other.cls === 'write' && other.source === route.source) continue;
    if (execPattern(other.pattern, decoded).captures !== null || execPattern(other.pattern, collapsed).captures !== null) {
      return 'path_encoded_separator';
    }
    // The same comparison up to ASCII letter case (Graph reads path segment names case-insensitively, so `x/Messages`
    // addresses what `x/messages` does). Run IN ADDITION to the exact one above, so it can only refuse more.
    const folded = other.folded;
    if (folded === null || execPattern(folded, decoded).captures !== null || execPattern(folded, collapsed).captures !== null) {
      return 'path_encoded_separator';
    }
  }
  return null;
}

/**
 * Code points a normalizing server could read as '.', for the dot-like segment rule: U+002E FULL STOP itself; those whose
 * NFKC form is one or more full stops (U+FF0E FULLWIDTH FULL STOP, U+FE52 SMALL FULL STOP, U+2024 ONE DOT LEADER → '.';
 * U+2025 TWO DOT LEADER → '..'; U+2026 HORIZONTAL ELLIPSIS → '...'); and the ideographic full stops that UTS #46 (IDNA
 * mapping) maps to '.' (U+3002 IDEOGRAPHIC FULL STOP; U+FF61 HALFWIDTH IDEOGRAPHIC FULL STOP, also NFKC → U+3002). A
 * closed list: nothing is normalized here, each code point is only compared.
 */
const DOT_LIKE: ReadonlySet<number> = new Set([0x2e, 0xff0e, 0xfe52, 0x2024, 0x2025, 0x2026, 0x3002, 0xff61]);
const SPACE = 0x20;
const SEMICOLON = 0x3b;

/**
 * True when one decoded path segment could be read as a dot-segment by a server that normalizes: its part before the
 * first ';' (a path parameter, `..;x`, which some servers strip; the whole segment when there is none) consists only of
 * DOT_LIKE code points and U+0020 spaces (which some servers trim) and has at least one DOT_LIKE code point. So `...`,
 * `.. `, `..;`, `..;x`, ` ..`, `. .` and fullwidth `．．` are dot-like; `a.b`, `.hidden`, `..a`, ` ` and `;..` are not.
 */
function dotLikeSegment(s: string): boolean {
  let dots = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === SEMICOLON) break;
    if (setHas(DOT_LIKE, c)) dots++;
    else if (c !== SPACE) return false;
  }
  return dots > 0;
}

/**
 * The dot-like segment rule of routes that declare `encodedSlash` (bearer endpoints only; no other route runs it): true
 * when a declared capture, percent-decoded and split at '/', has a dot-like segment (dotLikeSegment). encodedSlashRule
 * runs it for a request with a tolerated `%2F` (refusal path_encoded_separator); checkRequest runs it for one without
 * (the id is then one segment; refusal path_dot_segment). An undecodable capture counts as dot-like (refused;
 * parseTarget already refuses one).
 */
function dotLikeCapture(route: CRoute, captures: Readonly<Record<string, string>>): boolean {
  for (const [name] of route.slashSegments) {
    let d: string;
    try {
      d = percentDecode(captures[name] ?? '');
    } catch {
      return true;
    }
    if (d.split('/').some(dotLikeSegment)) return true;
  }
  return false;
}

/**
 * Options of checkRequest. CORE ONLY: no connector can pass them (a connector reaches the checker only through h.http,
 * whose request carries no options).
 */
export interface CheckOptions {
  /**
   * The legacy DAV spellings (C§23.7, live-shape findings R2, R4, R5; settled under decision 41 and the step's no-change
   * rule, with no separate owner decision): accept, on routes of `basic` (DAV) endpoints only (the option is ignored on
   * every other endpoint), the three request spellings today's CalDAV and CardDAV code sends: R2, an escaped unreserved character
   * or a byte sequence that is not UTF-8 in the path; R4, an escaped '%' in the path; R5, Latin-1 characters in the
   * `if-match` value. Each behind its guard (escapeProblem, legacyPathRule, legacyCaptureValue, headerValueRule); nothing
   * is normalized, so the string checked is the string sent.
   * WHO MAY SET IT: only the connector handles (src/gateway/handles.ts), for an instance whose core-only factory input
   * `davLegacy` (ConnectorInstanceInput) is true, on each request and on each redirect hop of a write. Only the calendar
   * and contacts call entries set that input (src/gateway/calendar-call.ts and src/gateway/contacts-call.ts, through
   * src/gateway/dav-call.ts). The observe decorator (src/gateway/checked-egress.ts) never passes it, so its verdicts are
   * unchanged.
   */
  readonly davLegacySpellings?: boolean;
}

const DAV_LEGACY_OPTION: TargetOptions = freeze({ davLegacySpellings: true });

/** True only for an own data property `davLegacySpellings` that is exactly `true` (a getter is never run). */
function legacySpellingsAsked(o: unknown): boolean {
  if (typeof o !== 'object' || o === null) return false;
  const d = ownDescriptor(o, 'davLegacySpellings');
  return d !== undefined && hasOwn(d, 'value') && d.value === true;
}

/**
 * Checks one request of a connector against the bound checker, in the order of D§6.2: route (and that it belongs to
 * `endpoint`), method (exact, case-sensitive), target (parseTarget), path pattern (anchored, linear-time VM), captures
 * (must percent-decode), query keys, headers, the route's precondition header, body, host, forced values. Returns a
 * RouteMatch whose `url` / `target` is the only thing the handle may send, or a refusal with one closed reason and
 * rule. The binding's mode (write routes in read-only mode → disabled{read_only}), inspectors and snapshot binding are
 * the handle's: the match carries the facts it needs. Never throws.
 *
 * `o` (CheckOptions) is core-only. Absent, or without `davLegacySpellings: true`, the check is exactly the one above.
 */
export function checkRequest(checker: BoundChecker, endpoint: string, req: HttpRequest | unknown, forced: ForcedValues = {},
  o?: CheckOptions): CheckResult {
  let routeName: string | null = null;
  try {
    const b = weakMapGet(BOUND, checker);
    if (b === undefined) return refuse('checker_unknown', null);
    if (!isObj(req)) return refuse('request_malformed', null);
    const f = requestFields(req);
    if (f === null) return refuse('request_malformed', null);
    const rn = f.route;
    const route = typeof rn === 'string' ? lookup(b.m.routes, rn) : undefined;
    if (route === undefined) return refuse('route_unknown', null);
    routeName = route.name;
    if (route.endpoint !== endpoint) return refuse('route_endpoint_mismatch', routeName);
    const ep = lookup(b.m.endpoints, route.endpoint)!;
    if (f.method !== route.method) return refuse('method_mismatch', routeName);
    // The legacy DAV spellings: only when the caller asked for them, and only on a route of a `basic` (DAV) endpoint.
    const lenient = ep.auth === 'basic' && legacySpellingsAsked(o);

    // Target and path pattern
    const t = parseTarget(f.path, route.slashSegments.length > 0 ? ENCODED_SLASH_OPTION : lenient ? DAV_LEGACY_OPTION : undefined);
    if (!t.ok) return refuse(t.rule, routeName);
    const { pathname, query: rawQuery, pairs } = t.target;
    const slashes = t.target.encodedSlashes ?? [];
    const run = execPattern(route.pattern, pathname);
    // A tolerated `%2F` in a path the route does not match keeps today's reason (the strict parse refused it first).
    if (run.captures === null) return refuse(slashes.length > 0 ? 'path_encoded_separator' : 'path_unmatched', routeName);
    if (slashes.length > 0) {
      const slashRule = encodedSlashRule(b.m, route, pathname, slashes, run.captures);
      if (slashRule !== null) return refuse(slashRule, routeName);
    } else if (route.slashSegments.length > 0 && dotLikeCapture(route, run.captures)) {
      // The same dot-like rule for an id WITHOUT `%2F` on a route that declares `encodedSlash` (only such routes run it):
      // a whole id a normalizing server could read as a dot-segment (`...`, `..;x`, `..%20`, fullwidth dots) is refused
      // with the target rule for dot-segments.
      return refuse('path_dot_segment', routeName);
    }
    const captures: Record<string, Capture> = nullObject<Record<string, Capture>>();
    for (const name of route.pattern.captures) {
      const raw = run.captures[name] ?? '';
      let decoded: string;
      try {
        decoded = percentDecode(raw);
      } catch {
        // Under the legacy DAV spellings a capture that is not UTF-8 (R2) gets its injective lone-surrogate form.
        const legacy = lenient ? legacyCaptureValue(raw) : null;
        if (legacy === null) return refuse('capture_encoding', routeName);
        decoded = legacy;
      }
      captures[name] = freeze({ raw, decoded });
    }

    // Query keys (each compared in alias form for the core keys and the method overrides)
    const queryView = newMap<string, string[]>();
    for (const [key, value] of pairs) {
      const lower = key.toLowerCase();
      const form = queryKeyForm(key);
      if (setHas(CORE_QUERY_KEYS, form)) return refuse('query_core_key', routeName);
      if (setHas(METHOD_OVERRIDE_QUERY_KEYS, form)) return refuse('query_method_override', routeName);
      if (setHas(route.forcedLower, lower)) return refuse('query_forced_key', routeName);
      if (!setHas(route.allowed, key)) return refuse(setHas(route.allowedLower, lower) ? 'query_key_case' : 'query_key_unknown', routeName);
      const list = mapGet(queryView, key) ?? [];
      list.push(percentDecode(value));
      mapSet(queryView, key, list);
    }

    // Headers
    const rawHeaders = f.headers;
    const headers: Record<string, string> = nullObject<Record<string, string>>();
    if (rawHeaders !== undefined) {
      if (!isObj(rawHeaders)) return refuse('headers_malformed', routeName);
      const proto = protoOf(rawHeaders) as unknown;
      if (proto !== objectPrototype && proto !== null) return refuse('headers_malformed', routeName);
      if (ownSymbols(rawHeaders).length > 0) return refuse('headers_malformed', routeName);
      const names = ownNames(rawHeaders);
      if (names.length > MAX_HEADERS) return refuse('headers_too_many', routeName);
      let bytes = 0;
      for (const name of names) {
        const desc = ownDescriptor(rawHeaders, name);
        if (desc === undefined || !hasOwn(desc, 'value') || desc.enumerable !== true) return refuse('headers_malformed', routeName);
        const value: unknown = desc.value;
        if (setHas(FORBIDDEN_HEADERS, name.toLowerCase())) return refuse('header_forbidden', routeName);
        if (!regExpTest(HEADER_NAME_RE, name)) return refuse(regExpTest(HEADER_NAME_RE, name.toLowerCase()) ? 'header_name_case' : 'header_name_invalid', routeName);
        if (!setHas(route.headers, name)) return refuse('header_not_listed', routeName);
        if (typeof value !== 'string') return refuse('header_value_invalid', routeName);
        const vr = headerValueRule(value, lenient && name === 'if-match');
        if (vr !== null) return refuse(vr, routeName);
        bytes += name.length + value.length + 4;
        headers[name] = value;
      }
      if (bytes > MAX_HEADER_BYTES) return refuse('headers_too_large', routeName);
    }
    if (route.conditional === 'create'
      && (headers['if-none-match'] !== '*' || hasOwnProperty(headers, 'if-match'))) return refuse('conditional_header', routeName);
    if (route.conditional === 'match'
      && (headers['if-match'] === undefined || headers['if-match'] === '' || hasOwnProperty(headers, 'if-none-match'))) {
      return refuse('conditional_header', routeName);
    }

    // Body (review finding B-F2): no method, accessor or `instanceof` of the connector's object is ever used. A byte body
    // must be a genuine Uint8Array (copyBytes); THE COPY is what is measured, inspected and sent.
    const rawBody = f.body;
    let body: Uint8Array | null = null;
    if (rawBody !== undefined) {
      if (route.maxBodyBytes === null || setHas(BODYLESS, route.method)) return refuse('body_not_allowed', routeName);
      if (typeof rawBody === 'string') {
        if (!isWellFormed(rawBody)) return refuse('body_malformed', routeName);
        if (rawBody.length > route.maxBodyBytes || utf8Length(rawBody) > route.maxBodyBytes) return refuse('body_too_large', routeName);
        body = utf8Encode(rawBody);
      } else {
        // Refused unread when its internal length is already over the limit (no copy of an oversized body is made).
        const len = genuineByteLength(rawBody);
        if (len === null) return refuse('body_malformed', routeName);
        if (len > route.maxBodyBytes) return refuse('body_too_large', routeName);
        body = copyBytes(rawBody);
        if (body === null) return refuse('body_malformed', routeName);
      }
      if (typedArrayByteLength(body) > route.maxBodyBytes) return refuse('body_too_large', routeName);
    }
    // A bearer write route with a body kind needs its body (an 'empty' route has no body limit, so any body above was
    // already body_not_allowed).
    if ((route.bodyType === 'json' || route.bodyType === 'mime-base64') && (body === null || typedArrayByteLength(body) === 0)) {
      return refuse('body_missing', routeName);
    }

    // Host
    const set = lookup(b.hosts, ep.name);
    if (set === undefined) return refuse('checker_unknown', routeName);
    const rawHost = f.host;
    let host: string;
    if (rawHost === undefined) {
      host = set.entry;
    } else {
      const hr = matchHost(set, rawHost);
      if (hr !== null) return refuse(hr, routeName, 'host_refused');
      host = rawHost as string;
    }

    // Forced query values (core-supplied) and the final target
    const forcedPairs: string[] = [];
    for (const [key, kind] of route.forced) {
      const v = isObj(forced) ? own(forced as Record<string, unknown>, kind) : undefined;
      if (v === undefined) return refuse('forced_value_missing', routeName, 'gate_missing');
      if (typeof v !== 'string' || !regExpTest(FORCED_VALUE_RE, v)) return refuse('forced_value_invalid', routeName);
      forcedPairs.push(`${key}=${v}`);
      const list = mapGet(queryView, key) ?? [];
      list.push(v);
      mapSet(queryView, key, list);
    }
    const base = rawQuery === null ? pathname : `${pathname}?${rawQuery}`;
    const target = forcedPairs.length === 0 ? base : `${base}${rawQuery === null ? '?' : '&'}${forcedPairs.join('&')}`;
    if (target.length > MAX_TARGET) return refuse('target_too_long', routeName);

    const query: Record<string, readonly string[]> = nullObject<Record<string, readonly string[]>>();
    for (const [k, v] of queryView) query[k] = freeze(v);
    const item = route.item === null ? null : captures[route.item]?.decoded ?? null;
    const owner = route.owner === null ? null : captures[route.owner]?.decoded ?? null;
    const match: RouteMatch = {
      ok: true, endpoint: ep.name, route: route.name, method: route.method, class: route.cls, auth: ep.auth, host, target,
      url: `https://${host}${target}`, pathname, query: freeze(query), captures: freeze(captures), item, owner,
      headers: freeze(headers), body, maxBodyBytes: route.maxBodyBytes, maxResponseBytes: route.maxResponseBytes,
      inspect: route.inspect, snapshot: route.snapshot, requiresSnapshot: route.requiresSnapshot, overwrites: route.overwrites,
      conditional: route.conditional, bodyType: route.bodyType,
    };
    return freeze(match);
  } catch {
    return refuse('internal_error', routeName);
  }
}
