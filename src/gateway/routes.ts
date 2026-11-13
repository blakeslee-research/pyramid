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
import type {
  ConnectorManifestDecl, EndpointAuth, ForcedQuery, HttpMethod, HttpRequest, InternalReason, RouteClass, RouteConditional,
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
/** Methods that are always `write` routes (POST included: a POST may change state, so it is never a read route). */
const WRITE_METHODS: ReadonlySet<string> = new Set<HttpMethod>(['PUT', 'PATCH', 'DELETE', 'POST']);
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
  'inspect', 'item', 'owner', 'snapshot', 'requiresSnapshot', 'overwrites', 'conditional']);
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
  'route_class_invalid', 'route_class_mismatch', 'route_path_invalid', 'query_malformed', 'query_key_invalid',
  'query_key_duplicate', 'query_key_forbidden', 'forced_kind_invalid', 'forced_key_allowed', 'headers_malformed',
  'header_name_invalid', 'header_duplicate', 'header_forbidden', 'body_limit_invalid', 'body_not_allowed',
  'response_limit_invalid', 'inspector_id_invalid', 'capture_unknown', 'snapshot_invalid', 'snapshot_shape',
  'requires_snapshot_captures', 'requires_snapshot_read_route', 'overwrites_without_snapshot', 'conditional_invalid',
  'conditional_binding', 'conditional_headers', 'overwrites_unconditional', 'conditional_missing', 'requires_snapshot_missing',
  'overwrites_missing', 'route_overlap', 'route_overlap_undecided',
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
const MANIFESTS = new WeakMap<CompiledManifest, ManifestInternals>();

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const own = (o: Record<string, unknown>, k: string): unknown => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);
const isInt = (v: unknown, lo: number, hi: number): v is number => typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi;
/** Own enumerable keys whose value is not undefined. */
const definedKeys = (o: Record<string, unknown>): string[] => Object.keys(o).filter((k) => o[k] !== undefined);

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
    return Object.freeze({ ok: false, problems: Object.freeze(problems.map((p) => Object.freeze({ ...p }))) });
  }
  const manifest: CompiledManifest = Object.freeze({
    id: internals.id,
    endpoints: Object.freeze([...internals.endpoints.keys()]),
    routes: Object.freeze([...internals.routes.keys()]),
  });
  MANIFESTS.set(manifest, internals);
  return Object.freeze({ ok: true, manifest });
}

function compileInto(decl: unknown, publicHostname: string, problems: CompileProblem[]): ManifestInternals | null {
  if (!isObj(decl)) {
    problems.push({ code: 'declaration_malformed' });
    return null;
  }
  const id = own(decl, 'id');
  if (typeof id !== 'string' || !CONNECTOR_ID_RE.test(id)) problems.push({ code: 'connector_id_invalid' });
  else if (RESERVED_CONNECTOR_IDS.has(id)) problems.push({ code: 'connector_id_reserved' });

  // Auth
  const auth = own(decl, 'auth');
  let authKind: 'password' | 'oauth2' | 'custom' | null = null;
  let httpBasic = false;
  if (isObj(auth)) {
    const kind = own(auth, 'kind');
    if (kind === 'password') {
      const protocols = own(auth, 'protocols');
      if (Array.isArray(protocols) && protocols.every((p) => p === 'imap' || p === 'smtp' || p === 'http-basic')) {
        authKind = 'password';
        httpBasic = protocols.includes('http-basic');
      }
    } else if (kind === 'oauth2') {
      const provider = own(auth, 'provider');
      if ((provider === 'microsoft' || provider === 'google') && isObj(own(auth, 'scopes'))) authKind = 'oauth2';
    } else if (kind === 'custom') {
      const slots = own(auth, 'slots');
      if (Array.isArray(slots) && slots.every((s) => typeof s === 'string' && SLOT_RE.test(s))) authKind = 'custom';
    }
  }
  if (authKind === null) problems.push({ code: 'auth_invalid' });

  // Limits
  const limits = own(decl, 'limits');
  const defaultResponse = isObj(limits) ? own(limits, 'maxResponseBytes') : undefined;
  if (!isObj(limits) || !isInt(defaultResponse, 1, MAX_RESPONSE_LIMIT) || !isInt(own(limits, 'requestMs'), 1, 30_000)) {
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
      if (!Array.isArray(ports) || ports.length === 0 || ports.length > 2 || new Set(ports).size !== ports.length
        || !ports.every((p) => p === 465 || p === 587)) problems.push({ code: 'smtp_ports_invalid' });
      const ps = own(smtpDecl, 'portSetting');
      if (ps !== undefined && (typeof ps !== 'string' || !SETTING_NAME_RE.test(ps))) problems.push({ code: 'port_setting_invalid' });
    }
  }

  const http = own(egress, 'http');
  const endpoints = new Map<string, CEndpoint>();
  const routes = new Map<string, CRoute>();
  const seenRouteNames = new Set<string>();
  const seenEndpointNames = new Set<string>();
  if (http !== undefined && !Array.isArray(http)) {
    problems.push({ code: 'egress_invalid' });
  } else if (Array.isArray(http)) {
    if (http.length > MAX_ENDPOINTS) problems.push({ code: 'too_many_endpoints' });
    let total = 0;
    for (const ep of http as unknown[]) {
      const compiled = compileEndpoint(ep, { authKind, httpBasic, publicHostname, responseCeiling, problems, seenRouteNames, seenEndpointNames });
      if (compiled === null) continue;
      total += compiled.routes.length;
      endpoints.set(compiled.endpoint.name, compiled.endpoint);
      for (const r of compiled.routes) routes.set(r.name, r);
    }
    if (total > MAX_ROUTES) problems.push({ code: 'too_many_routes' });
  }
  if (problems.length > 0 || typeof id !== 'string') return null;
  return Object.freeze({ id, publicHostname, endpoints, routes, imap, smtp });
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
  const name = typeof rawName === 'string' && NAME_RE.test(rawName) ? rawName : null;
  const at = name === null ? {} : { endpoint: name };
  const before = problems.length;
  if (name === null) problems.push({ code: 'endpoint_name_invalid' });
  else if (cx.seenEndpointNames.has(name)) problems.push({ code: 'endpoint_name_duplicate', ...at });
  else cx.seenEndpointNames.add(name);
  if (definedKeys(ep).some((k) => !ENDPOINT_KEYS.has(k))) problems.push({ code: 'endpoint_unknown_field', ...at });

  const auth = own(ep, 'auth');
  if (typeof auth !== 'string' || !ENDPOINT_AUTHS.has(auth)) {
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
    if (!Array.isArray(secretHeaders) || secretHeaders.length > MAX_HEADERS) {
      problems.push({ code: 'secret_header_invalid', ...at });
    } else {
      for (const h of secretHeaders as unknown[]) {
        if (typeof h !== 'string' || !HEADER_NAME_RE.test(h)) problems.push({ code: 'secret_header_invalid', ...at });
        else if (FORBIDDEN_HEADERS.has(h)) problems.push({ code: 'secret_header_forbidden', ...at });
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
    if (!Array.isArray(alsoDecl) || alsoDecl.length > 16) {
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
  if (extras !== undefined && (typeof extras !== 'string' || !SETTING_NAME_RE.test(extras))) problems.push({ code: 'extra_hosts_setting_invalid', ...at });

  // Routes
  const rawRoutes = own(ep, 'routes');
  const compiled: CRoute[] = [];
  if (!Array.isArray(rawRoutes) || rawRoutes.length > MAX_ROUTES_PER_ENDPOINT) {
    problems.push({ code: 'routes_invalid', ...at });
  } else {
    for (const r of rawRoutes as unknown[]) {
      const c = compileRoute(r, name ?? '', cx);
      if (c !== null) compiled.push(c);
    }
    overlapProblems(compiled, at, problems);
  }
  if (problems.length > before || name === null || entry === null || typeof auth !== 'string') return null;
  const endpoint: CEndpoint = Object.freeze({
    name, auth: auth as EndpointAuth, entry, also: Object.freeze(also), extras: typeof extras === 'string' ? extras : null,
  });
  return { endpoint, routes: compiled };
}

function compileRoute(r: unknown, endpoint: string, cx: EndpointCx): CRoute | null {
  const { problems } = cx;
  if (!isObj(r)) {
    problems.push({ code: 'route_malformed', ...(endpoint !== '' ? { endpoint } : {}) });
    return null;
  }
  const rawName = own(r, 'name');
  const name = typeof rawName === 'string' && NAME_RE.test(rawName) ? rawName : null;
  const at = { ...(endpoint !== '' ? { endpoint } : {}), ...(name !== null ? { route: name } : {}) };
  const before = problems.length;
  const p = (code: CompileProblemCode, extra: Partial<CompileProblem> = {}): void => { problems.push({ code, ...at, ...extra }); };

  if (name === null) p('route_name_invalid');
  else if (cx.seenRouteNames.has(name)) p('route_name_duplicate');
  else cx.seenRouteNames.add(name);
  if (definedKeys(r).some((k) => !ROUTE_KEYS.has(k))) p('route_unknown_field');

  const method = own(r, 'method');
  const methodOk = typeof method === 'string' && METHODS.has(method);
  if (!methodOk) p('route_method_invalid');
  const cls = own(r, 'class');
  if (cls !== 'read' && cls !== 'write') p('route_class_invalid');
  else if (methodOk && WRITE_METHODS.has(method) && cls !== 'write') p('route_class_mismatch');

  const pc = compilePattern(own(r, 'path'), 'path');
  if (!pc.ok) p('route_path_invalid', { pattern: pc.code });
  const captures = pc.ok ? pc.pattern.captures : [];

  // Query
  const allowed = new Set<string>();
  const allowedLower = new Set<string>();
  const forced: [string, ForcedQuery][] = [];
  const forcedLower = new Set<string>();
  const query = own(r, 'query');
  if (query !== undefined) {
    if (!isObj(query) || definedKeys(query).some((k) => k !== 'allowed' && k !== 'forced')) {
      p('query_malformed');
    } else {
      const a = own(query, 'allowed');
      if (!Array.isArray(a) || a.length > MAX_QUERY_PAIRS) {
        p('query_malformed');
      } else {
        for (const k of a as unknown[]) {
          if (typeof k !== 'string' || !QUERY_KEY_RE.test(k)) { p('query_key_invalid'); continue; }
          const lower = k.toLowerCase();
          if (CORE_QUERY_KEYS.has(queryKeyForm(k))) { p('query_key_forbidden'); continue; }
          if (allowedLower.has(lower)) { p('query_key_duplicate'); continue; }
          allowed.add(k);
          allowedLower.add(lower);
        }
      }
      const f = own(query, 'forced');
      if (f !== undefined) {
        if (!isObj(f)) {
          p('query_malformed');
        } else {
          for (const k of Object.keys(f)) {
            const kind = f[k];
            if (!QUERY_KEY_RE.test(k)) { p('query_key_invalid'); continue; }
            if (typeof kind !== 'string' || !FORCED_KINDS.has(kind)) { p('forced_kind_invalid'); continue; }
            const lower = k.toLowerCase();
            if (allowedLower.has(lower)) { p('forced_key_allowed'); continue; }
            if (forcedLower.has(lower)) { p('query_key_duplicate'); continue; }
            forced.push([k, kind as ForcedQuery]);
            forcedLower.add(lower);
          }
        }
      }
    }
  }

  // Headers
  const headers = new Set<string>();
  const hdrs = own(r, 'headers');
  if (hdrs !== undefined) {
    if (!Array.isArray(hdrs) || hdrs.length > MAX_HEADERS) {
      p('headers_malformed');
    } else {
      for (const h of hdrs as unknown[]) {
        if (typeof h !== 'string' || !HEADER_NAME_RE.test(h)) p('header_name_invalid');
        else if (FORBIDDEN_HEADERS.has(h)) p('header_forbidden');
        else if (headers.has(h)) p('header_duplicate');
        else headers.add(h);
      }
    }
  }

  // Body and response limits
  const mb = own(r, 'maxBodyBytes');
  let maxBodyBytes: number | null = null;
  if (mb !== undefined) {
    if (!isInt(mb, 0, MAX_BODY_LIMIT)) p('body_limit_invalid');
    else if (mb > 0 && methodOk && BODYLESS.has(method)) p('body_not_allowed');
    else if (mb > 0) maxBodyBytes = mb;
  }
  const mr = own(r, 'maxResponseBytes');
  if (mr !== undefined && !isInt(mr, 1, cx.responseCeiling)) p('response_limit_invalid');
  const inspect = own(r, 'inspect');
  if (inspect !== undefined && (typeof inspect !== 'string' || !INSPECTOR_ID_RE.test(inspect))) p('inspector_id_invalid');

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
      if (!headers.has(need) || headers.has(opposite)) p('conditional_headers');
    }
  }
  if (overwrites && (method === 'PUT' || method === 'DELETE' || method === 'PATCH') && conditional !== 'match') p('overwrites_unconditional');
  // Destructive methods (review finding B-F1): the protection never depends on a flag the author sets about their own
  // route. DELETE and PATCH are always `conditional: 'match'` + `requiresSnapshot` + `overwrites`; a PUT is always
  // conditional: 'create' (no snapshot, no overwrite: the server refuses to replace an existing item) or 'match' (with
  // both). A missing field is its own closed code; a contradictory one is conditional_binding (above).
  if (method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
    if (cond === undefined) p('conditional_missing');
    const bound = method !== 'PUT' || cond === 'match';
    if (bound && !requiresSnapshot) p('requires_snapshot_missing');
    if (bound && !overwrites) p('overwrites_missing');
  }

  if (problems.length > before || name === null || !pc.ok || !methodOk || (cls !== 'read' && cls !== 'write')) return null;
  return Object.freeze({
    name, endpoint, method: method as HttpMethod, cls, pattern: pc.pattern,
    allowed, allowedLower, forced: Object.freeze(forced.map((x) => Object.freeze(x))), forcedLower, headers, maxBodyBytes,
    maxResponseBytes: typeof mr === 'number' ? mr : cx.responseCeiling,
    inspect: typeof inspect === 'string' ? inspect : null,
    item: typeof item === 'string' ? item : null, owner: typeof owner === 'string' ? owner : null,
    snapshot, requiresSnapshot, overwrites, conditional,
  });
}

function pointerOrFixed(v: unknown, fixed: string): v is string | { json: string } {
  if (v === fixed) return true;
  if (!isObj(v) || definedKeys(v).join(',') !== 'json') return false;
  const j = own(v, 'json');
  return typeof j === 'string' && j.length <= 256 && JSON_POINTER_RE.test(j);
}

function snapshotSpec(v: unknown): SnapshotSpec | null {
  if (!isObj(v) || definedKeys(v).some((k) => k !== 'owner' && k !== 'etag' && k !== 'parse')) return null;
  const o = own(v, 'owner');
  const e = own(v, 'etag');
  const parse = own(v, 'parse');
  if (!pointerOrFixed(o, 'path') || !pointerOrFixed(e, 'header')) return null;
  if (parse !== undefined && (typeof parse !== 'string' || !INSPECTOR_ID_RE.test(parse))) return null;
  return Object.freeze({
    owner: o === 'path' ? 'path' : Object.freeze({ json: (o as { json: string }).json }),
    etag: e === 'header' ? 'header' : Object.freeze({ json: (e as { json: string }).json }),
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
const BOUND = new WeakMap<BoundChecker, BoundInternals>();

/**
 * Binds a compiled declaration to one binding's VALIDATED settings (the manifest schema's output): resolves the hosts
 * that settings name and the extras list. A setting-derived host must pass the same shape and owner-host rules as a
 * fixed one. Any problem → no checker. Never throws.
 */
export function bindSettings(compiled: CompiledManifest, settings: unknown): BindResult {
  const m = MANIFESTS.get(compiled);
  if (m === undefined) return Object.freeze({ ok: false, problems: Object.freeze([Object.freeze({ code: 'checker_unknown' as const })]) });
  const problems: BindProblem[] = [];
  const hosts = new Map<string, HostSet>();
  try {
    for (const ep of m.endpoints.values()) {
      const r = bindHostSet(ep.entry, ep.also, ep.extras, settings, m.publicHostname);
      if (r.ok) hosts.set(ep.name, r.set);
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
    if (problems.length > 0) return Object.freeze({ ok: false, problems: Object.freeze(problems.map((p) => Object.freeze(p))) });
    const checker: BoundChecker = Object.freeze({ id: m.id });
    BOUND.set(checker, Object.freeze({ m, hosts, imap, smtp }));
    return Object.freeze({ ok: true, checker });
  } catch {
    return Object.freeze({ ok: false, problems: Object.freeze([Object.freeze({ code: 'host_decl_invalid' as const })]) });
  }
}

/** Every exact host a bound checker reaches, per endpoint, and its IMAP/SMTP hosts (for the manifest-hosts test). */
export interface BoundHosts {
  readonly endpoints: Readonly<Record<string, { readonly entry: string; readonly exact: readonly string[]; readonly patterns: number }>>;
  readonly imap: string | null;
  readonly smtp: string | null;
}
export function boundHosts(checker: BoundChecker): BoundHosts | null {
  const b = BOUND.get(checker);
  if (b === undefined) return null;
  const endpoints: Record<string, { entry: string; exact: readonly string[]; patterns: number }> = Object.create(null) as Record<string, never>;
  for (const [name, set] of b.hosts) endpoints[name] = Object.freeze({ entry: set.entry, exact: set.exact, patterns: set.patterns.length });
  return Object.freeze({ endpoints: Object.freeze(endpoints), imap: b.imap, smtp: b.smtp });
}

/**
 * Whether `host` is one of the endpoint's hosts for this binding (exact, setting, extras or a label-pattern match),
 * each passing the owner-host rules. For redirect targets and DAV hrefs (SEC-76: every redirect re-validated). Returns
 * null when accepted, else the closed rule.
 */
export function checkHost(checker: BoundChecker, endpoint: string, host: unknown): HostRefusalRule | 'checker_unknown' | null {
  const b = BOUND.get(checker);
  const set = b === undefined || typeof endpoint !== 'string' ? undefined : b.hosts.get(endpoint);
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
}
export type TargetResult = { readonly ok: true; readonly target: ParsedTarget } | { readonly ok: false; readonly rule: TargetRule };

const PATH_CHARS: ReadonlySet<string> = new Set(PATH_ALPHABET);
/** The query alphabet: the path alphabet minus ';', which some servers read as a pair separator (parameter smuggling). */
const QUERY_CHARS: ReadonlySet<string> = new Set([...PATH_ALPHABET].filter((c) => c !== ';'));
const HEX = /^[0-9A-Fa-f]{2}$/;
/** An escape of an unreserved character (letters, digits, '-', '.', '_', '~'): never produced by a canonical encoder. */
const isUnreservedCode = (v: number): boolean => (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x5a) || (v >= 0x61 && v <= 0x7a)
  || v === 0x2d || v === 0x2e || v === 0x5f || v === 0x7e;

/** Scans the escapes of `s`; returns the first problem class or null. */
function escapeProblem(s: string, part: 'path' | 'query'): TargetRule | null {
  for (let i = s.indexOf('%'); i >= 0; i = s.indexOf('%', i + 1)) {
    const hex = s.slice(i + 1, i + 3);
    if (!HEX.test(hex)) return part === 'path' ? 'path_percent_invalid' : 'query_percent_invalid';
    const v = parseInt(hex, 16);
    if (v < 0x20 || v === 0x7f) return part === 'path' ? 'path_encoded_control' : 'query_encoded_control';
    if (part === 'path') {
      if (v === 0x2f || v === 0x5c) return 'path_encoded_separator';
      if (v === 0x2e) return 'path_encoded_dot';
      if (v === 0x25) return 'path_double_encoding';
      if (isUnreservedCode(v)) return 'path_noncanonical_escape';
    }
  }
  return null;
}

function decodes(s: string): boolean {
  try {
    decodeURIComponent(s);
    return true;
  } catch {
    return false;
  }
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
 */
export function parseTarget(path: unknown): TargetResult {
  const bad = (rule: TargetRule): TargetResult => Object.freeze({ ok: false, rule });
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
  for (const ch of pathname) if (!PATH_CHARS.has(ch)) return bad('path_char');
  const pe = escapeProblem(pathname, 'path');
  if (pe !== null) return bad(pe);
  const segs = pathname.split('/').slice(1);
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!;
    if (s === '.' || s === '..') return bad('path_dot_segment');
    if (s === '' && i < segs.length - 1) return bad('path_empty_segment');
  }
  if (!decodes(pathname)) return bad('path_percent_invalid');
  const pairs: [string, string][] = [];
  if (query !== null) {
    if (query.length === 0) return bad('query_empty');
    if (query.includes('?')) return bad('query_second_question');
    for (const ch of query) if (!QUERY_CHARS.has(ch)) return bad('query_char');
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
      const key = decodeURIComponent(rawKey);
      if (!QUERY_KEY_RE.test(key)) return bad('query_key_invalid');
      pairs.push([key, value]);
    }
  }
  return Object.freeze({
    ok: true,
    target: Object.freeze({ pathname, query, pairs: Object.freeze(pairs.map((p) => Object.freeze(p))) }),
  });
}

// =====================================================================================================================
// The per-request check

/** The closed rules a request is refused by (logged with the route name; never a value). */
export const REFUSAL_RULES = [
  ...TARGET_RULES,
  'checker_unknown', 'request_malformed', 'route_unknown', 'route_endpoint_mismatch', 'method_mismatch', 'path_unmatched',
  'capture_encoding', 'query_core_key', 'query_forced_key', 'query_key_case', 'query_key_unknown', 'headers_malformed',
  'headers_too_many', 'headers_too_large', 'header_name_invalid', 'header_name_case', 'header_forbidden', 'header_not_listed',
  'header_value_invalid', 'header_value_crlf', 'header_value_control', 'header_value_non_ascii', 'header_value_empty',
  'header_value_whitespace', 'header_value_too_long', 'conditional_header', 'body_not_allowed', 'body_malformed',
  'body_too_large', 'host_malformed', 'host_forbidden', 'host_not_declared', 'forced_value_missing',
  'forced_value_invalid', 'target_too_long', 'internal_error',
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
}
export type CheckResult = RouteMatch | RouteRefusal;

function refuse(rule: RefusalRule, route: string | null, reason: RouteRefusal['reason'] = 'route_refused'): RouteRefusal {
  return Object.freeze({ ok: false, reason, rule, route });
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

function headerValueRule(v: string): RefusalRule | null {
  if (/[\r\n]/.test(v)) return 'header_value_crlf';
  if (/[\x00-\x08\x0b-\x1f\x7f]/.test(v)) return 'header_value_control';
  if (/[^\t\x20-\x7e]/.test(v)) return 'header_value_non_ascii';
  if (v.length === 0) return 'header_value_empty';
  if (/^[\t ]|[\t ]$/.test(v)) return 'header_value_whitespace';
  if (v.length > MAX_HEADER_VALUE) return 'header_value_too_long';
  return null;
}

// Byte bodies (review finding B-F2). A connector-supplied object is examined only with these intrinsics, captured when
// the module loads: none of them runs code of the object (a getter, an overridden method, a Proxy trap, a species
// constructor), and nothing is read through the object's own or inherited properties.
const isView = ArrayBuffer.isView;
const protoOf = Object.getPrototypeOf;
const U8_PROTO: object = Uint8Array.prototype;
const TYPED_ARRAY_PROTO = protoOf(Uint8Array.prototype) as object;
const intrinsicGetter = (name: PropertyKey): ((this: unknown) => unknown) => {
  const get = Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTO, name)?.get;
  if (typeof get !== 'function') throw new Error('routes: typed array intrinsics missing');
  return get as (this: unknown) => unknown;
};
/** %TypedArray%.prototype[@@toStringTag] and .byteLength: read the internal slots only. */
const TAG_OF = intrinsicGetter(Symbol.toStringTag);
const BYTE_LENGTH_OF = intrinsicGetter('byteLength');
const U8_FROM = Uint8Array;

/** True only for a genuine Uint8Array: a real typed-array view (a Proxy is not one) tagged Uint8Array internally, whose
 *  prototype is exactly Uint8Array.prototype (a subclass, or another view re-prototyped, is not). */
function isGenuineBytes(v: unknown): v is Uint8Array {
  if (typeof v !== 'object' || v === null || !isView(v)) return false;
  return Reflect.apply(TAG_OF, v, []) === 'Uint8Array' && protoOf(v) === U8_PROTO;
}

/** The internal byte length of a genuine Uint8Array (0 when its buffer is detached), else null. Runs no code of `v`. */
export function genuineByteLength(v: unknown): number | null {
  if (!isGenuineBytes(v)) return null;
  const n = Reflect.apply(BYTE_LENGTH_OF, v, []);
  return typeof n === 'number' ? n : null;
}

/**
 * A private copy of a genuine Uint8Array's bytes (only the view's own range: a view with an offset copies its window; a
 * view over a shared or resizable buffer is copied into a fresh, fixed-length, unshared buffer), or null when `v` is not
 * a genuine Uint8Array or cannot be copied (a detached buffer, a view out of bounds of a shrunk buffer). `new
 * Uint8Array(typedArray)` reads the source's internal slots only. Every byte body the gateway measures, inspects, sends
 * or hands to core code is such a copy, made from the connector's object exactly once.
 */
export function copyBytes(v: unknown): Uint8Array | null {
  if (!isGenuineBytes(v)) return null;
  try {
    return new U8_FROM(v);
  } catch {
    return null;
  }
}

const REQUEST_FIELDS = ['route', 'method', 'path', 'host', 'headers', 'body'] as const;
type RequestFields = Partial<Record<(typeof REQUEST_FIELDS)[number], unknown>>;
/** The request's own DATA properties, each read once; an accessor property (whose getter would run connector code and
 *  could answer differently each time) makes the request malformed (null). Inherited properties are not read. */
function requestFields(req: object): RequestFields | null {
  const out: RequestFields = Object.create(null) as RequestFields;
  for (const k of REQUEST_FIELDS) {
    const d = Object.getOwnPropertyDescriptor(req, k);
    if (d === undefined) continue;
    if (!('value' in d)) return null;
    const v: unknown = d.value;
    if (v !== undefined) out[k] = v;
  }
  return out;
}

/**
 * Checks one request of a connector against the bound checker, in the order of D§6.2: route (and that it belongs to
 * `endpoint`), method (exact, case-sensitive), target (parseTarget), path pattern (anchored, linear-time VM), captures
 * (must percent-decode), query keys, headers, the route's precondition header, body, host, forced values. Returns a
 * RouteMatch whose `url` / `target` is the only thing the handle may send, or a refusal with one closed reason and
 * rule. The binding's mode (write routes in read-only mode → disabled{read_only}), inspectors and snapshot binding are
 * the handle's: the match carries the facts it needs. Never throws.
 */
export function checkRequest(checker: BoundChecker, endpoint: string, req: HttpRequest | unknown, forced: ForcedValues = {}): CheckResult {
  let routeName: string | null = null;
  try {
    const b = BOUND.get(checker);
    if (b === undefined) return refuse('checker_unknown', null);
    if (!isObj(req)) return refuse('request_malformed', null);
    const f = requestFields(req);
    if (f === null) return refuse('request_malformed', null);
    const rn = f.route;
    const route = typeof rn === 'string' ? b.m.routes.get(rn) : undefined;
    if (route === undefined) return refuse('route_unknown', null);
    routeName = route.name;
    if (route.endpoint !== endpoint) return refuse('route_endpoint_mismatch', routeName);
    const ep = b.m.endpoints.get(route.endpoint)!;
    if (f.method !== route.method) return refuse('method_mismatch', routeName);

    // Target and path pattern
    const t = parseTarget(f.path);
    if (!t.ok) return refuse(t.rule, routeName);
    const { pathname, query: rawQuery, pairs } = t.target;
    const run = execPattern(route.pattern, pathname);
    if (run.captures === null) return refuse('path_unmatched', routeName);
    const captures: Record<string, Capture> = Object.create(null) as Record<string, Capture>;
    for (const name of route.pattern.captures) {
      const raw = run.captures[name] ?? '';
      let decoded: string;
      try {
        decoded = decodeURIComponent(raw);
      } catch {
        return refuse('capture_encoding', routeName);
      }
      captures[name] = Object.freeze({ raw, decoded });
    }

    // Query keys
    const queryView = new Map<string, string[]>();
    for (const [key, value] of pairs) {
      const lower = key.toLowerCase();
      if (CORE_QUERY_KEYS.has(queryKeyForm(key))) return refuse('query_core_key', routeName);
      if (route.forcedLower.has(lower)) return refuse('query_forced_key', routeName);
      if (!route.allowed.has(key)) return refuse(route.allowedLower.has(lower) ? 'query_key_case' : 'query_key_unknown', routeName);
      const list = queryView.get(key) ?? [];
      list.push(decodeURIComponent(value));
      queryView.set(key, list);
    }

    // Headers
    const rawHeaders = f.headers;
    const headers: Record<string, string> = Object.create(null) as Record<string, string>;
    if (rawHeaders !== undefined) {
      if (!isObj(rawHeaders)) return refuse('headers_malformed', routeName);
      const proto = Object.getPrototypeOf(rawHeaders) as unknown;
      if (proto !== Object.prototype && proto !== null) return refuse('headers_malformed', routeName);
      if (Object.getOwnPropertySymbols(rawHeaders).length > 0) return refuse('headers_malformed', routeName);
      const names = Object.getOwnPropertyNames(rawHeaders);
      if (names.length > MAX_HEADERS) return refuse('headers_too_many', routeName);
      let bytes = 0;
      for (const name of names) {
        const desc = Object.getOwnPropertyDescriptor(rawHeaders, name);
        if (desc === undefined || !('value' in desc) || desc.enumerable !== true) return refuse('headers_malformed', routeName);
        const value: unknown = desc.value;
        if (FORBIDDEN_HEADERS.has(name.toLowerCase())) return refuse('header_forbidden', routeName);
        if (!HEADER_NAME_RE.test(name)) return refuse(HEADER_NAME_RE.test(name.toLowerCase()) ? 'header_name_case' : 'header_name_invalid', routeName);
        if (!route.headers.has(name)) return refuse('header_not_listed', routeName);
        if (typeof value !== 'string') return refuse('header_value_invalid', routeName);
        const vr = headerValueRule(value);
        if (vr !== null) return refuse(vr, routeName);
        bytes += name.length + value.length + 4;
        headers[name] = value;
      }
      if (bytes > MAX_HEADER_BYTES) return refuse('headers_too_large', routeName);
    }
    if (route.conditional === 'create'
      && (headers['if-none-match'] !== '*' || Object.prototype.hasOwnProperty.call(headers, 'if-match'))) return refuse('conditional_header', routeName);
    if (route.conditional === 'match'
      && (headers['if-match'] === undefined || headers['if-match'] === '' || Object.prototype.hasOwnProperty.call(headers, 'if-none-match'))) {
      return refuse('conditional_header', routeName);
    }

    // Body (review finding B-F2): no method, accessor or `instanceof` of the connector's object is ever used. A byte body
    // must be a genuine Uint8Array (copyBytes); THE COPY is what is measured, inspected and sent.
    const rawBody = f.body;
    let body: Uint8Array | null = null;
    if (rawBody !== undefined) {
      if (route.maxBodyBytes === null || BODYLESS.has(route.method)) return refuse('body_not_allowed', routeName);
      if (typeof rawBody === 'string') {
        if (!rawBody.isWellFormed()) return refuse('body_malformed', routeName);
        if (rawBody.length > route.maxBodyBytes || utf8Length(rawBody) > route.maxBodyBytes) return refuse('body_too_large', routeName);
        body = new TextEncoder().encode(rawBody);
      } else {
        // Refused unread when its internal length is already over the limit (no copy of an oversized body is made).
        const len = genuineByteLength(rawBody);
        if (len === null) return refuse('body_malformed', routeName);
        if (len > route.maxBodyBytes) return refuse('body_too_large', routeName);
        body = copyBytes(rawBody);
        if (body === null) return refuse('body_malformed', routeName);
      }
      if (body.byteLength > route.maxBodyBytes) return refuse('body_too_large', routeName);
    }

    // Host
    const set = b.hosts.get(ep.name);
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
      if (typeof v !== 'string' || !FORCED_VALUE_RE.test(v)) return refuse('forced_value_invalid', routeName);
      forcedPairs.push(`${key}=${v}`);
      const list = queryView.get(key) ?? [];
      list.push(v);
      queryView.set(key, list);
    }
    const base = rawQuery === null ? pathname : `${pathname}?${rawQuery}`;
    const target = forcedPairs.length === 0 ? base : `${base}${rawQuery === null ? '?' : '&'}${forcedPairs.join('&')}`;
    if (target.length > MAX_TARGET) return refuse('target_too_long', routeName);

    const query: Record<string, readonly string[]> = Object.create(null) as Record<string, readonly string[]>;
    for (const [k, v] of queryView) query[k] = Object.freeze(v);
    const item = route.item === null ? null : captures[route.item]?.decoded ?? null;
    const owner = route.owner === null ? null : captures[route.owner]?.decoded ?? null;
    const match: RouteMatch = {
      ok: true, endpoint: ep.name, route: route.name, method: route.method, class: route.cls, auth: ep.auth, host, target,
      url: `https://${host}${target}`, pathname, query: Object.freeze(query), captures: Object.freeze(captures), item, owner,
      headers: Object.freeze(headers), body, maxBodyBytes: route.maxBodyBytes, maxResponseBytes: route.maxResponseBytes,
      inspect: route.inspect, snapshot: route.snapshot, requiresSnapshot: route.requiresSnapshot, overwrites: route.overwrites,
      conditional: route.conditional,
    };
    return Object.freeze(match);
  } catch {
    return refuse('internal_error', routeName);
  }
}
