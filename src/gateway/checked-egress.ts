// The observe-mode checked-egress decorator (GATEWAY-P4c plan §4, §5(e), §6 D4c-0, §7 W4).
//
// D4c-0 ships the route-spec checker in OBSERVE mode: every DAV and linked-mail API request today's code sends through
// the services' egress is ALSO run through the checker against the real manifest, a mismatch is LOGGED, and the request
// always goes out exactly as today. The owner reads a day of logs; clean logs are the gate for enforcing (D4c-mail on).
// So this module must be invisible to behaviour and an honest predictor of the enforcing handle:
//
//  - PASS-THROUGH. Each wrapped method calls the wrapped egress's method with the ORIGINAL argument list (the same
//    objects, the same order, the egress as `this`), synchronously, and returns its return value (the same promise
//    object) or lets its synchronous throw propagate unchanged. No await, no new promise in the caller's chain, no
//    retry, no rewrite. `openTcp` (IMAP, SMTP) is passed through without any check.
//  - ORDER. Request facts are copied synchronously BEFORE the call (so the checker sees exactly what is about to be
//    sent), the checker runs synchronously AFTER the call has been handed to the wrapped egress (so its CPU never
//    delays a request and nothing can reorder today's calls: the recorded call order is pinned by the equivalence
//    golden). The response side (DAV `finalUrl` host) is a side branch `.then(observe, ignore)` on the returned native
//    promise: it reads one string property of the result, never the body, and never rejects.
//  - NEVER THROWS. All of this module's own work is wrapped; a failure of the registry, the compiler, the checker or
//    the logger becomes at most one `checker_error` line (or nothing, if the logger itself throws) and the call
//    proceeds untouched.
//  - CLOSED LOG LINES. One `upstream` warn line per observation through the allowlisted logger (core/log.ts), with only
//    closed fields: `reason` = the observation code (OBSERVATION_CODES), `connector` = the connector id, `upstream` = the
//    endpoint name, `method` (a known HTTP method only), `route` (a DECLARED route name only), `code` (a checker rule or
//    problem code from the checker's closed lists only), `count` (write_ambiguous: accepting routes). Never a URL,
//    path, query, host, header value, body, id, cid, or anything derived from them.
//  - BOUNDED. Each declaration is compiled (and, the DAV and REST connectors having fixed hosts, bound) at most once
//    per isolate and public hostname, lazily on first use; a declaration that fails produces one `checker_unavailable`
//    line and then stays silent. Lines are capped per isolate at OBSERVE_CAP per (connector, observation code, rule
//    code); the first line past the cap is one `observe_capped` line (its `code` names the capped observation and its
//    `decision` the capped rule code, when that observation carries one), then silence for that triple.
//    Both the built checkers and the counts are held per CheckerSource; production has exactly one (the real one), so
//    they are per isolate. Tests get fresh state by passing a fresh source (there is no reset hook).
//
// WHICH CONNECTOR. From the call's own closed argument, never from the URL: davFetch `service` 'caldav' → the live
// `icloud-calendar` binding's connector, endpoint `caldav`; 'carddav' → `icloud-contacts`/`carddav` (in D4c-0 every DAV
// request is the synthesized `icloud` account's; the egress pin admits only iCloud hosts). linkedFetch `target` 'graph'
// → `graph-mail`/`graph`; 'gmail' → `gmail-mail`/`gmail`. Anything else → `connector_unknown` (egress refuses it anyway).
//
// EXCLUDED, deliberately (core OAuth traffic, not connector routes; they never go through connector handles):
//  - linkedFetch to the token and revocation targets 'ms-token', 'google-token' and 'google-revoke' (refresh and code
//    grants, Google's revocation at account removal): told apart by the closed `target` argument.
//  - The sign-in flow's identity reads (gateway/oauth/identity.ts identityOf: GRAPH_ME_PATH, GMAIL_PROFILE_PATH): told
//    apart by the exact (target, path) pairs, byte-equal, taken from that module. Today they never reach this decorator
//    (the sign-in flow builds no services); the exclusion keeps them silent if that changes. Any other /v1.0/me or
//    /gmail/v1/users/me path is still checked.
//  - S2: every API request that is not a GET (the bearer writes: a connector's POST or PATCH write route, and the core's
//    send recipes). The enforcing handle already checked a connector's write against its route and inspector before the
//    vault sent it, the core's sends are not connector routes at all, and the egress pins every write by method, path and
//    the call's abilities; observing them would only log noise (a send would read as route_unmatched). They pass
//    through untouched, with no line.
//
// WHAT AN OBSERVATION PREDICTS (the closed OBSERVATION_CODES):
//  - route_unmatched: no route of the endpoint with the request's method accepts it (`code` = the most specific
//    refusal rule; `route` = the attempted route when one can be named). Enforcing would refuse the request.
//  - host_unmatched: the request host fails the endpoint's host check (`code` = the host rule). Enforcing would refuse.
//  - final_host_unmatched: the response's final URL (after egress-followed redirects) has a host the endpoint does not
//    declare. Enforcing would refuse the redirect.
//  - url_differs: a route accepts, but the string the enforcing handle would send (DAV: RouteMatch.url; linked:
//    RouteMatch.target) is not byte-identical to the string sent today.
//  - limit_differs: routes accept, but none declares the response limit this call passes.
//  - write_ambiguous: a write is accepted by more than one route (enforcing names one route; the declaration does not
//    decide which).
//  - connector_unknown, checker_unavailable, checker_error, observe_capped: about the observer itself.
// Not predicted here (handle-level, D4c-calendar/contacts): snapshot binding, inspectors, the gate's forced query values.
import type { DavHttpRequest, DavHttpResponse, Egress, LinkedHttpRequest, LinkedHttpResponse } from '../core/egress';
import type { LogFields, Logger } from '../core/log';
import { HOST_PROBLEM_CODES, HOST_REFUSAL_RULES } from './hosts';
import {
  bindSettings, type BoundChecker, checkHost, checkRequest, type CheckResult, COMPILE_PROBLEM_CODES, compileManifest,
  REFUSAL_RULES, type RouteMatch, type RouteRefusal, TARGET_RULES,
} from './routes';
import { CONNECTOR_DECLS } from './registry';
import { GMAIL_PROFILE_PATH, GRAPH_ME_PATH } from './oauth/identity';

// =====================================================================================================================
// Vocabularies

export const OBSERVATION_CODES = [
  'route_unmatched', 'host_unmatched', 'final_host_unmatched', 'url_differs', 'limit_differs', 'write_ambiguous',
  'connector_unknown', 'checker_unavailable', 'checker_error', 'observe_capped',
] as const;
export type ObservationCode = (typeof OBSERVATION_CODES)[number];

/** Lines per isolate per (connector, observation code, rule code) before the single `observe_capped` line. */
export const OBSERVE_CAP = 10;

/** The connectors and endpoints the live egress calls belong to, keyed by the call's own closed argument. */
export const DAV_CONNECTORS: Readonly<Record<'caldav' | 'carddav', { readonly connector: 'icloud-calendar' | 'icloud-contacts'; readonly endpoint: string }>> =
  Object.freeze({
    caldav: Object.freeze({ connector: 'icloud-calendar', endpoint: 'caldav' } as const),
    carddav: Object.freeze({ connector: 'icloud-contacts', endpoint: 'carddav' } as const),
  });
export const LINKED_CONNECTORS: Readonly<Record<'graph' | 'gmail', { readonly connector: 'graph-mail' | 'gmail-mail'; readonly endpoint: string }>> =
  Object.freeze({
    graph: Object.freeze({ connector: 'graph-mail', endpoint: 'graph' } as const),
    gmail: Object.freeze({ connector: 'gmail-mail', endpoint: 'gmail' } as const),
  });
/** Linked targets that are core OAuth traffic (token grants, Google's revocation): never checked. */
export const EXCLUDED_LINKED_TARGETS: readonly string[] = Object.freeze(['ms-token', 'google-token', 'google-revoke']);
/** The sign-in flow's identity reads (identity.ts identityOf), byte-exact: never checked. */
export const EXCLUDED_IDENTITY_READS: Readonly<Record<'graph' | 'gmail', string>> = Object.freeze({
  graph: GRAPH_ME_PATH,
  gmail: GMAIL_PROFILE_PATH,
});

const METHODS: ReadonlySet<string> = new Set(['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'PROPFIND', 'REPORT']);
const WRITE_METHODS: ReadonlySet<string> = new Set(['PUT', 'PATCH', 'DELETE', 'POST']);
/** Every rule or problem code a line's `code` may carry (the checker's closed lists, plus our observation codes for observe_capped). */
const LOGGABLE_CODES: ReadonlySet<string> = new Set<string>([
  ...REFUSAL_RULES, ...HOST_REFUSAL_RULES, ...HOST_PROBLEM_CODES, ...COMPILE_PROBLEM_CODES, ...OBSERVATION_CODES,
  'checker_unknown', 'header_duplicate',
]);
/** Rules that refuse the request whatever route is tried (the target alphabet and shape): no route name is reported. */
const ROUTE_INDEPENDENT: ReadonlySet<string> = new Set<string>([...TARGET_RULES, 'request_malformed', 'path_unmatched', 'method_mismatch']);
const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

// =====================================================================================================================
// Checkers: compiled and bound lazily, at most once per isolate per (source, public hostname, connector)

/** The checker functions and the declarations used; the real ones by default (tests inject failures). */
export interface CheckerSource {
  readonly decls: Readonly<Record<string, unknown>>;
  readonly compileManifest: typeof compileManifest;
  readonly bindSettings: typeof bindSettings;
  readonly checkRequest: typeof checkRequest;
  readonly checkHost: typeof checkHost;
}
const REAL_SOURCE: CheckerSource = Object.freeze({ decls: CONNECTOR_DECLS, compileManifest, bindSettings, checkRequest, checkHost });

interface RouteInfo { readonly name: string; readonly write: boolean }
/** A bound checker plus, per endpoint and method, the declared routes to try (the checker checks one named route). */
export interface ObservedChecker {
  readonly connector: string;
  readonly checker: BoundChecker;
  readonly routes: ReadonlyMap<string, ReadonlyMap<string, readonly RouteInfo[]>>;
  /** Every declared route name (only these may be logged). */
  readonly names: ReadonlySet<string>;
}
type Built = { ok: true; c: ObservedChecker } | { ok: false; code: string; endpoint: string | null };

const MAX_HOSTNAMES = 4;
const BUILT = new WeakMap<CheckerSource, Map<string, Map<string, Built>>>();

function build(source: CheckerSource, connector: string, publicHostname: string): Built {
  const decl = own(source.decls, connector) ? source.decls[connector] : undefined;
  if (decl === undefined) return { ok: false, code: 'checker_unknown', endpoint: null };
  const compiled = source.compileManifest(decl, publicHostname);
  if (!compiled.ok) {
    const p = compiled.problems[0];
    return { ok: false, code: p?.code ?? 'declaration_malformed', endpoint: p?.endpoint ?? null };
  }
  // The fixed-host connectors bind with no settings (their hosts name no setting).
  const bound = source.bindSettings(compiled.manifest, {});
  if (!bound.ok) {
    const p = bound.problems[0];
    return { ok: false, code: p?.code ?? 'checker_unknown', endpoint: p?.endpoint ?? null };
  }
  const routes = new Map<string, Map<string, RouteInfo[]>>();
  const names = new Set<string>();
  const http = (decl as { egress?: { http?: readonly { name: string; routes: readonly { name: string; method: string; class: string }[] }[] } }).egress?.http ?? [];
  for (const ep of http) {
    const byMethod = new Map<string, RouteInfo[]>();
    for (const r of ep.routes) {
      const list = byMethod.get(r.method) ?? [];
      list.push(Object.freeze({ name: r.name, write: r.class === 'write' }));
      byMethod.set(r.method, list);
      names.add(r.name);
    }
    routes.set(ep.name, byMethod);
  }
  return { ok: true, c: Object.freeze({ connector, checker: bound.checker, routes, names }) };
}

/**
 * The compiled and bound checker of `connector` for this isolate and public hostname, built on first use; the result
 * (a checker or the closed failure) is kept, so a declaration is compiled at most once. `fresh` is true on the call
 * that built it. Throws only if `source` throws (the decorator catches).
 */
function checkerFor(source: CheckerSource, connector: string, publicHostname: string): { built: Built; fresh: boolean } {
  let perSource = BUILT.get(source);
  if (perSource === undefined) {
    perSource = new Map();
    BUILT.set(source, perSource);
  }
  let perHost = perSource.get(publicHostname);
  if (perHost === undefined) {
    if (perSource.size >= MAX_HOSTNAMES) perSource.delete(perSource.keys().next().value as string);
    perHost = new Map();
    perSource.set(publicHostname, perHost);
  }
  const hit = perHost.get(connector);
  if (hit !== undefined) return { built: hit, fresh: false };
  const built = build(source, connector, publicHostname);
  perHost.set(connector, built);
  return { built, fresh: true };
}

/** The real compiled and bound checker of `connector` (for the replay corpus); null when it does not compile or bind. */
export function observedChecker(connector: string, publicHostname: string): ObservedChecker | null {
  const { built } = checkerFor(REAL_SOURCE, connector, publicHostname);
  return built.ok ? built.c : null;
}

// =====================================================================================================================
// Observation lines and their caps (per isolate)

/** Lines emitted per (connector, observation code, rule code), per checker source: the real source's counts are per isolate. */
const COUNTS = new WeakMap<CheckerSource, Map<string, number>>();

interface Line {
  readonly reason: ObservationCode;
  readonly connector?: string;
  readonly endpoint?: string;
  readonly method?: unknown;
  readonly route?: string | null;
  readonly code?: string | null;
  readonly count?: number;
  readonly names?: ReadonlySet<string>;
}

function emit(source: CheckerSource, log: Logger, l: Line): void {
  let counts = COUNTS.get(source);
  if (counts === undefined) {
    counts = new Map();
    COUNTS.set(source, counts);
  }
  // The rule code as it would be logged (closed: an unknown one is internal_error), so the cap key stays closed too.
  const code = typeof l.code === 'string' ? (LOGGABLE_CODES.has(l.code) ? l.code : 'internal_error') : null;
  // Keyed by connector, observation AND rule code (review finding A-1): a frequent rule cannot use up the lines of a
  // rarer one. Every part is from a closed list, so the map stays bounded.
  const key = `${l.connector ?? '-'}|${l.reason}|${code ?? '-'}`;
  const n = (counts.get(key) ?? 0) + 1;
  if (n > OBSERVE_CAP + 1) return;
  counts.set(key, n);
  const base: LogFields = {};
  if (l.connector !== undefined) base.connector = l.connector;
  if (l.endpoint !== undefined) base.upstream = l.endpoint as LogFields['upstream'];
  if (n === OBSERVE_CAP + 1) {
    // `code` names the capped observation; `decision` the capped rule code (absent when that observation has none).
    log.warn('upstream', { ...base, reason: 'observe_capped', code: l.reason, ...(code !== null ? { decision: code } : {}) });
    return;
  }
  const f: LogFields = { ...base, reason: l.reason };
  if (typeof l.method === 'string' && METHODS.has(l.method)) f.method = l.method;
  if (typeof l.route === 'string' && l.names !== undefined && l.names.has(l.route)) f.route = l.route;
  if (code !== null) f.code = code;
  if (typeof l.count === 'number') f.count = l.count;
  log.warn('upstream', f);
}

/** Emits, swallowing a throwing logger. */
function safeEmit(source: CheckerSource, log: Logger, l: Line): void {
  try {
    emit(source, log, l);
  } catch {
    // The logger failed: nothing else to do; the call proceeds.
  }
}

// =====================================================================================================================
// The check of one request

interface Facts {
  readonly connector: string;
  readonly endpoint: string;
  readonly method: unknown;
  /** The host as written in the URL (DAV), or the linked target's fixed host. */
  readonly host: string | null;
  /** Path plus query as sent. */
  readonly target: string | null;
  /** The exact string the enforcing handle must reproduce: the DAV url, or the linked path. */
  readonly sent: unknown;
  readonly headers: Record<string, unknown> | null;
  readonly headerCollision: boolean;
  readonly body: unknown;
  readonly maxResponseBytes: unknown;
  /** DAV: compare RouteMatch.url; linked: RouteMatch.target. */
  readonly compare: 'url' | 'target';
}

/** Splits an absolute https URL into the authority and the rest, losslessly (no decoding, no normalization). */
function splitUrl(url: unknown): { host: string; target: string } | null {
  if (typeof url !== 'string' || !url.startsWith('https://')) return null;
  const rest = url.slice('https://'.length);
  const slash = rest.indexOf('/');
  return slash < 0 ? { host: rest, target: '' } : { host: rest.slice(0, slash), target: rest.slice(slash) };
}

/**
 * The host of a DAV response's final URL exactly as the enforcing handle accepts one (handles.ts acceptedFinalUrl): the
 * URL parses, is https, has port 443 or none (an explicit `:443` is accepted), and has no userinfo; the parsed hostname
 * is then checked against the endpoint's hosts. Null otherwise (observed as host_malformed). Restated, not shared: this
 * module is on the live path and must not import handles.ts; test/unit/gateway/checked-egress.test.ts ties the two
 * verdicts together over the same URLs.
 */
export function finalUrlHost(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || (u.port !== '' && u.port !== '443') || u.username !== '' || u.password !== '') return null;
  return u.hostname;
}

/** How far into one route's checks (checkRequest's order) a refusal got: 0 = not past the path. */
function stage(rule: string): number {
  if (ROUTE_INDEPENDENT.has(rule)) return 0;
  if (rule === 'capture_encoding') return 1;
  if (rule.startsWith('query_')) return 2;
  if (rule.startsWith('header_value_')) return 4;
  if (rule.startsWith('header') || rule === 'conditional_header') return 3;
  if (rule.startsWith('body_')) return 5;
  if (rule.startsWith('host_')) return 6;
  if (rule.startsWith('forced_') || rule === 'target_too_long') return 7;
  return 0;
}

/** The refusal that got furthest into its route (the first of equals); the route the request most nearly fits. */
function bestRefusal(refusals: readonly RouteRefusal[]): RouteRefusal | undefined {
  let best: RouteRefusal | undefined;
  for (const r of refusals) if (best === undefined || stage(r.rule) > stage(best.rule)) best = r;
  return best;
}

function checkFacts(source: CheckerSource, c: ObservedChecker, f: Facts, log: Logger): void {
  const at = { connector: f.connector, endpoint: f.endpoint, method: f.method, names: c.names };
  // Host first, on its own, so a host problem is visible whatever the route verdict.
  let hostOk = false;
  if (f.host !== null) {
    const hr = source.checkHost(c.checker, f.endpoint, f.host);
    if (hr !== null) safeEmit(source, log, { ...at, reason: 'host_unmatched', code: hr });
    else hostOk = true;
  }
  const candidates = typeof f.method === 'string' ? c.routes.get(f.endpoint)?.get(f.method) ?? [] : [];
  if (candidates.length === 0) {
    safeEmit(source, log, { ...at, reason: 'route_unmatched', code: 'method_mismatch' });
    return;
  }
  if (f.headerCollision) {
    safeEmit(source, log, { ...at, reason: 'route_unmatched', code: 'headers_malformed' });
    return;
  }
  const matches: { m: RouteMatch; write: boolean }[] = [];
  const refusals: RouteRefusal[] = [];
  for (const r of candidates) {
    const req: Record<string, unknown> = { route: r.name, method: f.method, path: f.target };
    if (hostOk) req.host = f.host;
    if (f.headers !== null) req.headers = f.headers;
    if (f.body !== undefined) req.body = f.body;
    const res: CheckResult = source.checkRequest(c.checker, f.endpoint, req);
    if (res.ok) matches.push({ m: res, write: r.write });
    else refusals.push(res);
  }
  if (matches.length === 0) {
    const best = bestRefusal(refusals);
    const named = best !== undefined && (stage(best.rule) > 0 || candidates.length === 1);
    safeEmit(source, log, { ...at, reason: 'route_unmatched', code: best?.rule ?? 'internal_error', route: named ? best.route : null });
    return;
  }
  const write = (typeof f.method === 'string' && WRITE_METHODS.has(f.method)) || matches.some((x) => x.write);
  if (write && matches.length > 1) safeEmit(source, log, { ...at, reason: 'write_ambiguous', route: matches[0]!.m.route, count: matches.length });
  const sameLimit = matches.find((x) => x.m.maxResponseBytes === f.maxResponseBytes);
  if (sameLimit === undefined) safeEmit(source, log, { ...at, reason: 'limit_differs', route: matches[0]!.m.route });
  const chosen = (sameLimit ?? matches[0]!).m;
  // Only meaningful when the request named its host (a refused host was checked as the entry host instead).
  if ((f.compare === 'target' || hostOk) && (f.compare === 'url' ? chosen.url : chosen.target) !== f.sent) {
    safeEmit(source, log, { ...at, reason: 'url_differs', route: chosen.route });
  }
}

// =====================================================================================================================
// The decorator

export interface CheckedEgressOptions {
  readonly log: Logger;
  /** The gateway's parsed PUBLIC_HOSTNAME ('' when unknown): hosts at or under it fail the owner-host rule. */
  readonly publicHostname: string;
  /** Tests only: replaces the declarations and checker functions (to inject failures). */
  readonly source?: CheckerSource;
}

/**
 * Wraps an Egress in the observe-mode checker. The result has the same shape; every call reaches `egress` with its
 * original arguments and returns exactly what `egress` returned (or throws exactly what it threw). Never throws or
 * rejects on its own account.
 */
export function checkedEgress(egress: Egress, opts: CheckedEgressOptions): Egress {
  const log = opts.log;
  const source = opts.source ?? REAL_SOURCE;
  const publicHostname = typeof opts.publicHostname === 'string' ? opts.publicHostname : '';

  /** The checker of a connector, logging a build failure once (on the call that built it). */
  const checker = (connector: string, endpoint: string): ObservedChecker | null => {
    const { built, fresh } = checkerFor(source, connector, publicHostname);
    if (built.ok) return built.c;
    if (fresh) safeEmit(source, log, { reason: 'checker_unavailable', connector, endpoint, code: built.code });
    return null;
  };

  const failed = (connector: string | undefined): void => {
    safeEmit(source, log, { reason: 'checker_error', ...(connector !== undefined ? { connector } : {}) });
  };

  /** Copies what a davFetch is about to send (synchronous; may throw on a hostile request: caught by the caller). */
  const davFacts = (req: DavHttpRequest): Facts | Line | null => {
    // S5a: a request signed in as another account is not one of iCloud's connectors' routes. The enforcing handle has
    // already checked it against its own declaration and hosts, so it is not observed (iCloud's own login still is).
    const login = req.login;
    if (login !== undefined && login.account !== 'icloud') return null;
    const service = req.service as unknown;
    const method = req.method as unknown;
    if (typeof service !== 'string' || !own(DAV_CONNECTORS, service)) return { reason: 'connector_unknown', method };
    const { connector, endpoint } = DAV_CONNECTORS[service as 'caldav' | 'carddav'];
    const url = req.url as unknown;
    const split = splitUrl(url);
    const rawHeaders = req.headers as unknown;
    // Lowercased names FOR THE CHECK ONLY (the checker requires them); what is sent is untouched.
    const headers: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    let headerCollision = false;
    for (const [name, value] of Object.entries((rawHeaders ?? {}) as Record<string, unknown>)) {
      const lower = name.toLowerCase();
      if (own(headers, lower)) headerCollision = true;
      headers[lower] = value;
    }
    return {
      connector, endpoint, method, host: split?.host ?? '', target: split?.target ?? null, sent: url, headers, headerCollision,
      body: req.body as unknown, maxResponseBytes: req.maxResponseBytes as unknown, compare: 'url',
    };
  };

  const linkedFacts = (req: LinkedHttpRequest): Facts | Line | null => {
    const target = req.target as unknown;
    if (typeof target === 'string' && EXCLUDED_LINKED_TARGETS.includes(target)) return null;
    // S2: a bearer write (any method but GET) is not observed (see the header).
    const method = req.method as unknown;
    if (method !== undefined && method !== 'GET') return null;
    if (typeof target !== 'string' || !own(LINKED_CONNECTORS, target)) return { reason: 'connector_unknown', method: 'GET' };
    const path = req.path as unknown;
    if (path === EXCLUDED_IDENTITY_READS[target as 'graph' | 'gmail']) return null;
    const { connector, endpoint } = LINKED_CONNECTORS[target as 'graph' | 'gmail'];
    return {
      connector, endpoint, method: 'GET', host: null, target: typeof path === 'string' ? path : null, sent: path, headers: null,
      headerCollision: false, body: undefined, maxResponseBytes: req.maxResponseBytes as unknown, compare: 'target',
    };
  };

  const observe = (facts: Facts | Line | null): void => {
    if (facts === null) return;
    if (!('compare' in facts)) {
      safeEmit(source, log, facts);
      return;
    }
    try {
      const c = checker(facts.connector, facts.endpoint);
      if (c !== null) checkFacts(source, c, facts, log);
    } catch {
      failed(facts.connector);
    }
  };

  /** Response side (DAV): the final URL's host after egress-followed redirects. */
  const observeFinal = (facts: Facts, res: unknown): void => {
    try {
      const finalUrl = res !== null && typeof res === 'object' ? (res as Partial<DavHttpResponse>).finalUrl : undefined;
      if (finalUrl === undefined) return;
      const c = checker(facts.connector, facts.endpoint);
      if (c === null) return;
      const host = finalUrlHost(finalUrl);
      const hr = host === null ? 'host_malformed' : source.checkHost(c.checker, facts.endpoint, host);
      if (hr !== null) safeEmit(source, log, { reason: 'final_host_unmatched', connector: facts.connector, endpoint: facts.endpoint, method: facts.method, code: hr, names: c.names });
    } catch {
      failed(facts.connector);
    }
  };

  function davFetch(...args: unknown[]): Promise<DavHttpResponse> {
    let facts: Facts | Line | null = null;
    let factsFailed = false;
    try {
      facts = davFacts(args[0] as DavHttpRequest);
    } catch {
      factsFailed = true;
    }
    let result: Promise<DavHttpResponse>;
    try {
      result = Reflect.apply(egress.davFetch, egress, args) as Promise<DavHttpResponse>;
    } finally {
      // Runs whether the call returned or threw synchronously; never throws itself.
      if (factsFailed) failed(undefined);
      else observe(facts);
    }
    try {
      if (facts !== null && 'compare' in facts && result instanceof Promise) {
        const f = facts;
        void Promise.prototype.then.call(result, (res: unknown) => observeFinal(f, res), () => undefined);
      }
    } catch {
      failed(undefined);
    }
    return result;
  }

  function linkedFetch(...args: unknown[]): Promise<LinkedHttpResponse> {
    let facts: Facts | Line | null = null;
    let factsFailed = false;
    try {
      facts = linkedFacts(args[0] as LinkedHttpRequest);
    } catch {
      factsFailed = true;
    }
    try {
      // Linked egress never follows a redirect: nothing to check on the response side.
      return Reflect.apply(egress.linkedFetch, egress, args) as Promise<LinkedHttpResponse>;
    } finally {
      if (factsFailed) failed(undefined);
      else observe(facts);
    }
  }

  function openTcp(...args: unknown[]): ReturnType<Egress['openTcp']> {
    return Reflect.apply(egress.openTcp, egress, args) as ReturnType<Egress['openTcp']>;
  }

  return { openTcp, davFetch, linkedFetch } as Egress;
}
