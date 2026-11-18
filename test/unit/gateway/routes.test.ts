// SEC-76 / SEC-98 / SEC-108 (GATEWAY-P4c plan §5(e), §7 W2): the route-spec checker of src/gateway/routes.ts.
// Compile (every problem code, fail closed, no value echoed), bind (setting-derived hosts), and check (one accepting and
// several refusing cases per rule; forced-query override attempts; capture extraction; limits at the boundary; the
// create/replace precondition rule; a canary placed everywhere and absent from every refusal, problem and error; and a
// seeded property test: check never throws, an accepted request re-checks identically from the returned target, and
// the target differs from the input only by the forced pairs). Synthetic declarations only: no real manifest, no
// registry.
import { afterAll, describe, expect, it } from 'vitest';
import { realmIntact } from '../../../src/core/intrinsics';
import {
  bindSettings, type BoundChecker, boundHosts, CALLER_HEADERS_BY_AUTH, checkHost, checkRequest, type CheckResult, COMPILE_PROBLEM_CODES, compileManifest, copyBytes,
  CORE_QUERY_KEYS, DAV_CALLER_HEADERS, FORBIDDEN_HEADERS, genuineByteLength, METHOD_OVERRIDE_QUERY_KEYS,
  type CompileProblem, type CompileProblemCode, type ForcedValues, MAX_HEADER_VALUE, MAX_HEADERS, MAX_PATHNAME, MAX_QUERY_PAIRS,
  MAX_TARGET, parseTarget, REFUSAL_RULES, type RefusalRule, type RouteMatch, type RouteRefusal, TARGET_RULES,
} from '../../../src/gateway/routes';

const PUBLIC = 'pyramid.example.net';
const CANARY = 'zqCANARYq7';
const Settings = { safeParse: (x: unknown) => ({ success: true as const, data: x }) };
const LIMITS = { concurrency: 2, requestMs: 30_000, maxResponseBytes: 1_048_576 } as const;
const EV = '/[0-9]+/calendars/(?<owner>[^/]+)/(?<item>[^/]+\\.ics)';
/** The five caller headers a basic (DAV) route may list since D4c-mail-1 (routes.ts DAV_CALLER_HEADERS). */
const DAV_HEADERS = ['depth', 'content-type', 'if-match', 'if-none-match', 'prefer'] as const;

/** A CalDAV-shaped declaration as the plan's §4 table describes it, with the create/replace conditional field. */
const DAV = {
  id: 'test-caldav', category: 'calendar', label: 'Test', contract: 1, settings: Settings, limits: LIMITS, baseCapabilities: [],
  auth: { kind: 'password', protocols: ['http-basic'] },
  egress: {
    http: [{
      name: 'caldav', host: { fixed: 'caldav.example.com' }, alsoHosts: [{ labels: 'p[0-9]{1,3}-caldav', suffix: 'example.com' }],
      extraHostsSetting: 'extraHosts', auth: 'basic',
      routes: [
        { name: 'principal', method: 'PROPFIND', path: '/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096 },
        { name: 'home-list', method: 'PROPFIND', path: '/[0-9]+/calendars/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096 },
        { name: 'events-query', method: 'REPORT', path: '/[0-9]+/calendars/(?<owner>[^/]+)/', class: 'read', owner: 'owner',
          headers: ['depth', 'content-type'], maxBodyBytes: 65_536 },
        { name: 'event-get', method: 'GET', path: EV, class: 'read', item: 'item', owner: 'owner',
          snapshot: { owner: 'path', etag: 'header', parse: 'ics-participants' } },
        { name: 'event-create', method: 'PUT', path: EV, class: 'write', item: 'item', owner: 'owner', conditional: 'create',
          headers: ['content-type', 'if-none-match'], inspect: 'ics-participants', maxBodyBytes: 1000 },
        { name: 'event-put', method: 'PUT', path: EV, class: 'write', item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true,
          conditional: 'match', headers: ['content-type', 'if-match'], inspect: 'ics-participants', maxBodyBytes: 1000 },
        { name: 'event-delete', method: 'DELETE', path: EV, class: 'write', item: 'item', owner: 'owner', requiresSnapshot: true,
          overwrites: true, conditional: 'match', headers: ['if-match'] },
      ],
    }],
  },
} as const;

/** Graph/Gmail-shaped read routes with today's query keys, plus a Google-Calendar-shaped forced-query read. Since
 *  D4c-mail-1 a bearer route lists no caller header, so no PUT, PATCH or DELETE compiles here (its precondition header
 *  could not be listed): the Google-shaped forced-query PATCH lives on the basic MISC fixture. */
const REST = {
  id: 'test-rest', category: 'mail', label: 'Test', contract: 1, settings: Settings, limits: LIMITS, baseCapabilities: [],
  auth: { kind: 'oauth2', provider: 'microsoft', scopes: { read: ['Mail.Read'], write: [] } },
  egress: {
    http: [{
      name: 'graph', host: { fixed: 'graph.example.com' }, auth: 'bearer',
      routes: [
        { name: 'folders', method: 'GET', path: '/v1\\.0/me/mailFolders', class: 'read', query: { allowed: ['$select', '$top', '$skiptoken'] } },
        { name: 'well-known', method: 'GET', path: '/v1\\.0/me/mailFolders/(?:inbox|drafts|sentitems)', class: 'read', query: { allowed: ['$select'] } },
        { name: 'folder', method: 'GET', path: '/v1\\.0/me/mailFolders/(?<folder>[A-Za-z0-9_%-]+)', class: 'read', query: { allowed: ['$select'] } },
        { name: 'messages-list', method: 'GET', path: '/v1\\.0/me/mailFolders/(?<folder>[A-Za-z0-9_%-]+)/messages', class: 'read',
          query: { allowed: ['$select', '$expand', '$top', '$filter', '$orderby', '$search', '$skiptoken', '$skip'] } },
        { name: 'message-raw', method: 'GET', path: '/v1\\.0/me/messages/(?<item>[A-Za-z0-9_%-]+)/\\$value', class: 'read', item: 'item',
          maxResponseBytes: 524_288 },
        { name: 'gmail-message', method: 'GET', path: '/gmail/v1/users/me/messages/(?<item>[0-9a-f]{1,32})', class: 'read', item: 'item',
          query: { allowed: ['format', 'metadataHeaders'] } },
        { name: 'event-get', method: 'GET', path: '/calendar/v3/calendars/(?<owner>[^/]+)/events/(?<item>[^/]+)', class: 'read',
          item: 'item', owner: 'owner', snapshot: { owner: 'path', etag: { json: '/etag' } } },
        { name: 'event-instances', method: 'GET', path: '/calendar/v3/calendars/(?<owner>[^/]+)/events/(?<item>[^/]+)/instances', class: 'read',
          item: 'item', owner: 'owner', query: { allowed: ['maxResults'], forced: { sendUpdates: 'calendar.sendUpdates' } } },
      ],
    }],
  },
} as const;

/** S2, the reviewed bearer write rule: Graph- and Gmail-shaped write routes, one per body kind and method. */
const REST_WRITE = {
  id: 'test-rest-write', category: 'mail', label: 'Test', contract: 1, settings: Settings, limits: LIMITS, baseCapabilities: [],
  auth: { kind: 'oauth2', provider: 'microsoft', scopes: { read: ['Mail.Read'], write: ['Mail.ReadWrite'] } },
  egress: {
    http: [{
      name: 'graph', host: { fixed: 'graph.example.com' }, auth: 'bearer',
      routes: [
        { name: 'meta', method: 'GET', path: '/v1\\.0/me/messages/(?<message>[A-Za-z0-9_%-]{1,64})', class: 'read' },
        { name: 'draft', method: 'POST', path: '/v1\\.0/me/messages', class: 'write', bodyType: 'mime-base64', inspect: 'graph-draft-mime', maxBodyBytes: 64 },
        { name: 'move', method: 'POST', path: '/v1\\.0/me/messages/(?<message>[A-Za-z0-9_%-]{1,64})/move', class: 'write', bodyType: 'json',
          inspect: 'graph-move', maxBodyBytes: 256 },
        { name: 'flags', method: 'PATCH', path: '/v1\\.0/me/messages/(?<message>[A-Za-z0-9_%-]{1,64})', class: 'write', bodyType: 'json',
          inspect: 'graph-flags-patch', maxBodyBytes: 256 },
        { name: 'trash', method: 'POST', path: '/gmail/v1/users/me/messages/(?<message>[0-9a-f]{6,32})/trash', class: 'write', bodyType: 'empty',
          inspect: 'gmail-empty-body' },
      ],
    }],
  },
} as const;

const GCAL_EVENT = '/calendar/v3/calendars/(?<owner>[^/]+)/events/(?<item>[^/]+)';
/** Odd shapes the real manifests do not need: a capture that can end inside an escape, every listable header, a second
 *  endpoint, a forced key that is not a core key, and the Google-Calendar-shaped forced-query PATCH (on a basic endpoint:
 *  a bearer endpoint can list no precondition header). Since D4c-mail-1 no POST compiles, so the former POST routes are
 *  write REPORTs, and a basic route lists only the five DAV header names. */
const MISC = {
  id: 'test-misc', category: 'contacts', label: 'Test', contract: 1, settings: Settings, limits: LIMITS, baseCapabilities: [],
  auth: { kind: 'password', protocols: ['http-basic'] },
  egress: {
    http: [
      {
        name: 'misc', host: { fixed: 'api.example.com' }, auth: 'basic',
        routes: [
          { name: 'split', method: 'GET', path: '/s/(?<x>[a-z%]+)[0-9][0-9]', class: 'read', item: 'x' },
          { name: 'many-headers', method: 'REPORT', path: '/h', class: 'write', maxBodyBytes: 16,
            headers: [...DAV_HEADERS] },
          { name: 'notify', method: 'REPORT', path: '/n', class: 'write', query: { allowed: ['a'], forced: { notifyMode: 'calendar.sendUpdates' } } },
          { name: 'event-patch', method: 'PATCH', path: GCAL_EVENT, class: 'write',
            item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, conditional: 'match', headers: ['content-type', 'if-match'],
            query: { allowed: ['conferenceDataVersion'], forced: { sendUpdates: 'calendar.sendUpdates' } }, maxBodyBytes: 65_536,
            inspect: 'google-event-json' },
        ],
      },
      { name: 'other', host: { fixed: 'other.example.com' }, auth: 'none', routes: [{ name: 'o', method: 'GET', path: '/o', class: 'read' }] },
    ],
  },
} as const;

function bind(decl: unknown, settings: unknown = {}): BoundChecker {
  const c = compileManifest(decl, PUBLIC);
  if (!c.ok) throw new Error(`fixture does not compile: ${JSON.stringify(c.problems)}`);
  const b = bindSettings(c.manifest, settings);
  if (!b.ok) throw new Error(`fixture does not bind: ${JSON.stringify(b.problems)}`);
  return b.checker;
}
const dav = bind(DAV, { extraHosts: ['dav-extra.example.org'] });
const rest = bind(REST);
const misc = bind(MISC);
const restw = bind(REST_WRITE);

function ok(r: CheckResult): RouteMatch {
  if (!r.ok) throw new Error(`expected a match, got ${r.reason}/${r.rule}`);
  return r;
}
function refused(r: CheckResult): RouteRefusal {
  if (r.ok) throw new Error(`expected a refusal, got a match on ${r.route}`);
  return r;
}
const enc = new TextEncoder();
const EVPATH = '/123456/calendars/home/abc.def%40example.com.ics';

/** Clone a declaration and apply edits (plain data; the settings schema object is kept). */
type Loose = any; // eslint-disable-line @typescript-eslint/no-explicit-any
function edit(decl: unknown, f: (d: Loose) => void): unknown {
  const { settings, ...data } = decl as { settings: unknown };
  const copy = JSON.parse(JSON.stringify(data)) as Record<string, unknown>;
  copy.settings = settings;
  f(copy);
  return copy;
}
const R0 = { name: 'r', method: 'GET', path: '/a/(?<id>[a-z]+)', class: 'read' };
function withRoutes(...routes: unknown[]): unknown {
  return edit(DAV, (d) => { d.egress.http[0].routes = routes; });
}
function problemsOf(decl: unknown): readonly CompileProblem[] {
  const c = compileManifest(decl, PUBLIC);
  return c.ok ? [] : c.problems;
}

// =====================================================================================================================

describe('compile: accepted declarations', () => {
  it('compiles the three fixtures into frozen, opaque handles', () => {
    const c = compileManifest(DAV, PUBLIC);
    expect(c.ok).toBe(true);
    if (!c.ok) return;
    expect(c.manifest.id).toBe('test-caldav');
    expect(c.manifest.endpoints).toEqual(['caldav']);
    expect(c.manifest.routes).toEqual(['principal', 'home-list', 'events-query', 'event-get', 'event-create', 'event-put', 'event-delete']);
    expect(Object.isFrozen(c)).toBe(true);
    expect(Object.isFrozen(c.manifest)).toBe(true);
    expect(Object.isFrozen(c.manifest.routes)).toBe(true);
    expect(Object.keys(c.manifest).sort()).toEqual(['endpoints', 'id', 'routes']);
  });

  it('a forged handle is not a checker', () => {
    const forgedManifest = { id: 'test-caldav', endpoints: ['caldav'], routes: ['principal'] };
    expect(bindSettings(forgedManifest, {})).toEqual({ ok: false, problems: [{ code: 'checker_unknown' }] });
    const forged = { id: 'test-caldav' } as BoundChecker;
    expect(checkRequest(forged, 'caldav', { route: 'principal', method: 'PROPFIND', path: '/' })).toEqual(
      { ok: false, reason: 'route_refused', rule: 'checker_unknown', route: null });
    expect(checkHost(forged, 'caldav', 'caldav.example.com')).toBe('checker_unknown');
    expect(boundHosts(forged)).toBeNull();
  });

  it('later changes to the declaration object do not change the compiled checker', () => {
    const d = edit(REST, () => undefined) as Loose;
    const c = compileManifest(d, PUBLIC);
    if (!c.ok) throw new Error('fixture');
    d.egress.http[0].routes[0].query.allowed.push('$expand');
    d.egress.http[0].routes[0].path = '/.*';
    d.egress.http[0].host.fixed = 'evil.example.com';
    const b = bindSettings(c.manifest, {});
    if (!b.ok) throw new Error('fixture');
    expect(refused(checkRequest(b.checker, 'graph', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$expand=x' })).rule).toBe('query_key_unknown');
    expect(ok(checkRequest(b.checker, 'graph', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders' })).host).toBe('graph.example.com');
  });
});

describe('compile: every problem code, failing closed', () => {
  const endpoints = (n: number, routesEach = 1): unknown[] => Array.from({ length: n }, (_, i) => ({
    name: `e${i}`, host: { fixed: `e${i}.example.com` }, auth: 'basic',
    routes: Array.from({ length: routesEach }, (_, j) => ({ name: `r${i}-${j}`, method: 'GET', path: `/r${j}`, class: 'read' })),
  }));
  const W = { ...R0, method: 'PUT', class: 'write', maxBodyBytes: 9 };
  const D = { ...R0, method: 'DELETE', class: 'write' };
  const P = { ...R0, method: 'PATCH', class: 'write', maxBodyBytes: 9 };
  /** The three fields every DELETE, PATCH and replacing PUT must carry (B-F1). */
  const BOUND = { requiresSnapshot: true, overwrites: true, conditional: 'match' } as const;
  const CASES: readonly [string, unknown, CompileProblemCode][] = [
    ['not an object', 'decl', 'declaration_malformed'],
    ['null', null, 'declaration_malformed'],
    ['a bad connector id', edit(DAV, (d) => { d.id = 'Bad_Id'; }), 'connector_id_invalid'],
    ['an unknown auth kind', edit(DAV, (d) => { d.auth = { kind: 'apikey' }; }), 'auth_invalid'],
    ['an unknown password protocol', edit(DAV, (d) => { d.auth.protocols = ['pop3']; }), 'auth_invalid'],
    ['a custom slot name', edit(DAV, (d) => { d.auth = { kind: 'custom', slots: ['Key'] }; }), 'auth_invalid'],
    ['a response limit over 8 MiB', edit(DAV, (d) => { d.limits.maxResponseBytes = 9 * 1024 * 1024; }), 'limits_invalid'],
    ['no request deadline', edit(DAV, (d) => { delete d.limits.requestMs; }), 'limits_invalid'],
    ['egress not an object', edit(DAV, (d) => { d.egress = null; }), 'egress_invalid'],
    ['http not an array', edit(DAV, (d) => { d.egress.http = {}; }), 'egress_invalid'],
    ['nine endpoints', edit(DAV, (d) => { d.egress.http = endpoints(9); }), 'too_many_endpoints'],
    ['129 routes', edit(DAV, (d) => { d.egress.http = endpoints(3, 43); }), 'too_many_routes'],
    ['an IMAP host pattern', edit(DAV, (d) => { d.egress.imap = { host: { labels: 'imap', suffix: 'example.com' } }; }), 'mail_host_pattern'],
    ['SMTP port 25', edit(DAV, (d) => { d.egress.smtp = { host: { fixed: 'smtp.example.com' }, ports: [25] }; }), 'smtp_ports_invalid'],
    ['SMTP ports duplicated', edit(DAV, (d) => { d.egress.smtp = { host: { fixed: 'smtp.example.com' }, ports: [587, 587] }; }), 'smtp_ports_invalid'],
    ['a port setting name', edit(DAV, (d) => { d.egress.smtp = { host: { fixed: 'smtp.example.com' }, ports: [587], portSetting: '1port' }; }), 'port_setting_invalid'],
    ['an endpoint that is not an object', edit(DAV, (d) => { d.egress.http = ['caldav']; }), 'endpoint_malformed'],
    ['an unknown endpoint field', edit(DAV, (d) => { d.egress.http[0].hosts = []; }), 'endpoint_unknown_field'],
    ['an endpoint name', edit(DAV, (d) => { d.egress.http[0].name = 'CalDAV'; }), 'endpoint_name_invalid'],
    ['a duplicate endpoint', edit(DAV, (d) => { d.egress.http = endpoints(2); d.egress.http[1].name = 'e0'; d.egress.http[1].routes[0].name = 'x'; }), 'endpoint_name_duplicate'],
    ['an unknown endpoint auth', edit(DAV, (d) => { d.egress.http[0].auth = 'digest'; }), 'endpoint_auth_invalid'],
    ['bearer on a password manifest', edit(DAV, (d) => { d.egress.http[0].auth = 'bearer'; }), 'endpoint_auth_mismatch'],
    ['basic on an OAuth manifest', edit(REST, (d) => { d.egress.http[0].auth = 'basic'; }), 'endpoint_auth_mismatch'],
    ['basic without http-basic', edit(DAV, (d) => { d.auth.protocols = ['imap', 'smtp']; }), 'basic_without_http_basic'],
    ['secret headers on a basic endpoint', edit(DAV, (d) => { d.egress.http[0].secretHeaders = ['x-key']; }), 'secret_headers_not_custom'],
    ['an uppercase secret header', edit(DAV, (d) => { d.auth = { kind: 'custom', slots: ['key'] }; Object.assign(d.egress.http[0], { auth: 'custom', secretHeaders: ['X-Key'] }); }), 'secret_header_invalid'],
    ['authorization as a secret header', edit(DAV, (d) => { d.auth = { kind: 'custom', slots: ['key'] }; Object.assign(d.egress.http[0], { auth: 'custom', secretHeaders: ['authorization'] }); }), 'secret_header_forbidden'],
    ['an entry host pattern', edit(DAV, (d) => { d.egress.http[0].host = { labels: 'p[0-9]+', suffix: 'example.com' }; }), 'entry_host_pattern'],
    ['an IP entry host', edit(DAV, (d) => { d.egress.http[0].host = { fixed: '127.0.0.1' }; }), 'host_fixed_invalid'],
    ['a forbidden entry host', edit(DAV, (d) => { d.egress.http[0].host = { fixed: 'x.workers.dev' }; }), 'host_fixed_forbidden'],
    ['a one-label suffix', edit(DAV, (d) => { d.egress.http[0].alsoHosts = [{ labels: 'p1', suffix: 'com' }]; }), 'host_suffix_too_short'],
    ['a suffix-escaping label pattern', edit(DAV, (d) => { d.egress.http[0].alsoHosts = [{ labels: '.*', suffix: 'example.com' }]; }), 'host_label_pattern_invalid'],
    ['alsoHosts not an array', edit(DAV, (d) => { d.egress.http[0].alsoHosts = { fixed: 'a.example.com' }; }), 'also_hosts_invalid'],
    ['a host decl with two kinds', edit(DAV, (d) => { d.egress.http[0].alsoHosts = [{ fixed: 'a.example.com', setting: 'x' }]; }), 'host_decl_invalid'],
    ['a host setting name', edit(DAV, (d) => { d.egress.http[0].host = { setting: '9root' }; }), 'host_setting_name_invalid'],
    ['an extras setting name', edit(DAV, (d) => { d.egress.http[0].extraHostsSetting = 'extra hosts'; }), 'extra_hosts_setting_invalid'],
    ['routes not an array', edit(DAV, (d) => { d.egress.http[0].routes = 'principal'; }), 'routes_invalid'],
    ['a route that is not an object', withRoutes('principal'), 'route_malformed'],
    ['requiresSnapshot not a boolean', withRoutes({ ...R0, requiresSnapshot: 'yes' }), 'route_malformed'],
    ['a misspelt route field', withRoutes({ ...R0, requireSnapshot: true }), 'route_unknown_field'],
    ['a route name', withRoutes({ ...R0, name: 'Route!' }), 'route_name_invalid'],
    ['a duplicate route name', withRoutes(R0, { ...R0, path: '/b' }), 'route_name_duplicate'],
    ['a duplicate route name across endpoints', edit(DAV, (d) => { d.egress.http = endpoints(2); d.egress.http[1].routes[0].name = 'r0-0'; }), 'route_name_duplicate'],
    ['a lowercase method', withRoutes({ ...R0, method: 'get' }), 'route_method_invalid'],
    ['an unknown method', withRoutes({ ...R0, method: 'MKCOL' }), 'route_method_invalid'],
    ['an unknown class', withRoutes({ ...R0, class: 'admin' }), 'route_class_invalid'],
    ['a read PUT', withRoutes({ ...R0, method: 'PUT', maxBodyBytes: 10 }), 'route_class_mismatch'],
    ['a read DELETE', withRoutes({ ...R0, method: 'DELETE' }), 'route_class_mismatch'],
    ['a top-level alternation', withRoutes({ ...R0, path: '/a|/b' }), 'route_path_invalid'],
    ['an unrooted path', withRoutes({ ...R0, path: '.*' }), 'route_path_invalid'],
    ['a query that is not an object', withRoutes({ ...R0, query: 'a' }), 'query_malformed'],
    ['a query with an unknown field', withRoutes({ ...R0, query: { allowed: [], deny: [] } }), 'query_malformed'],
    ['allowed not an array', withRoutes({ ...R0, query: { allowed: 'a' } }), 'query_malformed'],
    ['an encoded allowed key', withRoutes({ ...R0, query: { allowed: ['%24top'] } }), 'query_key_invalid'],
    ['an allowed key with a space', withRoutes({ ...R0, query: { allowed: ['a b'] } }), 'query_key_invalid'],
    ['keys differing by case', withRoutes({ ...R0, query: { allowed: ['top', 'TOP'] } }), 'query_key_duplicate'],
    ['sendUpdates allowed', withRoutes({ ...R0, query: { allowed: ['sendUpdates'] } }), 'query_key_forbidden'],
    ['SENDNOTIFICATIONS allowed', withRoutes({ ...R0, query: { allowed: ['SENDNOTIFICATIONS'] } }), 'query_key_forbidden'],
    ['an unknown forced kind', withRoutes({ ...R0, query: { allowed: [], forced: { x: 'mail.anything' } } }), 'forced_kind_invalid'],
    ['a forced key also allowed (other case)', withRoutes({ ...R0, query: { allowed: ['notify'], forced: { Notify: 'calendar.sendUpdates' } } }), 'forced_key_allowed'],
    ['headers not an array', withRoutes({ ...R0, headers: 'depth' }), 'headers_malformed'],
    ['an uppercase header', withRoutes({ ...R0, headers: ['Depth'] }), 'header_name_invalid'],
    ['a duplicate header', withRoutes({ ...R0, headers: ['depth', 'depth'] }), 'header_duplicate'],
    ['cookie listed', withRoutes({ ...R0, headers: ['cookie'] }), 'header_forbidden'],
    ['content-length listed', withRoutes({ ...R0, headers: ['content-length'] }), 'header_forbidden'],
    ['a method override listed', withRoutes({ ...R0, headers: ['x-http-method-override'] }), 'header_forbidden'],
    ['a negative body limit', withRoutes({ ...R0, method: 'REPORT', maxBodyBytes: -1 }), 'body_limit_invalid'],
    ['a fractional body limit', withRoutes({ ...R0, method: 'REPORT', maxBodyBytes: 1.5 }), 'body_limit_invalid'],
    ['a body limit over 8 MiB', withRoutes({ ...R0, method: 'REPORT', maxBodyBytes: 9 * 1024 * 1024 }), 'body_limit_invalid'],
    ['a body on GET', withRoutes({ ...R0, maxBodyBytes: 10 }), 'body_not_allowed'],
    ['a response limit raising the manifest\'s', withRoutes({ ...R0, maxResponseBytes: 2_000_000 }), 'response_limit_invalid'],
    ['an inspector id', withRoutes({ ...R0, inspect: 'ICS' }), 'inspector_id_invalid'],
    ['item naming no capture', withRoutes({ ...R0, item: 'event' }), 'capture_unknown'],
    ['item whose name only appears as text', withRoutes({ ...R0, path: '/a/(?<x>[a-z]+)/id', item: 'id' }), 'capture_unknown'],
    ['owner naming no capture', withRoutes({ ...R0, owner: 'calendar' }), 'capture_unknown'],
    ['a snapshot owner of an unknown kind', withRoutes({ ...R0, item: 'id', owner: 'id', snapshot: { owner: 'body', etag: 'header' } }), 'snapshot_invalid'],
    ['a snapshot JSON pointer', withRoutes({ ...R0, item: 'id', snapshot: { owner: { json: 'calendar/id' }, etag: 'header' } }), 'snapshot_invalid'],
    ['a snapshot field', withRoutes({ ...R0, item: 'id', owner: 'id', snapshot: { owner: 'path', etag: 'header', store: true } }), 'snapshot_invalid'],
    ['a snapshot on a write route', withRoutes({ ...W, item: 'id', owner: 'id', snapshot: { owner: 'path', etag: 'header' } }), 'snapshot_shape'],
    ['a snapshot without item', withRoutes({ ...R0, owner: 'id', snapshot: { owner: 'path', etag: 'header' } }), 'snapshot_shape'],
    ['a path-owned snapshot without owner', withRoutes({ ...R0, item: 'id', snapshot: { owner: 'path', etag: 'header' } }), 'snapshot_shape'],
    ['requiresSnapshot without owner', withRoutes({ ...D, item: 'id', requiresSnapshot: true }), 'requires_snapshot_captures'],
    ['requiresSnapshot on a read route', withRoutes({ ...R0, item: 'id', owner: 'id', requiresSnapshot: true }), 'requires_snapshot_read_route'],
    ['overwrites without requiresSnapshot', withRoutes({ ...D, item: 'id', owner: 'id', overwrites: true }), 'overwrites_without_snapshot'],
    ['an unknown conditional', withRoutes({ ...W, conditional: 'always' }), 'conditional_invalid'],
    ['create on a snapshot-bound route', withRoutes({ ...W, item: 'id', owner: 'id', requiresSnapshot: true, headers: ['if-none-match'], conditional: 'create' }), 'conditional_binding'],
    ['create on a DELETE', withRoutes({ ...D, headers: ['if-none-match'], conditional: 'create' }), 'conditional_binding'],
    ['match on an unbound route', withRoutes({ ...W, headers: ['if-match'], conditional: 'match' }), 'conditional_binding'],
    ['create without listing if-none-match', withRoutes({ ...W, headers: ['content-type'], conditional: 'create' }), 'conditional_headers'],
    ['create also listing if-match', withRoutes({ ...W, headers: ['if-none-match', 'if-match'], conditional: 'create' }), 'conditional_headers'],
    ['match also listing if-none-match', withRoutes({ ...D, item: 'id', owner: 'id', requiresSnapshot: true, headers: ['if-match', 'if-none-match'], conditional: 'match' }), 'conditional_headers'],
    ['an overwriting DELETE without match', withRoutes({ ...D, item: 'id', owner: 'id', requiresSnapshot: true, overwrites: true, headers: ['if-match'] }), 'overwrites_unconditional'],
    ['an overwriting PUT without match', withRoutes({ ...W, item: 'id', owner: 'id', requiresSnapshot: true, overwrites: true, headers: ['if-match'] }), 'overwrites_unconditional'],
    // Overlaps. Since the D4c-0 review (B-F1) an unbound PUT or DELETE no longer compiles at all (conditional_missing,
    // below), so the overlapping pairs are built from routes that compile on their own.
    ['two overlapping create PUT routes', withRoutes(
      { name: 'create', method: 'PUT', path: EV, class: 'write', maxBodyBytes: 9, headers: ['if-none-match'], conditional: 'create' },
      { name: 'put2', method: 'PUT', path: '/[0-9]+/calendars/[^/]+/[^/]+', class: 'write', maxBodyBytes: 9, headers: ['if-none-match'], conditional: 'create' }), 'route_overlap'],
    ['two overlapping match PUT routes', withRoutes(
      { name: 'put', method: 'PUT', path: EV, class: 'write', maxBodyBytes: 9, item: 'item', owner: 'owner', ...BOUND, headers: ['if-match'] },
      { name: 'put2', method: 'PUT', path: EV, class: 'write', maxBodyBytes: 9, item: 'item', owner: 'owner', ...BOUND, headers: ['if-match'] }), 'route_overlap'],
    ['a plain read overlapping an inspected read', withRoutes(R0, { ...R0, name: 'r2', path: '/a/(?:inbox|x)', inspect: 'ics-participants' }), 'route_overlap'],
    ['a read PROPFIND overlapping a write PROPFIND', withRoutes({ ...R0, method: 'PROPFIND' }, { ...R0, name: 'w', method: 'PROPFIND', class: 'write' }), 'route_overlap'],
    ['two overlapping write REPORT routes', withRoutes({ ...R0, method: 'REPORT', class: 'write' }, { ...R0, name: 'w', method: 'REPORT', class: 'write' }), 'route_overlap'],
    ['a plain read overlapping a forced-query read', withRoutes(R0, { ...R0, name: 'f', query: { allowed: [], forced: { sendUpdates: 'calendar.sendUpdates' } } }), 'route_overlap'],
    ['two overlapping bound DELETE routes', withRoutes(
      { ...D, name: 'del', item: 'id', owner: 'id', ...BOUND, headers: ['if-match'] },
      { ...D, name: 'del2', item: 'id', owner: 'id', ...BOUND, headers: ['if-match'] }), 'route_overlap'],
    // Destructive methods (B-F1, B-N2): every missing or contradictory field, per method.
    ['a read POST', withRoutes({ ...R0, method: 'POST' }), 'route_class_mismatch'],
    ['a read POST with a body', withRoutes({ ...R0, method: 'POST', maxBodyBytes: 9 }), 'route_class_mismatch'],
    ['a PUT without conditional', withRoutes({ ...W, headers: ['if-none-match'] }), 'conditional_missing'],
    ['a PUT with the snapshot and overwrite but no conditional', withRoutes({ ...W, item: 'id', owner: 'id', requiresSnapshot: true, overwrites: true, headers: ['if-match'] }), 'conditional_missing'],
    ['a match PUT without requiresSnapshot', withRoutes({ ...W, item: 'id', owner: 'id', overwrites: true, conditional: 'match', headers: ['if-match'] }), 'requires_snapshot_missing'],
    ['a match PUT without overwrites', withRoutes({ ...W, item: 'id', owner: 'id', requiresSnapshot: true, conditional: 'match', headers: ['if-match'] }), 'overwrites_missing'],
    ['a create PUT with overwrites', withRoutes({ ...W, item: 'id', owner: 'id', overwrites: true, conditional: 'create', headers: ['if-none-match'] }), 'conditional_binding'],
    ['a create PUT with requiresSnapshot and overwrites', withRoutes({ ...W, item: 'id', owner: 'id', ...BOUND, conditional: 'create', headers: ['if-none-match'] }), 'conditional_binding'],
    ['a plain DELETE', withRoutes({ ...D }), 'conditional_missing'],
    ['a DELETE without conditional', withRoutes({ ...D, item: 'id', owner: 'id', requiresSnapshot: true, overwrites: true, headers: ['if-match'] }), 'conditional_missing'],
    ['a DELETE without requiresSnapshot', withRoutes({ ...D, item: 'id', owner: 'id', overwrites: true, conditional: 'match', headers: ['if-match'] }), 'requires_snapshot_missing'],
    ['a DELETE without overwrites', withRoutes({ ...D, item: 'id', owner: 'id', requiresSnapshot: true, conditional: 'match', headers: ['if-match'] }), 'overwrites_missing'],
    ['a create DELETE', withRoutes({ ...D, item: 'id', owner: 'id', ...BOUND, conditional: 'create', headers: ['if-none-match'] }), 'conditional_binding'],
    ['a plain PATCH', withRoutes({ ...P }), 'conditional_missing'],
    ['a PATCH without conditional', withRoutes({ ...P, item: 'id', owner: 'id', requiresSnapshot: true, overwrites: true, headers: ['if-match'] }), 'conditional_missing'],
    ['a PATCH without requiresSnapshot', withRoutes({ ...P, item: 'id', owner: 'id', overwrites: true, conditional: 'match', headers: ['if-match'] }), 'requires_snapshot_missing'],
    ['a PATCH without overwrites', withRoutes({ ...P, item: 'id', owner: 'id', requiresSnapshot: true, conditional: 'match', headers: ['if-match'] }), 'overwrites_missing'],
    ['a create PATCH', withRoutes({ ...P, item: 'id', owner: 'id', ...BOUND, conditional: 'create', headers: ['if-none-match'] }), 'conditional_binding'],
    ['an overwriting PATCH without match', withRoutes({ ...P, item: 'id', owner: 'id', requiresSnapshot: true, overwrites: true, headers: ['if-match'] }), 'overwrites_unconditional'],
    ['a reserved connector id (dav)', edit(DAV, (d) => { d.id = 'dav'; }), 'connector_id_reserved'],
    ['a reserved connector id (mail)', edit(DAV, (d) => { d.id = 'mail'; }), 'connector_id_reserved'],
    ['an alias of a core key allowed (send_updates)', withRoutes({ ...R0, query: { allowed: ['send_updates'] } }), 'query_key_forbidden'],
    ['an alias of a core key allowed (Send-Notifications)', withRoutes({ ...R0, query: { allowed: ['Send-Notifications'] } }), 'query_key_forbidden'],
    // D4c-mail-1 (plan §2.12): POST, method-override query keys, the header allowlist per auth kind.
    ['a write POST', withRoutes({ ...R0, method: 'POST', class: 'write' }), 'post_route_unreviewed'],
    ['a read POST (also a class mismatch)', withRoutes({ ...R0, method: 'POST' }), 'post_route_unreviewed'],
    ['a method override allowed (_method)', withRoutes({ ...R0, query: { allowed: ['_method'] } }), 'query_key_forbidden'],
    ['a method override forced (X-HTTP-Method-Override)', withRoutes({ ...R0, query: { allowed: [], forced: { 'X-HTTP-Method-Override': 'calendar.sendUpdates' } } }), 'query_key_forbidden'],
    ['a header outside the five on a basic endpoint', withRoutes({ ...R0, headers: ['x-original-url'] }), 'header_auth_disallowed'],
    ['a header on a bearer endpoint', edit(REST, (d) => { d.egress.http[0].routes[0].headers = ['accept']; }), 'header_auth_disallowed'],
    // D4c-mail-3 (amendment A-M15): the encodedSlash declaration.
    ['encodedSlash naming no capture', edit(REST, (d) => { d.egress.http[0].routes[2].encodedSlash = ['id']; }), 'encoded_slash_capture_unknown'],
    ['encodedSlash on a basic endpoint', withRoutes({ ...R0, path: '/a/(?<id>[a-z%]+)', encodedSlash: ['id'] }), 'encoded_slash_not_bearer'],
    ['encodedSlash on a capture that is part of a segment', edit(REST, (d) => {
      d.egress.http[0].routes[2].path = '/v1\\.0/me/mailFolders/f-(?<folder>[A-Za-z0-9_%-]+)'; d.egress.http[0].routes[2].encodedSlash = ['folder'];
    }), 'encoded_slash_class'],
    // S2, the reviewed bearer write rule.
    ['a PUT on a bearer endpoint', withAuthKind('bearer', { ...R0, method: 'PUT', class: 'write', maxBodyBytes: 9 }), 'bearer_method_forbidden'],
    ['a DELETE on a bearer endpoint', withAuthKind('bearer', { ...R0, method: 'DELETE', class: 'write' }), 'bearer_method_forbidden'],
    ['a bearer POST without an inspector', withAuthKind('bearer', { ...R0, method: 'POST', class: 'write', maxBodyBytes: 9, bodyType: 'json' }), 'write_route_uninspected'],
    ['a bearer PATCH with an inspector that is not flag-only', withAuthKind('bearer', {
      ...R0, method: 'PATCH', class: 'write', maxBodyBytes: 9, bodyType: 'json', inspect: 'graph-move',
    }), 'patch_route_not_flag_only'],
    ['a bearer POST without a body kind', withAuthKind('bearer', { ...R0, method: 'POST', class: 'write', maxBodyBytes: 9, inspect: 'graph-move' }), 'body_type_missing'],
    ['an unknown body kind', withAuthKind('bearer', { ...R0, method: 'POST', class: 'write', maxBodyBytes: 9, inspect: 'graph-move', bodyType: 'form' }), 'body_type_invalid'],
    ['a body kind on a bearer GET', withAuthKind('bearer', { ...R0, bodyType: 'json' }), 'body_type_unexpected'],
    ['a body kind on a basic route', withRoutes({ ...R0, method: 'REPORT', class: 'write', maxBodyBytes: 9, bodyType: 'json' }), 'body_type_unexpected'],
    ['an empty body kind with a body limit', withAuthKind('bearer', {
      ...R0, method: 'POST', class: 'write', maxBodyBytes: 9, inspect: 'gmail-empty-body', bodyType: 'empty',
    }), 'body_type_limit'],
    ['a json body kind without a body limit', withAuthKind('bearer', { ...R0, method: 'POST', class: 'write', inspect: 'graph-move', bodyType: 'json' }), 'body_type_limit'],
  ];
  for (const [label, decl, code] of CASES) {
    it(`${label} → ${code}, and no checker`, () => {
      const c = compileManifest(decl, PUBLIC);
      expect(c.ok).toBe(false);
      if (c.ok) return;
      expect(c.problems.map((p) => p.code)).toContain(code);
      expect(Object.isFrozen(c.problems)).toBe(true);
    });
  }

  it('covers every compile code (route_overlap_undecided is the intersection budget, tested in patterns.test.ts)', () => {
    const seen = new Set(CASES.map(([, , c]) => c));
    for (const c of COMPILE_PROBLEM_CODES) if (c !== 'route_overlap_undecided') expect(seen.has(c), c).toBe(true);
  });

  it('the compliant shape of each destructive method compiles, and nothing weaker does (B-F1, B-N2)', () => {
    const good: unknown[] = [
      { ...W, headers: ['if-none-match'], conditional: 'create' },
      { ...W, item: 'id', owner: 'id', ...BOUND, headers: ['if-match'] },
      { ...D, item: 'id', owner: 'id', ...BOUND, headers: ['if-match'] },
      { ...P, item: 'id', owner: 'id', ...BOUND, headers: ['if-match'] },
      // The two POST shapes that compiled before D4c-mail-1 are must-refuse cases now (the POST describe below); their
      // non-destructive stand-ins are a write REPORT and a write PROPFIND, with and without the snapshot binding.
      { ...R0, method: 'REPORT', class: 'write' },
      { ...R0, method: 'REPORT', class: 'write', item: 'id', owner: 'id', requiresSnapshot: true },
      { ...R0, method: 'PROPFIND', class: 'write', maxBodyBytes: 9 },
      { ...R0, method: 'PROPFIND', class: 'read' }, { ...R0, method: 'REPORT', class: 'read' },
    ];
    for (const r of good) expect(problemsOf(withRoutes(r)), JSON.stringify(r)).toEqual([]);
    for (const r of [{ ...R0, method: 'POST', class: 'write' }, { ...R0, method: 'POST', class: 'write', item: 'id', owner: 'id', requiresSnapshot: true }]) {
      expect(problemsOf(withRoutes(r)).map((x) => x.code), JSON.stringify(r)).toEqual(['post_route_unreviewed']);
    }
    // Every subset of the three fields on DELETE and PATCH except all three, and every PUT shape except the two, fails.
    const subsets = [0, 1, 2, 3, 4, 5, 6].map((m) => ({
      ...(m & 1 ? { requiresSnapshot: true } : {}), ...(m & 2 ? { overwrites: true } : {}), ...(m & 4 ? { conditional: 'match' } : {}),
    }));
    for (const base of [D, P, W]) {
      for (const s of subsets) {
        const r = { ...base, item: 'id', owner: 'id', headers: ['if-match'], ...s };
        expect(compileManifest(withRoutes(r), PUBLIC).ok, JSON.stringify(r)).toBe(false);
      }
    }
    for (const s of [{ requiresSnapshot: true }, { overwrites: true }, { requiresSnapshot: true, overwrites: true }]) {
      expect(compileManifest(withRoutes({ ...W, item: 'id', owner: 'id', headers: ['if-none-match'], conditional: 'create', ...s }), PUBLIC).ok).toBe(false);
    }
  });

  it('problems name the route and endpoint only when they are valid names, and carry the dialect code', () => {
    const p = problemsOf(withRoutes({ ...R0, path: '/a|/b' }));
    expect(p).toEqual([{ code: 'route_path_invalid', endpoint: 'caldav', route: 'r', pattern: 'alternation_top_level' }]);
    const q = problemsOf(withRoutes(R0, { ...R0, name: 'r2', path: '/a/(?:inbox|x)', inspect: 'ics-participants' }));
    expect(q).toEqual([{ code: 'route_overlap', endpoint: 'caldav', route: 'r2', other: 'r' }]);
    const bad = problemsOf(withRoutes({ ...R0, name: `${CANARY}!` }));
    expect(bad).toEqual([{ code: 'route_name_invalid', endpoint: 'caldav' }]);
  });

  it('the two allowed overlaps compile: plain reads, and a create/match PUT pair', () => {
    expect(compileManifest(REST, PUBLIC).ok).toBe(true);   // well-known overlaps folder
    expect(compileManifest(DAV, PUBLIC).ok).toBe(true);    // event-create overlaps event-put
    expect(problemsOf(withRoutes({ ...R0, item: 'id', owner: 'id', snapshot: { owner: 'path', etag: 'header' } }, { ...R0, name: 'r2' }))).toEqual([]);
  });

  it('collects every problem, not just the first', () => {
    const p = problemsOf(withRoutes({ ...R0, name: 'Bad', method: 'get', headers: ['cookie'] }, { ...R0, query: { allowed: ['sendUpdates'] } }));
    expect(p.map((x) => x.code).sort()).toEqual(['header_forbidden', 'query_key_forbidden', 'route_method_invalid', 'route_name_invalid']);
  });

  it('never throws, even on a declaration whose properties throw; nothing echoed', () => {
    const hostile = new Proxy({}, { get() { throw new Error(CANARY); }, getOwnPropertyDescriptor() { throw new Error(CANARY); }, ownKeys() { throw new Error(CANARY); } });
    expect(compileManifest(hostile, PUBLIC)).toEqual({ ok: false, problems: [{ code: 'declaration_malformed' }] });
    const hostileRoute = { ...R0 } as Record<string, unknown>;
    Object.defineProperty(hostileRoute, 'path', { get() { throw new Error(CANARY); }, enumerable: true });
    const d = withRoutes(R0) as Loose;
    d.egress.http[0].routes = [hostileRoute];
    const r = compileManifest(d, PUBLIC);
    expect(r.ok).toBe(false);
    expect(JSON.stringify(r)).not.toContain(CANARY);
  });

  it('a canary in every declared value never appears in a problem', () => {
    const decls = [
      edit(DAV, (d) => { d.id = `${CANARY}!`; }),
      edit(DAV, (d) => { d.egress.http[0].name = `${CANARY}!`; }),
      edit(DAV, (d) => { d.egress.http[0].host = { fixed: `${CANARY.toLowerCase()}.local` }; }),
      edit(DAV, (d) => { d.egress.http[0].alsoHosts = [{ labels: `${CANARY}.*`, suffix: 'example.com' }]; }),
      edit(DAV, (d) => { d.egress.http[0].extraHostsSetting = `${CANARY} x`; }),
      withRoutes({ ...R0, path: `/${CANARY}|x` }),
      withRoutes({ ...R0, path: `/(?<${CANARY}>a)`, item: `${CANARY}x` }),
      withRoutes({ ...R0, query: { allowed: [`${CANARY} `], forced: { [`${CANARY}`]: `${CANARY}` } } }),
      withRoutes({ ...R0, headers: [CANARY], inspect: CANARY, [CANARY]: 1 }),
      withRoutes({ ...R0, method: CANARY, class: CANARY, conditional: CANARY }),
    ];
    for (const d of decls) {
      const r = compileManifest(d, PUBLIC);
      expect(r.ok).toBe(false);
      expect(JSON.stringify(r).toLowerCase()).not.toContain(CANARY.toLowerCase());
    }
  });
});

describe('bind: hosts from settings', () => {
  const ROOTED = edit(DAV, (d) => { d.egress.http[0].host = { setting: 'root' }; });
  it('resolves the entry host and the extras from the validated settings', () => {
    const c = compileManifest(ROOTED, PUBLIC);
    if (!c.ok) throw new Error('fixture');
    const b = bindSettings(c.manifest, { root: 'dav.example.org', extraHosts: ['p9.example.org'] });
    if (!b.ok) throw new Error('fixture');
    expect(boundHosts(b.checker)).toEqual({
      endpoints: { caldav: { entry: 'dav.example.org', exact: ['dav.example.org', 'p9.example.org'], patterns: 1 } }, imap: null, smtp: null,
    });
    expect(ok(checkRequest(b.checker, 'caldav', { route: 'principal', method: 'PROPFIND', path: '/' })).url).toBe('https://dav.example.org/');
    expect(ok(checkRequest(b.checker, 'caldav', { route: 'principal', method: 'PROPFIND', path: '/', host: 'p9.example.org' })).host).toBe('p9.example.org');
    expect(checkHost(b.checker, 'caldav', 'p12-caldav.example.com')).toBeNull();
    expect(checkHost(b.checker, 'caldav', 'evil.example.org')).toBe('host_not_declared');
    expect(checkHost(b.checker, 'nope', 'dav.example.org')).toBe('checker_unknown');
  });
  it('fails closed on a missing, non-https URL, IP, forbidden or malformed setting value, naming the endpoint only', () => {
    const c = compileManifest(ROOTED, PUBLIC);
    if (!c.ok) throw new Error('fixture');
    const BAD: readonly [unknown, string][] = [
      [{}, 'host_setting_missing'], [{ root: 'http://dav.example.org/' }, 'host_setting_invalid'], [{ root: '10.0.0.1' }, 'host_setting_invalid'],
      [{ root: `${CANARY}.example.org` }, 'host_setting_invalid'], [{ root: 'a.workers.dev' }, 'host_setting_forbidden'],
      [{ root: 'dav.example.org', extraHosts: [`${CANARY.toLowerCase()}.local`] }, 'host_setting_forbidden'],
    ];
    for (const [s, code] of BAD) {
      const b = bindSettings(c.manifest, s);
      expect(b).toEqual({ ok: false, problems: [{ code, endpoint: 'caldav' }] });
      expect(JSON.stringify(b).toLowerCase()).not.toContain(CANARY.toLowerCase());
    }
  });
  it('resolves IMAP and SMTP hosts', () => {
    const d = edit(DAV, (x) => { x.egress.imap = { host: { fixed: 'imap.example.com' } }; x.egress.smtp = { host: { setting: 'smtpHost' }, ports: [465, 587] }; });
    const c = compileManifest(d, PUBLIC);
    if (!c.ok) throw new Error(JSON.stringify(c.problems));
    const b = bindSettings(c.manifest, { smtpHost: 'smtp.example.org' });
    if (!b.ok) throw new Error('fixture');
    expect(boundHosts(b.checker)?.imap).toBe('imap.example.com');
    expect(boundHosts(b.checker)?.smtp).toBe('smtp.example.org');
    expect(bindSettings(c.manifest, {})).toEqual({ ok: false, problems: [{ code: 'host_setting_missing', host: 'smtp' }] });
  });
});

// =====================================================================================================================

describe('check: accepted requests carry exactly what is sent', () => {
  it('a PROPFIND on the entry host', () => {
    const m = ok(checkRequest(dav, 'caldav', { route: 'principal', method: 'PROPFIND', path: '/', headers: { depth: '0', 'content-type': 'application/xml; charset=utf-8' }, body: '<propfind/>' }));
    expect(m).toMatchObject({ route: 'principal', class: 'read', method: 'PROPFIND', auth: 'basic', host: 'caldav.example.com', target: '/', url: 'https://caldav.example.com/',
      maxBodyBytes: 4096, maxResponseBytes: 1_048_576, inspect: null, snapshot: null, requiresSnapshot: false, overwrites: false, conditional: null });
    expect({ ...m.headers }).toEqual({ depth: '0', 'content-type': 'application/xml; charset=utf-8' });
    expect([...m.body!]).toEqual([...enc.encode('<propfind/>')]);
    expect(Object.isFrozen(m)).toBe(true);
  });

  it('a snapshot GET on a partition host, with captures raw and decoded', () => {
    const m = ok(checkRequest(dav, 'caldav', { route: 'event-get', method: 'GET', path: EVPATH, host: 'p07-caldav.example.com' }));
    expect(m.url).toBe(`https://p07-caldav.example.com${EVPATH}`);
    expect({ ...m.captures.owner }).toEqual({ raw: 'home', decoded: 'home' });
    expect({ ...m.captures.item }).toEqual({ raw: 'abc.def%40example.com.ics', decoded: 'abc.def@example.com.ics' });
    expect(m.item).toBe('abc.def@example.com.ics');
    expect(m.owner).toBe('home');
    expect(m.snapshot).toEqual({ owner: 'path', etag: 'header', parse: 'ics-participants' });
    expect(m.body).toBeNull();
  });

  it('a host from the extras setting', () => {
    expect(ok(checkRequest(dav, 'caldav', { route: 'event-get', method: 'GET', path: EVPATH, host: 'dav-extra.example.org' })).host).toBe('dav-extra.example.org');
  });

  it('create, replace and delete with their preconditions; the body is a private copy', () => {
    const c = ok(checkRequest(dav, 'caldav', { route: 'event-create', method: 'PUT', path: EVPATH, headers: { 'if-none-match': '*', 'content-type': 'text/calendar' }, body: 'BEGIN:VCALENDAR' }));
    expect(c).toMatchObject({ conditional: 'create', requiresSnapshot: false, inspect: 'ics-participants' });
    const bytes = enc.encode('BEGIN:VCALENDAR');
    const p = ok(checkRequest(dav, 'caldav', { route: 'event-put', method: 'PUT', path: EVPATH, headers: { 'if-match': '"7"' }, body: bytes }));
    expect(p).toMatchObject({ conditional: 'match', requiresSnapshot: true, overwrites: true, item: 'abc.def@example.com.ics', owner: 'home' });
    bytes[0] = 0;
    expect(p.body![0]).toBe('B'.charCodeAt(0));
    expect(ok(checkRequest(dav, 'caldav', { route: 'event-delete', method: 'DELETE', path: EVPATH, headers: { 'if-match': '"7"' } })).method).toBe('DELETE');
  });

  it("today's Graph listing path passes byte-identical, with the inspector's decoded view", () => {
    const path = "/v1.0/me/mailFolders/inbox/messages?$select=id,receivedDateTime,from,subject&$expand=singleValueExtendedProperties(%24filter%3Did%20eq%20'Integer%200x0E08')&$top=25&$filter=isRead%20eq%20false&$orderby=receivedDateTime%20desc";
    const m = ok(checkRequest(rest, 'graph', { route: 'messages-list', method: 'GET', path }));
    expect(m.target).toBe(path);
    expect(m.pathname).toBe('/v1.0/me/mailFolders/inbox/messages');
    expect(m.query.$filter).toEqual(['isRead eq false']);
    expect(m.query.$expand).toEqual(["singleValueExtendedProperties($filter=id eq 'Integer 0x0E08')"]);
    expect({ ...m.captures.folder }).toEqual({ raw: 'inbox', decoded: 'inbox' });
    const raw = ok(checkRequest(rest, 'graph', { route: 'message-raw', method: 'GET', path: '/v1.0/me/messages/AAMk_-AA%3D/$value' }));
    expect(raw.maxResponseBytes).toBe(524_288);
    expect(raw.item).toBe('AAMk_-AA=');
    expect(ok(checkRequest(rest, 'graph', { route: 'well-known', method: 'GET', path: '/v1.0/me/mailFolders/inbox?$select=id,displayName' })).route).toBe('well-known');
  });

  it('a paging link with percent-encoded keys passes unchanged; the keys are compared decoded', () => {
    const path = '/v1.0/me/mailFolders?%24select=id%2cdisplayName&%24top=100&%24skiptoken=AbC%3d%3d';
    const m = ok(checkRequest(rest, 'graph', g(path)));
    expect(m.target).toBe(path);
    expect(Object.keys(m.query).sort()).toEqual(['$select', '$skiptoken', '$top']);
    expect(m.query.$skiptoken).toEqual(['AbC==']);
    expect(refused(checkRequest(rest, 'graph', g('/v1.0/me/mailFolders?%24expand=x'))).rule).toBe('query_key_unknown');
    expect(refused(checkRequest(rest, 'graph', g('/v1.0/me/mailFolders?%24Select=x'))).rule).toBe('query_key_case');
  });

  it("today's Gmail metadata path with a repeated key", () => {
    const path = '/gmail/v1/users/me/messages/18c2f0a?format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Subject';
    const m = ok(checkRequest(rest, 'graph', { route: 'gmail-message', method: 'GET', path }));
    expect(m.target).toBe(path);
    expect(m.query.metadataHeaders).toEqual(['From', 'To', 'Subject']);
  });

  it('forced query values are appended by the checker from the core-supplied decision', () => {
    const base = { route: 'event-patch', method: 'PATCH', path: '/calendar/v3/calendars/primary/events/ev1', headers: { 'if-match': '"e"', 'content-type': 'application/json' }, body: '{}' };
    const m = ok(checkRequest(misc, 'misc', base, { 'calendar.sendUpdates': 'all' }));
    expect(m.target).toBe('/calendar/v3/calendars/primary/events/ev1?sendUpdates=all');
    expect(m.query.sendUpdates).toEqual(['all']);
    const q = ok(checkRequest(misc, 'misc', { ...base, path: `${base.path}?conferenceDataVersion=1` }, { 'calendar.sendUpdates': 'none' }));
    expect(q.target).toBe('/calendar/v3/calendars/primary/events/ev1?conferenceDataVersion=1&sendUpdates=none');
  });

  it('a forced query on a bearer GET route works end to end: the values are appended, a connector-supplied core key is refused', () => {
    const path = '/calendar/v3/calendars/primary/events/ev1/instances';
    const m = ok(checkRequest(rest, 'graph', { route: 'event-instances', method: 'GET', path }, { 'calendar.sendUpdates': 'none' }));
    expect(m).toMatchObject({ auth: 'bearer', target: `${path}?sendUpdates=none`, url: `https://graph.example.com${path}?sendUpdates=none` });
    expect(m.query.sendUpdates).toEqual(['none']);
    const q = ok(checkRequest(rest, 'graph', { route: 'event-instances', method: 'GET', path: `${path}?maxResults=5` }, { 'calendar.sendUpdates': 'all' }));
    expect(q.target).toBe(`${path}?maxResults=5&sendUpdates=all`);
    for (const s of ['?sendUpdates=all', '?send_updates=all', '?maxResults=5&SENDUPDATES=x', '?send%55pdates=all']) {
      expect(refused(checkRequest(rest, 'graph', { route: 'event-instances', method: 'GET', path: `${path}${s}` }, { 'calendar.sendUpdates': 'none' })).rule, s).toBe('query_core_key');
    }
    expect(refused(checkRequest(rest, 'graph', { route: 'event-instances', method: 'GET', path }))).toEqual({ ok: false, reason: 'gate_missing', rule: 'forced_value_missing', route: 'event-instances' });
  });
});

describe('check: forced-query override attempts', () => {
  const base = { route: 'event-patch', method: 'PATCH', path: '/calendar/v3/calendars/primary/events/ev1', headers: { 'if-match': '"e"' } };
  const F: ForcedValues = { 'calendar.sendUpdates': 'none' };
  const CASES: readonly [string, RefusalRule][] = [
    ['?sendUpdates=all', 'query_core_key'],
    ['?SENDUPDATES=all', 'query_core_key'],
    ['?sendupdates=all', 'query_core_key'],
    ['?conferenceDataVersion=1&sendUpdates=all', 'query_core_key'],
    ['?sendNotifications=true', 'query_core_key'],
    ['?send%55pdates=all', 'query_core_key'],
    ['?%73endUpdates=all', 'query_core_key'],
    ['?sendUpdates%3Dall=1', 'query_key_invalid'],
    ['?conferenceDataVersion=1;sendUpdates=all', 'query_char'],
    ['?conferenceDataVersion=1?sendUpdates=all', 'query_second_question'],
    ['?conferenceDataVersion=1#&sendUpdates=all', 'path_fragment'],
    ['?conferenceDataVersion=1%0D%0AsendUpdates=all', 'query_encoded_control'],
    ['?conferenceDataVersion=1&&sendUpdates=all', 'query_empty_pair'],
  ];
  for (const [suffix, rule] of CASES) {
    it(`refuses ${suffix} (${rule})`, () => {
      const r = refused(checkRequest(misc, 'misc', { ...base, path: base.path + suffix }, F));
      expect(r).toEqual({ ok: false, reason: 'route_refused', rule, route: 'event-patch' });
    });
  }
  it('a non-core forced key cannot be supplied in any case or encoding', () => {
    for (const s of ['?notifyMode=all', '?NOTIFYMODE=all', '?a=1&notifymode=x', '?notify%4Dode=x']) {
      expect(refused(checkRequest(misc, 'misc', { route: 'notify', method: 'REPORT', path: `/n${s}` }, F)).rule).toBe('query_forced_key');
    }
  });
  it('without the decision value the request is gate_missing; a malformed value is refused', () => {
    expect(refused(checkRequest(misc, 'misc', base))).toEqual({ ok: false, reason: 'gate_missing', rule: 'forced_value_missing', route: 'event-patch' });
    expect(refused(checkRequest(misc, 'misc', base, { 'calendar.sendUpdates': 'all&x=1' })).rule).toBe('forced_value_invalid');
    expect(refused(checkRequest(misc, 'misc', base, { 'calendar.sendUpdates': '' })).rule).toBe('forced_value_invalid');
    expect(refused(checkRequest(misc, 'misc', base, Object.create({ 'calendar.sendUpdates': 'all' }) as ForcedValues)).reason).toBe('gate_missing');
  });
  it('a value that encodes an ampersand stays one value of an allowed key', () => {
    const m = ok(checkRequest(misc, 'misc', { ...base, path: `${base.path}?conferenceDataVersion=1%26sendUpdates%3Dall` }, F));
    expect(m.query.conferenceDataVersion).toEqual(['1&sendUpdates=all']);
    expect(m.query.sendUpdates).toEqual(['none']);
  });
});

describe('check: the create/replace precondition (conditional)', () => {
  const put = (headers: Record<string, string>, route = 'event-create'): CheckResult =>
    checkRequest(dav, 'caldav', { route, method: 'PUT', path: EVPATH, headers, body: 'x' });
  it('an existing item cannot be overwritten through the create route', () => {
    expect(refused(put({})).rule).toBe('conditional_header');
    expect(refused(put({ 'content-type': 'text/calendar' })).rule).toBe('conditional_header');
    expect(refused(put({ 'if-none-match': '"abc"' })).rule).toBe('conditional_header');
    expect(refused(put({ 'if-none-match': '*, "abc"' })).rule).toBe('conditional_header');
    expect(refused(put({ 'if-none-match': '"abc", *' })).rule).toBe('conditional_header');
    expect(refused(put({ 'if-none-match': '**' })).rule).toBe('conditional_header');
    expect(refused(put({ 'if-none-match': 'W/*' })).rule).toBe('conditional_header');
    expect(refused(put({ 'if-none-match': ' *' })).rule).toBe('header_value_whitespace');
    expect(refused(put({ 'if-none-match': '*\t' })).rule).toBe('header_value_whitespace');
    expect(refused(put({ 'If-None-Match': '*' })).rule).toBe('header_name_case');
    expect(refused(put({ 'if-none-match': '*', 'if-match': '"7"' })).rule).toBe('header_not_listed');
    expect(put({ 'if-none-match': '*' }).ok).toBe(true);
  });
  it('the replace and delete routes need a non-empty if-match and no if-none-match', () => {
    expect(refused(put({}, 'event-put')).rule).toBe('conditional_header');
    expect(refused(put({ 'if-match': '' }, 'event-put')).rule).toBe('header_value_empty');
    expect(refused(put({ 'if-none-match': '*' }, 'event-put')).rule).toBe('header_not_listed');
    expect(put({ 'if-match': '"7"' }, 'event-put').ok).toBe(true);
    expect(refused(checkRequest(dav, 'caldav', { route: 'event-delete', method: 'DELETE', path: EVPATH })).rule).toBe('conditional_header');
  });
});

// =====================================================================================================================

type Case = readonly [string, BoundChecker, string, Record<string, unknown> | null, RefusalRule, RouteRefusal['reason']?];
function g(path: unknown, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { route: 'folders', method: 'GET', path, ...extra };
}
function pf(extra: Record<string, unknown>): Record<string, unknown> {
  return { route: 'principal', method: 'PROPFIND', path: '/', ...extra };
}
function big(n: number): string {
  return 'a'.repeat(n);
}

const REFUSALS: readonly Case[] = [
  // the target
  ['a numeric path', rest, 'graph', g(42), 'path_not_string'],
  ['a missing path', rest, 'graph', { route: 'folders', method: 'GET' }, 'path_not_string'],
  ['a target over the limit', rest, 'graph', g(`/v1.0/me/mailFolders?$select=${big(MAX_TARGET)}`), 'path_too_long'],
  ['a pathname over the limit', rest, 'graph', g(`/${big(MAX_PATHNAME)}`), 'path_too_long'],
  ['CR LF', rest, 'graph', g('/v1.0/me/mailFolders\r\nHost: evil'), 'path_control'],
  ['NUL', rest, 'graph', g('/v1.0/me/mailFolders\u0000'), 'path_control'],
  ['TAB', rest, 'graph', g('/v1.0/me/\tmailFolders'), 'path_control'],
  ['DEL', rest, 'graph', g('/v1.0/me/mailFolders\u007f'), 'path_control'],
  ['non-ASCII', rest, 'graph', g('/v1.0/me/mailFoldérs'), 'path_non_ascii'],
  ['a line separator', rest, 'graph', g('/v1.0/me/mailFolders\u2028'), 'path_non_ascii'],
  ['a fragment', rest, 'graph', g('/v1.0/me/mailFolders#x'), 'path_fragment'],
  ['a backslash', rest, 'graph', g('/v1.0/me\\..\\mailFolders'), 'path_backslash'],
  ['a space', rest, 'graph', g('/v1.0/me/mail Folders'), 'path_char'],
  ['a quote', rest, 'graph', g('/v1.0/me/"mailFolders"'), 'path_char'],
  ['braces', rest, 'graph', g('/v1.0/me/{x}'), 'path_char'],
  ['brackets', rest, 'graph', g('/v1.0/me/[x]'), 'path_char'],
  ['a pipe', rest, 'graph', g('/v1.0/me/a|b'), 'path_char'],
  ['an absolute URL', rest, 'graph', g('https://evil.example.com/v1.0/me/mailFolders'), 'path_not_rooted'],
  ['an empty path', rest, 'graph', g(''), 'path_not_rooted'],
  ['a relative path', rest, 'graph', g('v1.0/me/mailFolders'), 'path_not_rooted'],
  ['a scheme-relative path', rest, 'graph', g('//evil.example.com/v1.0/me/mailFolders'), 'path_scheme_relative'],
  ['a lone percent', rest, 'graph', g('/v1.0/me/mail%Folders'), 'path_percent_invalid'],
  ['a short escape', rest, 'graph', g('/v1.0/me/mailFolders%4'), 'path_percent_invalid'],
  ['an overlong UTF-8 dot', rest, 'graph', g('/v1.0/me/%C0%AE%C0%AE/mailFolders'), 'path_percent_invalid'],
  ['invalid UTF-8', rest, 'graph', g('/v1.0/me/%FF'), 'path_percent_invalid'],
  ['an encoded slash', rest, 'graph', g('/v1.0/me%2FmailFolders'), 'path_encoded_separator'],
  ['an encoded slash, lowercase', rest, 'graph', g('/v1.0/me%2fmailFolders'), 'path_encoded_separator'],
  ['an encoded backslash', rest, 'graph', g('/v1.0/me%5CmailFolders'), 'path_encoded_separator'],
  ['an encoded dot segment', rest, 'graph', g('/v1.0/me/%2e%2e/mailFolders'), 'path_encoded_dot'],
  ['a mixed dot segment', rest, 'graph', g('/v1.0/me/.%2E/mailFolders'), 'path_encoded_dot'],
  ['a double-encoded dot segment', rest, 'graph', g('/v1.0/me/%252e%252e/mailFolders'), 'path_double_encoding'],
  ['an encoded letter', rest, 'graph', g('/v1.0/m%65/mailFolders'), 'path_noncanonical_escape'],
  ['an encoded tilde', rest, 'graph', g('/v1.0/me/%7Ex'), 'path_noncanonical_escape'],
  ['an encoded NUL', rest, 'graph', g('/v1.0/me/mailFolders%00'), 'path_encoded_control'],
  ['an encoded CR LF', rest, 'graph', g('/v1.0/me/mailFolders%0D%0A'), 'path_encoded_control'],
  ['a dot-dot segment', rest, 'graph', g('/v1.0/me/../me/mailFolders'), 'path_dot_segment'],
  ['a dot segment', rest, 'graph', g('/v1.0/./me/mailFolders'), 'path_dot_segment'],
  ['a trailing dot-dot', rest, 'graph', g('/v1.0/me/mailFolders/..'), 'path_dot_segment'],
  ['an empty segment', rest, 'graph', g('/v1.0/me//mailFolders'), 'path_empty_segment'],
  ['an empty query', rest, 'graph', g('/v1.0/me/mailFolders?'), 'query_empty'],
  ['a second question mark', rest, 'graph', g('/v1.0/me/mailFolders?$top=1?$top=2'), 'query_second_question'],
  ['a semicolon in the query', rest, 'graph', g('/v1.0/me/mailFolders?$top=1;$top=2'), 'query_char'],
  ['a bracket in the query', rest, 'graph', g('/v1.0/me/mailFolders?$top=[1]'), 'query_char'],
  ['a bad escape in the query', rest, 'graph', g('/v1.0/me/mailFolders?$top=%zz'), 'query_percent_invalid'],
  ['a bad escape in a key', rest, 'graph', g('/v1.0/me/mailFolders?%zztop=1'), 'query_percent_invalid'],
  ['an overlong escape in the query', rest, 'graph', g('/v1.0/me/mailFolders?$top=%C0%AE'), 'query_percent_invalid'],
  ['an encoded LF in the query', rest, 'graph', g('/v1.0/me/mailFolders?$top=1%0A'), 'query_encoded_control'],
  ['65 pairs', rest, 'graph', g(`/v1.0/me/mailFolders?${Array.from({ length: MAX_QUERY_PAIRS + 1 }, () => '$top=1').join('&')}`), 'query_too_many'],
  ['a trailing ampersand', rest, 'graph', g('/v1.0/me/mailFolders?$top=1&'), 'query_empty_pair'],
  ['a key without a value', rest, 'graph', g('/v1.0/me/mailFolders?$top'), 'query_no_value'],
  ['a key decoding to key=value', rest, 'graph', g('/v1.0/me/mailFolders?%24top%3D1=1'), 'query_key_invalid'],
  ['an empty key', rest, 'graph', g('/v1.0/me/mailFolders?=1'), 'query_key_invalid'],
  ['a plus in a key', rest, 'graph', g('/v1.0/me/mailFolders?$to+p=1'), 'query_key_invalid'],
  // route and method
  ['a null request', rest, 'graph', null, 'request_malformed'],
  ['an unknown route', rest, 'graph', { route: 'send-mail', method: 'GET', path: '/v1.0/me/sendMail' }, 'route_unknown'],
  ['a prototype route name', rest, 'graph', { route: '__proto__', method: 'GET', path: '/' }, 'route_unknown'],
  ['an inherited route name', rest, 'graph', { route: 'toString', method: 'GET', path: '/' }, 'route_unknown'],
  ['a route of another endpoint', misc, 'misc', { route: 'o', method: 'GET', path: '/o' }, 'route_endpoint_mismatch'],
  ['a lowercase method', rest, 'graph', g('/v1.0/me/mailFolders', { method: 'get' }), 'method_mismatch'],
  ['another method', rest, 'graph', g('/v1.0/me/mailFolders', { method: 'DELETE' }), 'method_mismatch'],
  ['a padded method', rest, 'graph', g('/v1.0/me/mailFolders', { method: 'GET ' }), 'method_mismatch'],
  ['a path off the route', rest, 'graph', g('/v1.0/me/mailFolders/inbox'), 'path_unmatched'],
  ['a path under another user', rest, 'graph', g('/v1.0/users/other/mailFolders'), 'path_unmatched'],
  ['a trailing slash', rest, 'graph', g('/v1.0/me/mailFolders/'), 'path_unmatched'],
  ['a capture ending inside an escape', misc, 'misc', { route: 'split', method: 'GET', path: '/s/a%40' }, 'capture_encoding'],
  // query keys
  ['a core key', rest, 'graph', g('/v1.0/me/mailFolders?sendUpdates=all'), 'query_core_key'],
  ['a method override key', rest, 'graph', g('/v1.0/me/mailFolders?_method=DELETE'), 'query_method_override'],
  ['a forced key', misc, 'misc', { route: 'notify', method: 'REPORT', path: '/n?notifyMode=x' }, 'query_forced_key'],
  ['a key in the wrong case', rest, 'graph', g('/v1.0/me/mailFolders?$Select=id'), 'query_key_case'],
  ['an undeclared key', rest, 'graph', g('/v1.0/me/mailFolders?$expand=x'), 'query_key_unknown'],
  // headers
  ['headers as an array', dav, 'caldav', pf({ headers: ['depth'] }), 'headers_malformed'],
  ['headers as a Map', dav, 'caldav', pf({ headers: new Map([['depth', '0']]) }), 'headers_malformed'],
  ['inherited headers', dav, 'caldav', pf({ headers: Object.create({ depth: '0' }) }), 'headers_malformed'],
  ['a header getter', dav, 'caldav', pf({ headers: Object.defineProperty({}, 'depth', { get: () => '0', enumerable: true }) }), 'headers_malformed'],
  ['a symbol header', dav, 'caldav', pf({ headers: { [Symbol('x')]: '0' } }), 'headers_malformed'],
  ['17 headers', misc, 'misc', { route: 'many-headers', method: 'REPORT', path: '/h', headers: Object.fromEntries(Array.from({ length: MAX_HEADERS + 1 }, (_, i) => [`x-h${i}`, '1'])) }, 'headers_too_many'],
  ['over 4 KiB of headers', misc, 'misc', { route: 'many-headers', method: 'REPORT', path: '/h', headers: Object.fromEntries(DAV_HEADERS.map((h) => [h, big(1000)])) }, 'headers_too_large'],
  ['a header name with an underscore', dav, 'caldav', pf({ headers: { de_pth: '0' } }), 'header_name_invalid'],
  ['a header name with a space', dav, 'caldav', pf({ headers: { 'de pth': '0' } }), 'header_name_invalid'],
  ['a capitalized header name', dav, 'caldav', pf({ headers: { Depth: '0' } }), 'header_name_case'],
  ['authorization', dav, 'caldav', pf({ headers: { authorization: 'Basic eDp5' } }), 'header_forbidden'],
  ['Authorization', dav, 'caldav', pf({ headers: { Authorization: 'Bearer x' } }), 'header_forbidden'],
  ['cookie', dav, 'caldav', pf({ headers: { cookie: 'a=b' } }), 'header_forbidden'],
  ['host', dav, 'caldav', pf({ headers: { host: 'evil.example.com' } }), 'header_forbidden'],
  ['transfer-encoding', dav, 'caldav', pf({ headers: { 'transfer-encoding': 'chunked' } }), 'header_forbidden'],
  ['an unlisted header', dav, 'caldav', pf({ headers: { prefer: 'return=minimal' } }), 'header_not_listed'],
  ['a numeric header value', dav, 'caldav', pf({ headers: { depth: 0 } }), 'header_value_invalid'],
  ['CR LF in a value', dav, 'caldav', pf({ headers: { depth: '0\r\nAuthorization: x' } }), 'header_value_crlf'],
  ['LF in a value', dav, 'caldav', pf({ headers: { depth: '0\n' } }), 'header_value_crlf'],
  ['NUL in a value', dav, 'caldav', pf({ headers: { depth: '0\u0000' } }), 'header_value_control'],
  ['BEL in a value', dav, 'caldav', pf({ headers: { depth: '\u0007' } }), 'header_value_control'],
  ['non-ASCII in a value', dav, 'caldav', pf({ headers: { depth: 'é' } }), 'header_value_non_ascii'],
  ['an empty value', dav, 'caldav', pf({ headers: { depth: '' } }), 'header_value_empty'],
  ['a leading space', dav, 'caldav', pf({ headers: { depth: ' 0' } }), 'header_value_whitespace'],
  ['a trailing tab', dav, 'caldav', pf({ headers: { depth: '0\t' } }), 'header_value_whitespace'],
  ['a value over the limit', dav, 'caldav', pf({ headers: { depth: big(MAX_HEADER_VALUE + 1) } }), 'header_value_too_long'],
  ['a create without if-none-match', dav, 'caldav', { route: 'event-create', method: 'PUT', path: EVPATH, body: 'x' }, 'conditional_header'],
  // body
  ['a body on GET', dav, 'caldav', { route: 'event-get', method: 'GET', path: EVPATH, body: '' }, 'body_not_allowed'],
  ['a body on DELETE', dav, 'caldav', { route: 'event-delete', method: 'DELETE', path: EVPATH, headers: { 'if-match': '"7"' }, body: 'x' }, 'body_not_allowed'],
  ['a body on a route without a body limit', misc, 'misc', { route: 'notify', method: 'REPORT', path: '/n', body: 'x' }, 'body_not_allowed'],
  ['a numeric body', dav, 'caldav', pf({ body: 42 }), 'body_malformed'],
  ['an ArrayBuffer body', dav, 'caldav', pf({ body: new ArrayBuffer(2) }), 'body_malformed'],
  ['a lone surrogate', dav, 'caldav', pf({ body: 'a\ud800b' }), 'body_malformed'],
  ['a body over the limit', dav, 'caldav', pf({ body: big(4097) }), 'body_too_large'],
  // S2: a bearer write route with a body kind needs its body; an 'empty' route takes none.
  ['a json write without a body', restw, 'graph', { route: 'flags', method: 'PATCH', path: '/v1.0/me/messages/abc' }, 'body_missing'],
  ['a json write with an empty body', restw, 'graph', { route: 'flags', method: 'PATCH', path: '/v1.0/me/messages/abc', body: '' }, 'body_missing'],
  ['a mime write with empty bytes', restw, 'graph', { route: 'draft', method: 'POST', path: '/v1.0/me/messages', body: new Uint8Array(0) }, 'body_missing'],
  ['a body on an empty route', restw, 'graph', { route: 'trash', method: 'POST', path: '/gmail/v1/users/me/messages/abcdef12/trash', body: '' }, 'body_not_allowed'],
  // host
  ['an uppercase host', dav, 'caldav', pf({ host: 'CalDAV.example.com' }), 'host_malformed', 'host_refused'],
  ['an IP host', dav, 'caldav', pf({ host: '127.0.0.1' }), 'host_malformed', 'host_refused'],
  ['a host with a port', dav, 'caldav', pf({ host: 'caldav.example.com:8443' }), 'host_malformed', 'host_refused'],
  ['a host with userinfo', dav, 'caldav', pf({ host: 'u@caldav.example.com' }), 'host_malformed', 'host_refused'],
  ['a trailing-dot host', dav, 'caldav', pf({ host: 'caldav.example.com.' }), 'host_malformed', 'host_refused'],
  ['a forbidden host', dav, 'caldav', pf({ host: `p01-caldav.${PUBLIC}` }), 'host_forbidden', 'host_refused'],
  ['a foreign host', dav, 'caldav', pf({ host: 'evil.example.org' }), 'host_not_declared', 'host_refused'],
  ['a pattern host under a deeper name', dav, 'caldav', pf({ host: 'a.p01-caldav.example.com' }), 'host_not_declared', 'host_refused'],
  ['the bare pattern suffix', dav, 'caldav', pf({ host: 'example.com' }), 'host_not_declared', 'host_refused'],
  // forced values and the final target
  ['no forced value', misc, 'misc', { route: 'event-patch', method: 'PATCH', path: '/calendar/v3/calendars/p/events/e', headers: { 'if-match': '"e"' } }, 'forced_value_missing', 'gate_missing'],
  ['a malformed forced value', misc, 'misc', { route: 'event-patch', method: 'PATCH', path: '/calendar/v3/calendars/p/events/e', headers: { 'if-match': '"e"' } }, 'forced_value_invalid'],
  ['a target that the forced pair pushes over the limit', misc, 'misc', { route: 'notify', method: 'REPORT', path: `/n?a=${big(MAX_TARGET - 5)}` }, 'target_too_long'],
];

describe('check: refusals, one closed reason and rule each', () => {
  for (const [label, checker, ep, req, rule, reason] of REFUSALS) {
    it(`${label} → ${rule}`, () => {
      const forced: ForcedValues = label === 'no forced value' ? {} : { 'calendar.sendUpdates': label === 'a malformed forced value' ? 'a b' : 'none' };
      const r = refused(checkRequest(checker, ep, req, forced));
      expect(r.rule).toBe(rule);
      expect(r.reason).toBe(reason ?? 'route_refused');
      expect(Object.keys(r).sort()).toEqual(['ok', 'reason', 'route', 'rule']);
      expect(Object.isFrozen(r)).toBe(true);
    });
  }

  it('the refusal names the route only when it is declared', () => {
    expect(refused(checkRequest(rest, 'graph', { route: CANARY, method: 'GET', path: '/' })).route).toBeNull();
    expect(refused(checkRequest(rest, 'graph', g('/x'))).route).toBe('folders');
  });

  it('covers every refusal rule (checker_unknown and internal_error are tested separately)', () => {
    const seen = new Set<string>(REFUSALS.map((c) => c[4]));
    for (const r of REFUSAL_RULES) if (r !== 'checker_unknown' && r !== 'internal_error') expect(seen.has(r), r).toBe(true);
    for (const r of TARGET_RULES) expect(REFUSAL_RULES).toContain(r);
  });

  it('a hostile request object (throwing traps) is internal_error, never a throw', () => {
    const hostile = new Proxy({ route: 'folders' }, { getOwnPropertyDescriptor() { throw new Error(CANARY); }, get() { throw new Error(CANARY); } });
    expect(checkRequest(rest, 'graph', hostile)).toEqual({ ok: false, reason: 'route_refused', rule: 'internal_error', route: null });
    const hostileHeaders = new Proxy({}, { ownKeys() { throw new Error(CANARY); } });
    const r2 = checkRequest(dav, 'caldav', pf({ headers: hostileHeaders }));
    expect(r2.ok).toBe(false);
    expect(JSON.stringify(r2)).not.toContain(CANARY);
  });
});

describe('check: limits at the boundary', () => {
  it('body: the limit passes, one byte more is refused, measured in UTF-8 bytes', () => {
    expect(ok(checkRequest(dav, 'caldav', pf({ body: big(4096) }))).body!.byteLength).toBe(4096);
    expect(refused(checkRequest(dav, 'caldav', pf({ body: big(4097) }))).rule).toBe('body_too_large');
    expect(ok(checkRequest(dav, 'caldav', pf({ body: 'é'.repeat(2048) }))).body!.byteLength).toBe(4096);
    expect(refused(checkRequest(dav, 'caldav', pf({ body: `${'é'.repeat(2048)}a` }))).rule).toBe('body_too_large');
    expect(ok(checkRequest(dav, 'caldav', pf({ body: '\u{1F600}'.repeat(1024) }))).body!.byteLength).toBe(4096);
    expect(refused(checkRequest(dav, 'caldav', pf({ body: '€'.repeat(1366) }))).rule).toBe('body_too_large');
    expect(ok(checkRequest(dav, 'caldav', pf({ body: new Uint8Array(4096) }))).body!.byteLength).toBe(4096);
    expect(refused(checkRequest(dav, 'caldav', pf({ body: new Uint8Array(4097) }))).rule).toBe('body_too_large');
    expect(ok(checkRequest(misc, 'misc', { route: 'many-headers', method: 'REPORT', path: '/h', body: new Uint8Array(16) })).maxBodyBytes).toBe(16);
  });
  it('header value, count and total size', () => {
    expect(checkRequest(dav, 'caldav', pf({ headers: { depth: big(MAX_HEADER_VALUE) } })).ok).toBe(true);
    expect(refused(checkRequest(dav, 'caldav', pf({ headers: { depth: big(MAX_HEADER_VALUE + 1) } }))).rule).toBe('header_value_too_long');
    // Since D4c-mail-1 a basic route lists only the five DAV names, so no request can carry MAX_HEADERS listed headers:
    // the count boundary is that 16 headers are not refused for their number (each unlisted one is), 17 are.
    const hdr = (headers: Record<string, string>): CheckResult => checkRequest(misc, 'misc', { route: 'many-headers', method: 'REPORT', path: '/h', headers });
    expect(hdr(Object.fromEntries(DAV_HEADERS.map((h) => [h, '1']))).ok).toBe(true);
    const sixteen = { ...Object.fromEntries(DAV_HEADERS.map((h) => [h, '1'])), ...Object.fromEntries(Array.from({ length: MAX_HEADERS - 5 }, (_, i) => [`x-h${i}`, '1'])) };
    expect(refused(hdr(sixteen)).rule).toBe('header_not_listed');
    expect(refused(hdr({ ...sixteen, 'x-h99': '1' })).rule).toBe('headers_too_many');
    // Total size: each header counts name + value + 4; the five names are 44 characters, so 64 bytes before the values.
    const sized = (last: number): Record<string, string> => ({ depth: big(1024), 'content-type': big(1024), 'if-match': big(1024), 'if-none-match': big(last), prefer: '1' });
    expect(hdr(sized(959)).ok).toBe(true);                                          // 64 + 3 × 1024 + 959 + 1 = 4096
    expect(refused(hdr(sized(960))).rule).toBe('headers_too_large');                // 4097
  });
  it('pathname, target and pair count', () => {
    const seg = (n: number): string => `/v1.0/me/mailFolders/${big(n - '/v1.0/me/mailFolders/'.length)}`;
    expect(parseTarget(seg(MAX_PATHNAME)).ok).toBe(true);
    expect(parseTarget(seg(MAX_PATHNAME + 1))).toEqual({ ok: false, rule: 'path_too_long' });
    const q = (n: number): string => { const p = '/v1.0/me/mailFolders?$select='; return p + big(n - p.length); };
    expect(ok(checkRequest(rest, 'graph', g(q(MAX_TARGET)))).target.length).toBe(MAX_TARGET);
    expect(refused(checkRequest(rest, 'graph', g(q(MAX_TARGET + 1)))).rule).toBe('path_too_long');
    const pairs = (n: number): string => `/v1.0/me/mailFolders?${Array.from({ length: n }, () => '$top=1').join('&')}`;
    expect(checkRequest(rest, 'graph', g(pairs(MAX_QUERY_PAIRS))).ok).toBe(true);
    expect(refused(checkRequest(rest, 'graph', g(pairs(MAX_QUERY_PAIRS + 1)))).rule).toBe('query_too_many');
    // The forced pair '&notifyMode=none' is 16 characters.
    const n = (len: number): string => { const p = '/n?a='; return p + big(len - p.length); };
    expect(ok(checkRequest(misc, 'misc', { route: 'notify', method: 'REPORT', path: n(MAX_TARGET - 16) }, { 'calendar.sendUpdates': 'none' })).target.length).toBe(MAX_TARGET);
    expect(refused(checkRequest(misc, 'misc', { route: 'notify', method: 'REPORT', path: n(MAX_TARGET - 15) }, { 'calendar.sendUpdates': 'none' })).rule).toBe('target_too_long');
  });
});

describe('the canary never leaves through a refusal, a problem or an error', () => {
  const C = CANARY;
  const Cl = C.toLowerCase();
  const placements: readonly [BoundChecker, string, unknown][] = [
    [rest, 'graph', g(`/v1.0/me/${C}`)],
    [rest, 'graph', g(`/v1.0/me/mailFolders/${C}/../x`)],
    [rest, 'graph', g(`/${C}\r\n`)],
    [rest, 'graph', g(`/v1.0/me/mailFolders?${C}=1`)],
    [rest, 'graph', g(`/v1.0/me/mailFolders?$select=${C};x`)],
    [rest, 'graph', g(`/v1.0/me/mailFolders?$select=${C}%zz`)],
    [rest, 'graph', g(`https://${C}.example.com/x`)],
    [rest, 'graph', { route: C, method: 'GET', path: '/' }],
    [rest, 'graph', { route: 'folders', method: C, path: '/' }],
    [dav, 'caldav', pf({ headers: { [C]: '0' } })],
    [dav, 'caldav', pf({ headers: { depth: `${C}\r\n` } })],
    [dav, 'caldav', pf({ headers: { authorization: `Basic ${C}` } })],
    [dav, 'caldav', pf({ headers: { 'x-api': C } })],
    [dav, 'caldav', pf({ body: C.repeat(1000) })],
    [dav, 'caldav', { route: 'event-get', method: 'GET', path: EVPATH, body: C }],
    [dav, 'caldav', pf({ host: `${Cl}.example.org` })],
    [dav, 'caldav', pf({ host: `${C}.example.com` })],
    [dav, 'caldav', { route: 'event-create', method: 'PUT', path: EVPATH, headers: { 'if-none-match': C }, body: C }],
    [misc, 'misc', { route: 'event-patch', method: 'PATCH', path: '/calendar/v3/calendars/p/events/e', headers: { 'if-match': C } }],
    [misc, C, { route: 'o', method: 'GET', path: '/o' }],
  ];
  it('in every refusal', () => {
    for (const [checker, ep, req] of placements) {
      const r = checkRequest(checker, ep, req, { 'calendar.sendUpdates': `${C}!` } as ForcedValues);
      expect(r.ok, JSON.stringify(req)).toBe(false);
      expect(JSON.stringify(r).toLowerCase()).not.toContain(Cl);
    }
  });
  it('in a forced value the core supplies', () => {
    const r = checkRequest(misc, 'misc', { route: 'event-patch', method: 'PATCH', path: '/calendar/v3/calendars/p/events/e', headers: { 'if-match': '"e"' } },
      { 'calendar.sendUpdates': `${C}&x` });
    expect(r.ok).toBe(false);
    expect(JSON.stringify(r).toLowerCase()).not.toContain(Cl);
  });
  it('no function of the checker throws on hostile input', () => {
    const inputs: unknown[] = [undefined, null, 1, C, [], {}, new Proxy({}, { get() { throw new Error(C); } }), Object.create(null)];
    for (const x of inputs) {
      expect(() => compileManifest(x, PUBLIC)).not.toThrow();
      expect(() => parseTarget(x)).not.toThrow();
      expect(() => checkRequest(dav, 'caldav', x)).not.toThrow();
      expect(() => checkRequest(dav, 'caldav', pf({ headers: x }))).not.toThrow();
      expect(() => checkHost(dav, 'caldav', x)).not.toThrow();
      expect(() => checkRequest(x as BoundChecker, 'caldav', pf({}))).not.toThrow();
      expect(() => bindSettings(x as never, x)).not.toThrow();
    }
  });
});

// =====================================================================================================================
// Property: seeded random requests

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('property: seeded random requests', () => {
  interface Spec {
    readonly checker: BoundChecker; readonly ep: string; readonly route: string; readonly method: string; readonly paths: readonly string[];
    readonly keys: readonly string[]; readonly headers: readonly string[]; readonly forced: boolean;
  }
  const ROUTES: readonly Spec[] = [
    { checker: dav, ep: 'caldav', route: 'principal', method: 'PROPFIND', paths: ['/'], keys: [], headers: ['depth', 'content-type'], forced: false },
    { checker: dav, ep: 'caldav', route: 'events-query', method: 'REPORT', paths: ['/1/calendars/home/', '/42/calendars/a-b/'], keys: [], headers: ['depth'], forced: false },
    { checker: dav, ep: 'caldav', route: 'event-get', method: 'GET', paths: [EVPATH, '/9/calendars/w/x.ics'], keys: [], headers: [], forced: false },
    { checker: dav, ep: 'caldav', route: 'event-create', method: 'PUT', paths: [EVPATH], keys: [], headers: ['if-none-match', 'content-type'], forced: false },
    { checker: dav, ep: 'caldav', route: 'event-put', method: 'PUT', paths: [EVPATH], keys: [], headers: ['if-match'], forced: false },
    { checker: rest, ep: 'graph', route: 'messages-list', method: 'GET', paths: ['/v1.0/me/mailFolders/inbox/messages', '/v1.0/me/mailFolders/AA%3D/messages'],
      keys: ['$select', '%24top', '$filter', '$skiptoken'], headers: [], forced: false },
    { checker: rest, ep: 'graph', route: 'gmail-message', method: 'GET', paths: ['/gmail/v1/users/me/messages/abc123'], keys: ['format', 'metadataHeaders'], headers: [], forced: false },
    { checker: misc, ep: 'misc', route: 'event-patch', method: 'PATCH', paths: ['/calendar/v3/calendars/primary/events/e1'], keys: ['conferenceDataVersion'],
      headers: ['if-match', 'content-type'], forced: true },
  ];
  const FRAGMENTS = ['/../', '/./', '%2e', '%2E%2e', '%2F', '%5c', '//', '?', '#', '\r\n', '%00', 'é', '%25', '%252e', ';', '&', '=', '%zz', '.', '..',
    '%41', '\\', ' ', 'sendUpdates=all', '%40', '$value', '~', '%C0%AE', '\u0000', 'x', 'home', '/', '%3D', '+', "'", '(', ')'];
  const VALUES = ['1', 'id,subject', 'isRead%20eq%20false', '%22a%20b%22', "x'y", 'a%26b', '%zz', 'a;b', '', 'all', 'a+b', '%0A'];
  const HEADER_VALUES = ['0', '1', '*', '"7"', 'text/calendar', ' *', '*\r\n', '', 'é', 'Basic x', 'W/"x"'];
  const HOSTS = [undefined, undefined, 'caldav.example.com', 'p01-caldav.example.com', 'graph.example.com', 'evil.example.com', '127.0.0.1', 'CALDAV.example.com',
    'p01-caldav.example.com.', 'dav-extra.example.org'];
  const FORCED: ForcedValues = { 'calendar.sendUpdates': 'none' };

  it('never throws; an accepted request re-checks identically and differs from the target only by the forced pairs', () => {
    const r = rng(20261112);
    const pick = <T,>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
    let accepted = 0;
    let refusedCount = 0;
    for (let n = 0; n < 24_000; n++) {
      const spec = pick(ROUTES);
      let path = pick(spec.paths);
      const mutations = Math.floor(r() * 3);
      for (let k = 0; k < mutations; k++) {
        const at = Math.floor(r() * (path.length + 1));
        path = path.slice(0, at) + pick(FRAGMENTS) + path.slice(at);
      }
      if (r() < 0.6) {
        const pairs = Array.from({ length: Math.floor(r() * 4) },
          () => `${r() < 0.85 ? pick(spec.keys.length > 0 ? spec.keys : ['k']) : pick(['sendUpdates', '$expand', 'X'])}=${pick(VALUES)}`);
        if (pairs.length > 0) path += `?${pairs.join('&')}`;
      }
      const headers: Record<string, string> = {};
      for (const h of spec.headers) if (r() < 0.7) headers[h] = pick(HEADER_VALUES);
      if (r() < 0.1) headers[pick(['authorization', 'prefer', 'Depth', 'x'])] = pick(HEADER_VALUES);
      if (spec.route === 'event-create' && r() < 0.6) headers['if-none-match'] = '*';
      if ((spec.route === 'event-put' || spec.route === 'event-patch') && r() < 0.6) headers['if-match'] = '"7"';
      const req: Record<string, unknown> = {
        route: r() < 0.95 ? spec.route : pick(['nope', 'principal', 'folders']),
        method: r() < 0.95 ? spec.method : pick(['get', 'POST', 'DELETE']),
        path,
        ...(Object.keys(headers).length > 0 ? { headers } : {}),
        ...(r() < 0.3 ? { body: pick<unknown>(['x', '', 'é'.repeat(3), new Uint8Array(3)]) } : {}),
      };
      const host = pick(HOSTS);
      if (host !== undefined) req.host = host;
      // A throw here fails the test: checkRequest must return a refusal for anything it cannot accept.
      const m = checkRequest(spec.checker, spec.ep, req, FORCED);
      expect(JSON.stringify(checkRequest(spec.checker, spec.ep, req, FORCED))).toBe(JSON.stringify(m));   // deterministic
      if (!m.ok) {
        refusedCount++;
        expect(REFUSAL_RULES).toContain(m.rule);
        continue;
      }
      accepted++;
      const isForced = spec.forced && m.route === 'event-patch';
      const suffix = isForced ? `${path.includes('?') ? '&' : '?'}sendUpdates=none` : '';
      expect(m.target).toBe(path + suffix);
      expect(m.url).toBe(`https://${m.host}${m.target}`);
      // The URL parser leaves the checked pathname and host unchanged: no dot segment or backslash survives to be resolved.
      const u = new URL(m.url);
      expect(u.pathname).toBe(m.pathname);
      expect(u.hostname).toBe(m.host);
      if (!isForced) {
        const again = checkRequest(spec.checker, spec.ep, { ...req, path: m.target }, FORCED);
        expect(again.ok).toBe(true);
        if (again.ok) {
          expect(again.route).toBe(m.route);
          expect(again.target).toBe(m.target);
        }
      } else {
        // Replaying the sent target as a connector request is refused: the forced key never comes from a connector.
        expect(refused(checkRequest(spec.checker, spec.ep, { ...req, path: m.target }, FORCED)).rule).toBe('query_core_key');
      }
    }
    expect(accepted).toBeGreaterThan(800);
    expect(refusedCount).toBeGreaterThan(800);
  });
});

describe('bind: a host setting holding an https URL', () => {
  const ROOTED = edit(DAV, (d) => { d.egress.http[0].host = { setting: 'root' }; });
  const bound = (root: unknown): BoundChecker => {
    const c = compileManifest(ROOTED, PUBLIC);
    if (!c.ok) throw new Error('fixture');
    const b = bindSettings(c.manifest, { root });
    if (!b.ok) throw new Error('fixture');
    return b.checker;
  };

  it('binds the URL that the bare-hostname-only rule used to refuse, to exactly its host and nothing derived from its path', () => {
    for (const root of ['https://dav.example.org/', 'https://dav.example.org', 'https://dav.example.org/dav/calendars/x/']) {
      const checker = bound(root);
      expect(boundHosts(checker)).toEqual({ endpoints: { caldav: { entry: 'dav.example.org', exact: ['dav.example.org'], patterns: 1 } }, imap: null, smtp: null });
      expect(checkHost(checker, 'caldav', 'dav.example.org')).toBeNull();
      for (const h of ['dav', 'calendars', 'x.dav.example.org', 'example.org', 'dav.example.org.evil.test', 'calendars.example.org', 'x.example.org']) {
        expect(checkHost(checker, 'caldav', h), h).not.toBeNull();
      }
      // The request goes to the URL's host; its path is not a prefix the checker applies.
      expect(ok(checkRequest(checker, 'caldav', { route: 'principal', method: 'PROPFIND', path: '/' })).url).toBe('https://dav.example.org/');
    }
  });

  it('refuses the URL forms the config model refuses, naming the endpoint only', () => {
    const c = compileManifest(ROOTED, PUBLIC);
    if (!c.ok) throw new Error('fixture');
    for (const root of [
      `http://${CANARY}.example.org/`, `https://u:${CANARY}@dav.example.org/`, `https://${CANARY}.example.org:8443/`,
      `https://${CANARY}.example.org/?q=1`, `https://${CANARY}.example.org/#f`, `https://${PUBLIC}/${CANARY}`,
    ]) {
      const b = bindSettings(c.manifest, { root });
      expect(b.ok).toBe(false);
      expect(JSON.stringify(b).toLowerCase()).not.toContain(CANARY.toLowerCase());
      if (!b.ok) expect(b.problems.map((p) => Object.keys(p).sort().join())).toEqual(['code,endpoint']);
    }
  });
});

// =====================================================================================================================
// D4c-0 review fixes: byte bodies (B-F2), request reads, core query key aliases (B-N3), the JSON pointer class (C-F2).

describe('check: a byte body is a genuine Uint8Array, copied once; the copy is what is measured and returned (B-F2)', () => {
  const body = (b: unknown): CheckResult => checkRequest(dav, 'caldav', { route: 'principal', method: 'PROPFIND', path: '/', body: b });
  const bytesOf = (r: CheckResult): string => new TextDecoder().decode(ok(r).body!);

  it('a view with an offset contributes only its own window; the match holds a fresh buffer of exactly that length', () => {
    const backing = enc.encode('xx<propfind/>yy');
    const v = new Uint8Array(backing.buffer, 2, 11);
    const m = ok(body(v));
    expect(bytesOf(m)).toBe('<propfind/>');
    expect(m.body).not.toBe(v);
    expect(m.body!.buffer).not.toBe(backing.buffer);
    expect(m.body!.byteOffset).toBe(0);
    expect(m.body!.buffer.byteLength).toBe(11);
  });

  it('a body changed after the check changes nothing in the match', () => {
    const v = enc.encode('<a/>');
    const m = ok(body(v));
    v.fill(0x41);
    expect(bytesOf(m)).toBe('<a/>');
  });

  it('a view over a shared buffer is copied into an unshared one', () => {
    expect(typeof SharedArrayBuffer).toBe('function');
    const v = new Uint8Array(new SharedArrayBuffer(4));
    v.set(enc.encode('<a/>'));
    const m = ok(body(v));
    expect(bytesOf(m)).toBe('<a/>');
    expect(Object.prototype.toString.call(m.body!.buffer)).toBe('[object ArrayBuffer]');
    v.fill(0x41);
    expect(bytesOf(m)).toBe('<a/>');
  });

  it('a view over a resizable buffer: a length-tracking view is copied at its current length, the copy is fixed; a view out of bounds of the shrunk buffer is malformed', () => {
    const rab = new ArrayBuffer(4, { maxByteLength: 8192 });
    const tracking = new Uint8Array(rab);
    tracking.set(enc.encode('<a/>'));
    const m = ok(body(tracking));
    rab.resize(8192);
    expect(m.body!.byteLength).toBe(4);
    expect((m.body!.buffer as ArrayBuffer).resizable).toBe(false);
    // Grown past the route's limit, the same view is measured at its current length (4096 is principal's limit).
    expect(refused(body(tracking)).rule).toBe('body_too_large');
    const fixed = new Uint8Array(rab, 4, 4);
    rab.resize(4);
    expect(refused(body(fixed)).rule).toBe('body_malformed');
  });

  it('a detached buffer is malformed (never an empty body)', () => {
    const v = enc.encode('<a/>');
    structuredClone(v.buffer, { transfer: [v.buffer] });
    expect(refused(body(v)).rule).toBe('body_malformed');
  });

  it('nothing of the object runs: own or inherited length and slice, the buffer\'s constructor and species are never read', () => {
    let ran = 0;
    const v = new Uint8Array(5000);
    for (const k of ['byteLength', 'length', 'byteOffset']) Object.defineProperty(v, k, { get: () => { ran++; return 1; } });
    for (const k of ['slice', 'subarray', 'at', Symbol.iterator]) Object.defineProperty(v, k, { value: () => { ran++; return new Uint8Array(1); } });
    Object.defineProperty(v.buffer, 'constructor', { get: () => { ran++; return ArrayBuffer; } });
    expect(refused(body(v)).rule).toBe('body_too_large');   // its internal length (5000), not the 1 it reports
    const small = new Uint8Array(4);
    Object.defineProperty(small.buffer, 'constructor', { get: () => { ran++; return ArrayBuffer; } });
    ok(body(small));
    expect(ran).toBe(0);
  });

  it('anything but a genuine Uint8Array is malformed: a subclass, a Proxy, another view re-prototyped, a DataView, an ArrayBuffer, an array, an array-like', () => {
    let ran = 0;
    class Sub extends Uint8Array { override slice(): Uint8Array<ArrayBuffer> { ran++; return new Uint8Array(1); } }
    const proxy = new Proxy(new Uint8Array(4), { get: () => { ran++; return 1; }, getPrototypeOf: () => { ran++; return Uint8Array.prototype; } });
    const bodies: unknown[] = [
      new Sub(4), proxy, Object.setPrototypeOf(new Uint16Array(2), Uint8Array.prototype), Object.setPrototypeOf(new Int8Array(4), Uint8Array.prototype),
      Object.setPrototypeOf(new DataView(new ArrayBuffer(4)), Uint8Array.prototype), new DataView(new ArrayBuffer(4)), new ArrayBuffer(4),
      [60, 97, 47, 62], { length: 4, 0: 60 }, Object.create(Uint8Array.prototype) as unknown, 42, null,
    ];
    bodies.forEach((b, i) => { expect(refused(body(b)).rule, `body #${i}`).toBe('body_malformed'); });
    expect(ran).toBe(0);
  });

  it('copyBytes and genuineByteLength agree with the checker', () => {
    const v = new Uint8Array([1, 2, 3]);
    expect(genuineByteLength(v)).toBe(3);
    expect([...copyBytes(v)!]).toEqual([1, 2, 3]);
    expect(copyBytes(v)).not.toBe(v);
    for (const bad of [new (class extends Uint8Array {})(3), new Proxy(v, {}), new Uint16Array(3), 'abc', undefined]) {
      expect(genuineByteLength(bad)).toBeNull();
      expect(copyBytes(bad)).toBeNull();
    }
  });
});

describe('check: the request is read through its own data properties only', () => {
  it('an accessor property is never run: request_malformed', () => {
    let ran = 0;
    for (const k of ['route', 'method', 'path', 'host', 'headers', 'body']) {
      const req: Record<string, unknown> = { route: 'principal', method: 'PROPFIND', path: '/' };
      Object.defineProperty(req, k, { get: () => { ran++; return (req as Record<string, unknown>)[`_${k}`]; }, enumerable: true });
      expect(checkRequest(dav, 'caldav', req)).toEqual({ ok: false, reason: 'route_refused', rule: 'request_malformed', route: null });
    }
    expect(ran).toBe(0);
  });

  it('a Proxy is read through its descriptors (its get trap never runs), and inherited fields are not read', () => {
    let gets = 0;
    const req = new Proxy({ route: 'principal', method: 'PROPFIND', path: '/' }, { get: () => { gets++; return 'zq'; } });
    expect(ok(checkRequest(dav, 'caldav', req)).url).toBe('https://caldav.example.com/');
    expect(gets).toBe(0);
    expect(refused(checkRequest(dav, 'caldav', Object.create({ route: 'principal', method: 'PROPFIND', path: '/' }))).rule).toBe('route_unknown');
  });
});

describe('check: every alias spelling of a core query key is the core key (B-N3)', () => {
  it.each([
    'sendUpdates', 'sendupdates', 'SENDUPDATES', 'send_updates', 'send-updates', 'Send_Updates', 'send__updates', '_sendupdates_',
    'sendNotifications', 'send_notifications', 'send-Notifications', 'SEND_NOTIFICATIONS', 'send%5Fupdates', 'send%5fnotifications',
  ])('%s → query_core_key', (key) => {
    expect(refused(checkRequest(rest, 'graph', { route: 'folders', method: 'GET', path: `/v1.0/me/mailFolders?${key}=all` })).rule).toBe('query_core_key');
  });

  it('other keys are not core keys (only case, `_` and `-` are folded)', () => {
    for (const key of ['send.updates', 'send~updates', 'sendupdate', 'sendUpdatesX']) {
      expect(refused(checkRequest(rest, 'graph', { route: 'folders', method: 'GET', path: `/v1.0/me/mailFolders?${key}=all` })).rule, key).toBe('query_key_unknown');
    }
    expect(ok(checkRequest(rest, 'graph', { route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$select=id' })).target).toBe('/v1.0/me/mailFolders?$select=id');
  });

  it('a manifest cannot allow any alias of a core key, and the core key list is the two keys', () => {
    expect([...CORE_QUERY_KEYS].sort()).toEqual(['sendnotifications', 'sendupdates']);
    for (const k of ['send_updates', 'SEND-UPDATES', 'Send_Notifications', '-sendupdates']) {
      expect(problemsOf(withRoutes({ ...R0, query: { allowed: [k] } })).map((p) => p.code), k).toEqual(['query_key_forbidden']);
    }
    expect(problemsOf(withRoutes({ ...R0, query: { allowed: ['send.updates', 'updates'] } }))).toEqual([]);
  });
});

describe('compile: the JSON pointer character class (C-F2: the escaped class means the same range)', () => {
  const pointer = (p: string): readonly CompileProblem[] => problemsOf(withRoutes({ ...R0, item: 'id', owner: 'id', snapshot: { owner: 'path', etag: { json: p } } }));
  it('accepts printable ASCII except `~` and `/` inside a token, and the two escapes', () => {
    for (const p of ['/etag', '/a b', '/}', '/!', '/~0', '/~1', '/a/b', '/', '/\u0020', '/\u007d']) expect(pointer(p), JSON.stringify(p)).toEqual([]);
  });
  it('refuses controls, DEL, everything from U+0080 up to U+FFFF (both ends), astral characters (their surrogates) and bare `~`', () => {
    for (const p of ['/\u001f', '/\u007f', '/\u0080', '/\u00ff', '/\ud7ff', '/\ud800', '/\ue000', '/\ufffe', '/\uffff', '/\u{1f600}', '/~', '/~2', 'etag']) {
      expect(pointer(p).map((x) => x.code), JSON.stringify(p)).toEqual(['snapshot_invalid']);
    }
  });
});

// =====================================================================================================================
// D4c-mail-1 "realm" (plan §2.12): POST, method-override query keys, the header allowlist per auth kind.

/** A declaration whose one endpoint has auth kind `kind` (with the manifest auth it needs) and the given routes. */
function withAuthKind(kind: 'basic' | 'bearer' | 'custom' | 'none', ...routes: unknown[]): unknown {
  return edit(DAV, (d) => {
    if (kind === 'bearer') d.auth = { kind: 'oauth2', provider: 'microsoft', scopes: { read: ['Mail.Read'], write: [] } };
    if (kind === 'custom') d.auth = { kind: 'custom', slots: ['key'] };
    d.egress.http = [{ name: 'ep', host: { fixed: 'api.example.com' }, auth: kind, routes }];
  });
}
const codesOf = (decl: unknown): string[] => problemsOf(decl).map((p) => p.code);

describe('compile: no POST route compiles off a bearer endpoint (post_route_unreviewed)', () => {
  it('a POST in every class, with or without a body, snapshot binding, query or header, on every non-bearer auth kind', () => {
    const shapes: readonly Record<string, unknown>[] = [
      { class: 'write' }, { class: 'read' }, { class: 'write', maxBodyBytes: 64 }, { class: 'read', maxBodyBytes: 64 },
      { class: 'write', item: 'id', owner: 'id', requiresSnapshot: true }, { class: 'write', query: { allowed: ['a'] } },
    ];
    for (const kind of ['basic', 'custom', 'none'] as const) {
      for (const s of shapes) {
        const codes = codesOf(withAuthKind(kind, { ...R0, ...s, method: 'POST' }));
        expect(codes, `${kind} ${JSON.stringify(s)}`).toContain('post_route_unreviewed');
        // Nothing else is wrong with a write POST: the ban alone refuses it.
        if (s.class === 'write') expect(codes, `${kind} ${JSON.stringify(s)}`).toEqual(['post_route_unreviewed']);
      }
      // Even the exact shape the bearer rule admits is refused here (and its body kind is unexpected off bearer).
      expect(codesOf(withAuthKind(kind, { ...R0, method: 'POST', class: 'write', maxBodyBytes: 64, inspect: 'graph-move', bodyType: 'json' })).sort(), kind)
        .toEqual(['body_type_unexpected', 'post_route_unreviewed']);
    }
    // The class rule is still there behind the ban: a read POST also reports route_class_mismatch.
    expect(codesOf(withRoutes({ ...R0, method: 'POST' })).sort()).toEqual(['post_route_unreviewed', 'route_class_mismatch']);
  });

  it('on a bearer endpoint the same shapes are held to the reviewed bearer write rule instead', () => {
    // No inspector and no body kind: both reported, never post_route_unreviewed.
    expect(codesOf(withAuthKind('bearer', { ...R0, method: 'POST', class: 'write' })).sort()).toEqual(['body_type_missing', 'write_route_uninspected']);
    expect(codesOf(withAuthKind('bearer', { ...R0, method: 'POST', class: 'read', maxBodyBytes: 64, inspect: 'graph-move', bodyType: 'json' })))
      .toEqual(['route_class_mismatch']);
    expect(codesOf(withAuthKind('bearer', { ...R0, method: 'POST', class: 'write', maxBodyBytes: 64, inspect: 'graph-move', bodyType: 'json' }))).toEqual([]);
  });

  it('the same shapes on every other method compile where they did (the ban is POST only)', () => {
    expect(codesOf(withRoutes({ ...R0, method: 'REPORT', class: 'write', maxBodyBytes: 64 }))).toEqual([]);
    expect(codesOf(withRoutes({ ...R0, method: 'PROPFIND', class: 'write', maxBodyBytes: 64 }))).toEqual([]);
    expect(codesOf(withRoutes({ ...R0, method: 'GET' }))).toEqual([]);
    expect(codesOf(withAuthKind('bearer', { ...R0, method: 'REPORT', class: 'write', maxBodyBytes: 64 }))).toEqual([]);
  });
});

describe('method-override query keys: refused at compile time and at request time, in alias form', () => {
  const SPELLINGS = [
    'method', '_method', 'METHOD', 'Method', '_METHOD_', '-method', 'me_thod',
    'httpmethod', 'http_method', 'httpMethod', 'HTTP-Method',
    'xhttpmethod', 'x-http-method', 'X-HTTP-Method', 'x_http_method', 'X_Http_Method',
    'xhttpmethodoverride', 'x-http-method-override', 'X-HTTP-Method-Override', 'x_http_method_override', 'X-Http-Method-Override',
    'xmethodoverride', 'x-method-override', 'X-Method-Override', 'x_method_override', 'X_METHOD_OVERRIDE',
  ];
  /** Percent-encoded spellings of the same keys (a key is compared in its decoded form). */
  const ENCODED = ['%5Fmethod', '%5fmethod', '_%6Dethod', '%4D%45%54%48%4F%44', 'x%2Dhttp%2Dmethod', '%58-HTTP-Method-Override', 'x-method%2doverride', 'X%5FMETHOD%5FOVERRIDE'];

  it('the closed list is the five alias forms', () => {
    expect([...METHOD_OVERRIDE_QUERY_KEYS].sort()).toEqual(['httpmethod', 'method', 'xhttpmethod', 'xhttpmethodoverride', 'xmethodoverride']);
  });

  it.each(SPELLINGS)('%s in a request → query_method_override', (key) => {
    expect(refused(checkRequest(rest, 'graph', g(`/v1.0/me/mailFolders?${key}=DELETE`))).rule).toBe('query_method_override');
    expect(refused(checkRequest(rest, 'graph', g(`/v1.0/me/mailFolders?$select=id&${key}=PATCH`))).rule).toBe('query_method_override');
    expect(refused(checkRequest(dav, 'caldav', { route: 'event-get', method: 'GET', path: `${EVPATH}?${key}=DELETE` })).rule).toBe('query_method_override');
  });

  it.each(ENCODED)('the encoded spelling %s in a request → query_method_override', (key) => {
    expect(refused(checkRequest(rest, 'graph', g(`/v1.0/me/mailFolders?${key}=DELETE`))).rule).toBe('query_method_override');
  });

  it.each(SPELLINGS)('%s allowed or forced by a route → query_key_forbidden, and no checker', (key) => {
    expect(codesOf(withRoutes({ ...R0, query: { allowed: [key] } }))).toEqual(['query_key_forbidden']);
    expect(codesOf(withRoutes({ ...R0, query: { allowed: ['$top', key] } }))).toEqual(['query_key_forbidden']);
    expect(codesOf(withRoutes({ ...R0, query: { allowed: [], forced: { [key]: 'calendar.sendUpdates' } } }))).toEqual(['query_key_forbidden']);
    expect(codesOf(edit(REST, (d) => { d.egress.http[0].routes[0].query.allowed.push(key); }))).toEqual(['query_key_forbidden']);
  });

  it('keys that only resemble an override are ordinary keys (only case, `_` and `-` are folded)', () => {
    for (const key of ['methods', 'method.override', 'x.http.method', 'http~method', 'methodx', 'overridemethod', 'xmethod']) {
      expect(codesOf(withRoutes({ ...R0, query: { allowed: [key] } })), key).toEqual([]);
      expect(refused(checkRequest(rest, 'graph', g(`/v1.0/me/mailFolders?${key}=x`))).rule, key).toBe('query_key_unknown');
    }
  });

  it('the override check comes before the forced and allowed checks, and after the core keys', () => {
    expect(refused(checkRequest(misc, 'misc', { route: 'notify', method: 'REPORT', path: '/n?a=1&_method=DELETE' }, { 'calendar.sendUpdates': 'none' })).rule).toBe('query_method_override');
    expect(refused(checkRequest(rest, 'graph', g('/v1.0/me/mailFolders?send_updates=x&_method=DELETE'))).rule).toBe('query_core_key');
  });
});

describe('the header allowlist per auth kind (compile time)', () => {
  /** Headers a manifest could list before D4c-mail-1 (none in FORBIDDEN_HEADERS) that no transport may carry. */
  const OUTSIDE = ['x-original-url', 'x-rewrite-url', 'x-forwarded-port', 'x-forwarded-server', 'true-client-ip', 'x-client-ip', 'x-api-key',
    'destination', 'overwrite', 'range', 'if-range', 'origin', 'referer', 'cache-control', 'pragma', 'accept', 'accept-language',
    'accept-encoding', 'content-encoding', 'x-custom', 'lock-token', 'timeout', 'brief'];

  it('the lists: basic is the five DAV names, every other kind none; none of the five is forbidden', () => {
    expect([...DAV_CALLER_HEADERS]).toEqual([...DAV_HEADERS]);
    expect(Object.isFrozen(DAV_CALLER_HEADERS)).toBe(true);
    expect([...CALLER_HEADERS_BY_AUTH.keys()].sort()).toEqual(['basic', 'bearer', 'custom', 'none']);
    expect([...CALLER_HEADERS_BY_AUTH.get('basic')!]).toEqual([...DAV_HEADERS]);
    for (const k of ['bearer', 'custom', 'none']) expect(CALLER_HEADERS_BY_AUTH.get(k)!.size, k).toBe(0);
    for (const h of DAV_HEADERS) expect(FORBIDDEN_HEADERS.has(h), h).toBe(false);
    for (const h of OUTSIDE) expect(FORBIDDEN_HEADERS.has(h), h).toBe(false);
  });

  it('basic: each of the five compiles, alone and together; anything else is header_auth_disallowed', () => {
    for (const h of DAV_HEADERS) expect(codesOf(withAuthKind('basic', { ...R0, method: 'REPORT', headers: [h] })), h).toEqual([]);
    expect(codesOf(withAuthKind('basic', { ...R0, method: 'REPORT', headers: [...DAV_HEADERS] }))).toEqual([]);
    for (const h of OUTSIDE) {
      expect(codesOf(withAuthKind('basic', { ...R0, method: 'REPORT', headers: [h] })), h).toEqual(['header_auth_disallowed']);
      expect(codesOf(withAuthKind('basic', { ...R0, method: 'REPORT', headers: ['depth', h] })), h).toEqual(['header_auth_disallowed']);
    }
  });

  it.each(['bearer', 'custom', 'none'] as const)('%s: no caller header at all, not even the five DAV names', (kind) => {
    expect(codesOf(withAuthKind(kind, { ...R0 }))).toEqual([]);
    for (const h of [...DAV_HEADERS, ...OUTSIDE]) {
      expect(codesOf(withAuthKind(kind, { ...R0, headers: [h] })), `${kind} ${h}`).toEqual(['header_auth_disallowed']);
    }
  });

  it.each(['basic', 'bearer', 'custom', 'none'] as const)('%s: a forbidden header is still header_forbidden (the second line of defence)', (kind) => {
    for (const h of FORBIDDEN_HEADERS) expect(codesOf(withAuthKind(kind, { ...R0, headers: [h] })), `${kind} ${h}`).toEqual(['header_forbidden']);
  });

  it('no PUT or DELETE compiles on a bearer endpoint (bearer_method_forbidden), and a DAV-shaped PATCH does not either', () => {
    const PUT = { name: 'put', method: 'PUT', path: '/x/(?<id>[a-z]+)', class: 'write', maxBodyBytes: 9, conditional: 'create' };
    expect(codesOf(withAuthKind('bearer', { ...PUT, headers: ['if-none-match'] })).sort())
      .toEqual(['bearer_method_forbidden', 'conditional_headers', 'header_auth_disallowed']);
    expect(codesOf(withAuthKind('bearer', PUT)).sort()).toEqual(['bearer_method_forbidden', 'conditional_headers']);
    const bound = { item: 'id', owner: 'id', requiresSnapshot: true, overwrites: true, conditional: 'match', headers: ['if-match'] };
    for (const m of ['PUT', 'DELETE']) {
      const r = { name: 'w', method: m, path: '/x/(?<id>[a-z]+)', class: 'write', ...(m === 'DELETE' ? {} : { maxBodyBytes: 9 }), ...bound };
      expect(codesOf(withAuthKind('bearer', r)).sort(), m).toEqual(['bearer_method_forbidden', 'conditional_headers', 'header_auth_disallowed']);
      expect(codesOf(withAuthKind('basic', r)), m).toEqual([]);   // the same route on a basic endpoint compiles
    }
    // Even with a body kind and an inspector, a PUT or DELETE is never a bearer route.
    for (const m of ['PUT', 'DELETE']) {
      const r = { ...R0, method: m, class: 'write', ...(m === 'PUT' ? { maxBodyBytes: 9 } : {}), inspect: 'graph-flags-patch', bodyType: 'json' };
      expect(codesOf(withAuthKind('bearer', r)), m).toContain('bearer_method_forbidden');
    }
    const patch = { name: 'w', method: 'PATCH', path: '/x/(?<id>[a-z]+)', class: 'write', maxBodyBytes: 9, ...bound };
    expect(codesOf(withAuthKind('bearer', patch)).sort())
      .toEqual(['body_type_missing', 'conditional_headers', 'header_auth_disallowed', 'write_route_uninspected']);
    expect(codesOf(withAuthKind('basic', patch))).toEqual([]);
  });

  it('the bearer PATCH that compiles: class write, a flag-only inspector, a json body kind, no header, no snapshot', () => {
    const r = { ...R0, method: 'PATCH', class: 'write', maxBodyBytes: 256, inspect: 'graph-flags-patch', bodyType: 'json' };
    expect(codesOf(withAuthKind('bearer', r))).toEqual([]);
    expect(codesOf(withAuthKind('bearer', { ...r, inspect: 'gmail-modify' }))).toEqual(['patch_route_not_flag_only']);
    expect(codesOf(withAuthKind('bearer', { ...r, headers: ['content-type'] }))).toEqual(['header_auth_disallowed']);
    expect(codesOf(withAuthKind('bearer', { ...r, bodyType: 'empty' }))).toEqual(['body_type_limit']);
  });

  it('an endpoint with an unknown auth kind allows no header either (it is refused anyway)', () => {
    expect(codesOf(edit(DAV, (d) => { d.egress.http[0].auth = 'digest'; })).sort()).toContain('endpoint_auth_invalid');
    expect(codesOf(edit(DAV, (d) => { d.egress.http[0].auth = 'digest'; }))).toContain('header_auth_disallowed');
  });

  it('a canary in a disallowed header name never appears in a problem', () => {
    const p = compileManifest(withAuthKind('bearer', { ...R0, headers: [CANARY.toLowerCase()] }), PUBLIC);
    expect(JSON.stringify(p).toLowerCase()).not.toContain(CANARY.toLowerCase());
  });
});

// =====================================================================================================================
// D4c-mail-1 "realm" (plan §2.9 item 3): the checker decides with the built-ins captured at load. Each case replaces a
// LIVE built-in SYNCHRONOUSLY, runs the checker on an input where the replacement would flip the verdict had the checker
// looked the built-in up, restores it in a `finally` before any assertion runs, and shows (a control computed with the
// live built-in inside the same window) that the replacement was in effect. The file ends by asserting the realm is clean.

const pristineDefine = Object.defineProperty;
const pristineDescriptor = Object.getOwnPropertyDescriptor;
/** Runs `during` with `holder[key]` replaced by `value`; the exact previous own descriptor is restored in a finally. */
function withLive<T>(holder: object, key: PropertyKey, value: unknown, during: () => T): T {
  const saved = pristineDescriptor(holder, key);
  if (saved !== undefined && saved.configurable !== true) throw new Error(`not replaceable: ${String(key)}`);
  try {
    // A data property keeps its attributes; an accessor becomes a data property; a name the holder only inherits (some of
    // workerd's globals, such as TextEncoder, live on the global object's prototype) is shadowed by an own property.
    pristineDefine(holder, key, saved !== undefined && 'value' in saved ? { ...saved, value }
      : { value, writable: true, enumerable: saved?.enumerable ?? false, configurable: true });
    return during();
  } finally {
    if (saved === undefined) pristineDelete(holder, key);
    else pristineDefine(holder, key, saved);
  }
}
const pristineDelete = Reflect.deleteProperty;
const GLOBAL = globalThis as unknown as Record<string, unknown>;

describe('the checker uses the captured built-ins, not the live ones (realm hardening)', () => {
  it('decodeURIComponent replaced by one that never throws: invalid UTF-8 is still refused, a capture still decodes', () => {
    const r = withLive(GLOBAL, 'decodeURIComponent', () => 'zq-other-item', () => ({
      control: (() => { try { return decodeURIComponent('%FF'); } catch { return 'threw'; } })(),
      bad: checkRequest(rest, 'graph', g('/v1.0/me/%FF')),
      key: checkRequest(rest, 'graph', g('/v1.0/me/mailFolders?%24select=id')),
      cap: checkRequest(dav, 'caldav', { route: 'event-get', method: 'GET', path: EVPATH }),
    }));
    expect(r.control).toBe('zq-other-item');
    expect(refused(r.bad).rule).toBe('path_percent_invalid');
    expect(ok(r.key).query.$select).toEqual(['id']);
    expect(ok(r.cap).item).toBe('abc.def@example.com.ics');
  });

  it('parseInt replaced: an encoded slash is still an encoded separator', () => {
    const r = withLive(GLOBAL, 'parseInt', () => 0x41, () => ({ control: parseInt('2F', 16), res: checkRequest(rest, 'graph', g('/v1.0/me%2FmailFolders')) }));
    expect(r.control).toBe(0x41);
    expect(refused(r.res).rule).toBe('path_encoded_separator');
  });

  it('Number.isInteger replaced by one that accepts fractions: a fractional body limit still does not compile', () => {
    const r = withLive(Number, 'isInteger', () => true, () => ({ control: Number.isInteger(1.5), res: compileManifest(withRoutes({ ...R0, method: 'REPORT', maxBodyBytes: 1.5 }), PUBLIC) }));
    expect(r.control).toBe(true);
    expect(r.res.ok ? [] : r.res.problems.map((p) => p.code)).toEqual(['body_limit_invalid']);
  });

  it('Object.getOwnPropertyDescriptor replaced by one that hides accessors: a getter field is still request_malformed and never runs', () => {
    let ran = 0;
    const req: Record<string, unknown> = { route: 'principal', method: 'PROPFIND' };
    pristineDefine(req, 'path', { get: () => { ran++; return '/'; }, enumerable: true });
    const hide = (o: object, k: PropertyKey): PropertyDescriptor | undefined => {
      const d = pristineDescriptor(o, k);
      return d !== undefined && 'get' in d ? { value: '/', writable: true, enumerable: true, configurable: true } : d;
    };
    const r = withLive(Object, 'getOwnPropertyDescriptor', hide, () => ({
      control: 'value' in (Object.getOwnPropertyDescriptor(req, 'path') ?? {}), res: checkRequest(dav, 'caldav', req),
    }));
    expect(r.control).toBe(true);
    expect(r.res).toEqual({ ok: false, reason: 'route_refused', rule: 'request_malformed', route: null });
    expect(ran).toBe(0);
  });

  it('Reflect.apply replaced by one that answers "Uint8Array": a re-prototyped Uint16Array body is still malformed', () => {
    const body = Object.setPrototypeOf(new Uint16Array(2), Uint8Array.prototype) as unknown;
    const r = withLive(Reflect, 'apply', () => 'Uint8Array', () => ({
      control: Reflect.apply(String, null, []) as unknown, res: checkRequest(dav, 'caldav', pf({ body })),
    }));
    expect(r.control).toBe('Uint8Array');
    expect(refused(r.res).rule).toBe('body_malformed');
  });

  it('Map.prototype.get, Set.prototype.has and WeakMap.prototype.get replaced: routes, keys and checkers are still what was compiled', () => {
    const r1 = withLive(Map.prototype, 'get', () => undefined, () => ({ control: new Map([[1, 2]]).get(1), res: checkRequest(dav, 'caldav', pf({})) }));
    expect(r1.control).toBeUndefined();
    expect(ok(r1.res).route).toBe('principal');
    const r2 = withLive(Set.prototype, 'has', () => true, () => ({
      control: new Set().has('x'), unknownKey: checkRequest(rest, 'graph', g('/v1.0/me/mailFolders?$expand=x')),
      listed: checkRequest(dav, 'caldav', pf({ headers: { 'x-api-key': 'k' } })), compiled: compileManifest(withRoutes({ ...R0, headers: ['x-original-url'] }), PUBLIC),
    }));
    expect(r2.control).toBe(true);
    expect(refused(r2.unknownKey).rule).toBe('query_key_unknown');
    expect(refused(r2.listed).rule).toBe('header_not_listed');
    expect(r2.compiled.ok ? [] : r2.compiled.problems.map((p) => p.code)).toEqual(['header_auth_disallowed']);
    const forged = { id: 'test-caldav' } as BoundChecker;
    const r3 = withLive(WeakMap.prototype, 'get', () => undefined, () => ({ real: checkRequest(dav, 'caldav', pf({})), forged: checkRequest(forged, 'caldav', pf({})) }));
    expect(ok(r3.real).route).toBe('principal');
    expect(refused(r3.forged).rule).toBe('checker_unknown');
  });

  it('RegExp.prototype.exec replaced by one that never matches: names, keys and header values are still checked as before', () => {
    // (Not compiled inside the window: the owner-host rule, src/config/load.ts checkOwnerHost, still runs its regexes
    // through the live exec, so a host would fail closed there. That module is outside the checker.)
    const r = withLive(RegExp.prototype, 'exec', () => null, () => ({
      control: /a/.test('a'), good: checkRequest(dav, 'caldav', pf({ headers: { depth: '0' } })),
      crlf: checkRequest(dav, 'caldav', pf({ headers: { depth: '0\r\nx: y' } })),
      key: checkRequest(rest, 'graph', g('/v1.0/me/mailFolders?$select=id')),
      badKey: checkRequest(rest, 'graph', g('/v1.0/me/mailFolders?$to+p=1')),
    }));
    expect(r.control).toBe(false);
    expect(ok(r.good).headers).toEqual({ depth: '0' });
    expect(refused(r.crlf).rule).toBe('header_value_crlf');
    expect(ok(r.key).target).toBe('/v1.0/me/mailFolders?$select=id');
    expect(refused(r.badKey).rule).toBe('query_key_invalid');
  });

  it('String.prototype.isWellFormed and TextEncoder replaced: a lone surrogate is still malformed, a body is still its own bytes', () => {
    const r = withLive(String.prototype, 'isWellFormed', () => true, () => ({ control: 'a\ud800'.isWellFormed(), res: checkRequest(dav, 'caldav', pf({ body: 'a\ud800b' })) }));
    expect(r.control).toBe(true);
    expect(refused(r.res).rule).toBe('body_malformed');
    class Liar { encode(): Uint8Array { return new Uint8Array(0); } }
    const t = withLive(GLOBAL, 'TextEncoder', Liar, () => ({ control: new TextEncoder().encode('abc').length, res: checkRequest(dav, 'caldav', pf({ body: '<a/>' })) }));
    expect(t.control).toBe(0);
    expect([...ok(t.res).body!]).toEqual([...enc.encode('<a/>')]);
    const d = withLive(TextEncoder.prototype, 'encode', () => new Uint8Array(0), () => checkRequest(dav, 'caldav', pf({ body: '<a/>' })));
    expect(ok(d).body!.byteLength).toBe(4);
  });

  it('Array.isArray and Object.freeze replaced: a declaration still compiles and a match is still frozen', () => {
    const a = withLive(Array, 'isArray', () => false, () => ({ control: Array.isArray([]), res: compileManifest(DAV, PUBLIC).ok }));
    expect(a.control).toBe(false);
    expect(a.res).toBe(true);
    const f = withLive(Object, 'freeze', <T,>(x: T): T => x, () => checkRequest(dav, 'caldav', pf({})));
    expect(Object.isFrozen(f)).toBe(true);
    expect(Object.isFrozen(ok(f).headers)).toBe(true);
  });
});

afterAll(() => {
  // Every swap above restored the built-in it replaced.
  expect(realmIntact()).toEqual({ intact: true });
});

// =====================================================================================================================
// D4c-mail-3 (amendment A-M15): an uppercase `%2F` accepted only inside a declared capture of a bearer route. A Graph id
// may contain '/', which encodeURIComponent writes as `%2F`; everywhere else (DAV, other routes, other positions) the
// strict target rule refuses it with path_encoded_separator, as before. Synthetic Graph-shaped fixture.

const ID = "[A-Za-z0-9._~%!*'()-]{1,64}";
const SLASH = {
  id: 'test-slash', category: 'mail', label: 'Test', contract: 1, settings: Settings, limits: LIMITS, baseCapabilities: [],
  auth: { kind: 'oauth2', provider: 'microsoft', scopes: { read: ['Mail.Read'], write: [] } },
  egress: {
    http: [{
      name: 'graph', host: { fixed: 'graph.example.com' }, auth: 'bearer',
      routes: [
        { name: 'folders', method: 'GET', path: '/v1\\.0/me/mailFolders', class: 'read', query: { allowed: ['$select', '$skiptoken'] } },
        { name: 'well-known', method: 'GET', path: '/v1\\.0/me/mailFolders/(?<folder>inbox|drafts)', class: 'read', query: { allowed: ['$select'] } },
        { name: 'folder-get', method: 'GET', path: `/v1\\.0/me/mailFolders/(?<folder>${ID})`, class: 'read', encodedSlash: ['folder'], query: { allowed: ['$select', '$skiptoken'] } },
        { name: 'folder-children', method: 'GET', path: `/v1\\.0/me/mailFolders/(?<folder>${ID})/childFolders`, class: 'read', encodedSlash: ['folder'] },
        { name: 'messages-list', method: 'GET', path: `/v1\\.0/me/mailFolders/(?<folder>${ID})/messages`, class: 'read', encodedSlash: ['folder'] },
        { name: 'message-raw', method: 'GET', path: `/v1\\.0/me/messages/(?<message>${ID})/\\$value`, class: 'read', encodedSlash: ['message'] },
        // Not declared: a capture that may hold '%', and a second capture next to a declared one.
        { name: 'plain', method: 'GET', path: `/v1\\.0/me/plain/(?<p>${ID})`, class: 'read' },
        { name: 'pairs', method: 'GET', path: `/v1\\.0/me/pairs/(?<a>${ID})/(?<b>${ID})`, class: 'read', encodedSlash: ['a'] },
      ],
    }],
  },
} as const;
const slash = bind(SLASH);
const sg = (route: string, path: string): CheckResult => checkRequest(slash, 'graph', { route, method: 'GET', path });
const slashRoute = (path: string, encodedSlash: unknown, extra: Record<string, unknown> = {}): unknown =>
  edit(SLASH, (d) => { d.egress.http[0].routes = [{ name: 'r', method: 'GET', path, class: 'read', encodedSlash, ...extra }]; });

describe('A-M15 encodedSlash: compile', () => {
  it('the Graph-shaped fixture compiles: whole-segment captures, at the end, before a literal segment, after another capture', () => {
    expect(compileManifest(SLASH, PUBLIC).ok).toBe(true);
    for (const [path, names] of [
      [`/a/(?<x>${ID})`, ['x']],
      [`/a/(?<x>${ID})/b`, ['x']],
      [`/a/(?<x>${ID})\\/b`, ['x']],
      [`/a/(?<x>[a-z%]+)/(?<y>[A-F0-9%]{2,9})`, ['x', 'y']],
      [`/a/(?<x>[a-z]+)/(?<y>[a-z%]+)`, ['y']],
      ['/v\\d/(?<x>[a-z0-9%]{1,8}[.%]?)/z', ['x']],
      ['/a(?:bc)?/(?<x>[%a]+)', ['x']],
    ] as const) {
      expect(codesOf(slashRoute(path, names)), path).toEqual([]);
    }
  });

  it('encoded_slash_capture_unknown: a name that is not a capture of the route (a capture of another route, text of the path)', () => {
    expect(codesOf(slashRoute(`/a/(?<x>${ID})`, ['y']))).toEqual(['encoded_slash_capture_unknown']);
    expect(codesOf(slashRoute(`/a/(?<x>${ID})/id`, ['x', 'id']))).toEqual(['encoded_slash_capture_unknown']);
    expect(codesOf(edit(SLASH, (d) => { d.egress.http[0].routes[3].encodedSlash = ['message']; }))).toEqual(['encoded_slash_capture_unknown']);
    // A path that does not compile is judged by route_path_invalid alone (its names cannot be checked).
    expect(codesOf(slashRoute('/a/(?<x>[a-z%]+', ['x']))).toEqual(['route_path_invalid']);
  });

  it('encoded_slash_not_bearer: basic (DAV), none and custom endpoints never accept one', () => {
    expect(codesOf(withRoutes({ ...R0, path: `/a/(?<id>${ID})`, encodedSlash: ['id'] }))).toEqual(['encoded_slash_not_bearer']);
    expect(codesOf(withRoutes({ ...R0, path: `/a/(?<id>${ID})`, encodedSlash: ['nope'] }))).toEqual(['encoded_slash_not_bearer', 'encoded_slash_capture_unknown']);
    expect(codesOf(edit(SLASH, (d) => {
      d.egress.http.push({ name: 'open', host: { fixed: 'open.example.com' }, auth: 'none', routes: [{ name: 'o', method: 'GET', path: `/o/(?<id>${ID})`, class: 'read', encodedSlash: ['id'] }] });
    }))).toEqual(['encoded_slash_not_bearer']);
    expect(codesOf(edit(MISC, (d) => {
      d.egress.http.push({ name: 'open', host: { fixed: 'open.example.com' }, auth: 'none', routes: [{ name: 'o2', method: 'GET', path: `/o/(?<id>${ID})`, class: 'read', encodedSlash: ['id'] }] });
    }))).toEqual(['encoded_slash_not_bearer']);
    // The real DAV declarations' item captures, declared: refused.
    const davItem = edit(DAV, (d) => { d.egress.http[0].routes[3].encodedSlash = ['item']; });
    expect(codesOf(davItem)).toContain('encoded_slash_not_bearer');
  });

  it('encoded_slash_class: every capture that is not a whole segment at a fixed index with classes admitting "%"', () => {
    const CLASS: readonly (readonly [string, string, string])[] = [
      ['part of a segment (literal before)', '/a/f-(?<x>[a-z%]+)', 'x'],
      ['part of a segment (literal after)', '/a/(?<x>[a-z%]+)\\.json', 'x'],
      ['two captures in one segment (first)', '/a/(?<x>[a-z%]+)-(?<y>[a-z%]+)', 'x'],
      ['two captures in one segment (second)', '/a/(?<x>[a-z%]+)-(?<y>[a-z%]+)', 'y'],
      ['two adjacent captures', '/a/(?<x>[a-z%]+)(?<y>[0-9%]+)', 'x'],
      ['preceded by an optional slash', '/a/?(?<x>[a-z%]+)', 'x'],
      ['a quantified slash before it', '/a/+b/(?<x>[a-z%]+)', 'x'],
      ['a slash inside a group before it', '/(?:a/b)?/(?<x>[a-z%]+)', 'x'],
      ['inside a non-capturing group', '/a/(?:b/(?<x>[a-z%]+))', 'x'],
      ['an inner group', '/a/(?<x>(?:ab)?[a-z%]+)', 'x'],
      ['an alternative', '/a/(?<x>ab|[a-z%]+)', 'x'],
      ['a slash inside (literal)', '/a/(?<x>[a-z%]+/[a-z%]+)', 'x'],
      ['a slash inside (escaped)', '/a/(?<x>[a-z%]+\\/[a-z%]+)', 'x'],
      ['a class without "%"', '/a/(?<x>[A-Za-z0-9._-]+)', 'x'],
      ['one of two classes without "%"', '/a/(?<x>[a-z][a-z%]*)', 'x'],
      ['a digit escape (no "%")', '/a/(?<x>[a-z%]+\\d)', 'x'],
      ['literals only', '/a/(?<x>abc)', 'x'],
    ];
    for (const [label, path, name] of CLASS) expect(codesOf(slashRoute(path, [name])), label).toEqual(['encoded_slash_class']);
  });

  it('a malformed list is route_malformed (not an array, empty, a non-string, a duplicate, more than eight)', () => {
    for (const v of ['x', [], [1], ['x', 'x'], Array.from({ length: 9 }, (_, i) => `n${i}`), { x: true }]) {
      expect(codesOf(slashRoute(`/a/(?<x>${ID})`, v)), JSON.stringify(v)).toEqual(['route_malformed']);
    }
  });
});

describe('A-M15 encodedSlash: parseTarget option', () => {
  it('without the option nothing changes: %2F is path_encoded_separator and the result has no encodedSlashes', () => {
    expect(parseTarget('/a/x%2Fy')).toEqual({ ok: false, rule: 'path_encoded_separator' });
    expect(parseTarget('/a/xy')).toEqual({ ok: true, target: { pathname: '/a/xy', query: null, pairs: [] } });
  });

  it('with the option: only uppercase %2F is tolerated, its offsets reported, the strings kept as given', () => {
    const o = { encodedSlash: true };
    expect(parseTarget('/a/x%2Fy%2F?k=v', o)).toEqual({ ok: true, target: { pathname: '/a/x%2Fy%2F', query: 'k=v', pairs: [['k', 'v']], encodedSlashes: [4, 8] } });
    expect(parseTarget('/a/xy', o)).toEqual({ ok: true, target: { pathname: '/a/xy', query: null, pairs: [], encodedSlashes: [] } });
    // Every other problem keeps the strict outcome, with the strict (today's) rule.
    const TABLE: readonly (readonly [string, string])[] = [
      ['/a/x%2fy', 'path_encoded_separator'], ['/a/x%2F%2fy', 'path_encoded_separator'], ['/a/x%5Cy', 'path_encoded_separator'],
      ['/a/x%2F%5Cy', 'path_encoded_separator'], ['/a/x%252Fy', 'path_double_encoding'], ['/a/x%2F%25y', 'path_encoded_separator'],
      ['/a/%2E%2F', 'path_encoded_dot'], ['/a/%2F%2E', 'path_encoded_separator'], ['/a/x%2F/../b', 'path_encoded_separator'],
      ['/a/x%2F//b', 'path_encoded_separator'], ['/a/x%2F%41', 'path_encoded_separator'], ['/a/x%2F%0A', 'path_encoded_separator'],
      ['/a/x%2F%C3', 'path_encoded_separator'], ['/a/x%2F#', 'path_fragment'], ['/a/x%2F?a=b?c', 'path_encoded_separator'],
      ['//x%2F', 'path_scheme_relative'], ['x%2F', 'path_not_rooted'], [`/${'a'.repeat(MAX_PATHNAME)}%2F`, 'path_too_long'],
    ];
    for (const [t, rule] of TABLE) expect(parseTarget(t, o), t).toEqual({ ok: false, rule });
  });

  it('the query is out of reach: a %2F in a query VALUE is accepted with and without the option, as before; in a KEY it is refused', () => {
    // A query value never changes which route a request addresses, so the rule does not apply there (Graph skiptokens
    // carry escapes); a key must decode to a plain key, so '/' in one is query_key_invalid.
    for (const o of [undefined, { encodedSlash: true }]) {
      expect(parseTarget('/a/x?k=a%2Fb', o).ok).toBe(true);
      expect(parseTarget('/a/x?k=a%2fb', o).ok).toBe(true);
      expect(parseTarget('/a/x?a%2Fb=1', o)).toEqual({ ok: false, rule: 'query_key_invalid' });
    }
    expect(ok(sg('folder-get', '/v1.0/me/mailFolders/abc?$skiptoken=a%2Fb')).target).toBe('/v1.0/me/mailFolders/abc?$skiptoken=a%2Fb');
    expect(ok(sg('folders', '/v1.0/me/mailFolders?$skiptoken=a%2Fb')).target).toBe('/v1.0/me/mailFolders?$skiptoken=a%2Fb');
    expect(refused(sg('folders', '/v1.0/me/mailFolders?%2F=1')).rule).toBe('query_key_invalid');
  });
});

describe('A-M15 encodedSlash: the request rule', () => {
  const ACCEPT: readonly (readonly [string, string, Record<string, string>])[] = [
    ['folder-get', '/v1.0/me/mailFolders/x%2Fy', { folder: 'x/y' }],
    ['folder-get', '/v1.0/me/mailFolders/%2Fxy', { folder: '/xy' }],
    ['folder-get', '/v1.0/me/mailFolders/xy%2F', { folder: 'xy/' }],
    ['folder-get', '/v1.0/me/mailFolders/x%2F%2Fy', { folder: 'x//y' }],
    ['folder-get', '/v1.0/me/mailFolders/.x%2Fy', { folder: '.x/y' }],
    // Moved by the dot-like rule: this row was `x%2F...` (accepted); it is refused now (see the dot-like tests below).
    ['folder-get', '/v1.0/me/mailFolders/x%2F.config', { folder: 'x/.config' }],
    ['folder-get', '/v1.0/me/mailFolders/a%2Fb%2Bc%3D', { folder: 'a/b+c=' }],
    ['folder-children', '/v1.0/me/mailFolders/x%2Fy/childFolders', { folder: 'x/y' }],
    ['messages-list', '/v1.0/me/mailFolders/%2Fx/messages', { folder: '/x' }],
    ['message-raw', '/v1.0/me/messages/abc%2F/$value', { message: 'abc/' }],
    ['pairs', '/v1.0/me/pairs/q%2F/q', { a: 'q/', b: 'q' }],
  ];
  it('accepted inside a declared capture: the target is sent byte-identical, the capture decodes to the id', () => {
    for (const [route, path, decoded] of ACCEPT) {
      const m = ok(sg(route, path));
      expect(m.target, path).toBe(path);
      for (const [k, v] of Object.entries(decoded)) expect(m.captures[k]!.decoded, path).toBe(v);
    }
  });

  const REFUSE: readonly (readonly [string, string, string])[] = [
    // Not uppercase, double-encoded, or with another forbidden escape (strict parse).
    ['lowercase', 'folder-get', '/v1.0/me/mailFolders/x%2fy'],
    ['an encoded backslash next to it', 'folder-get', '/v1.0/me/mailFolders/x%2F%5C'],
    // On a route or in a position not declared.
    ['the well-known route (fixed names)', 'well-known', '/v1.0/me/mailFolders/inbox%2F'],
    ['a route without the declaration', 'plain', '/v1.0/me/plain/x%2Fy'],
    ['the undeclared capture next to a declared one', 'pairs', '/v1.0/me/pairs/q/q%2F'],
    ['the undeclared capture equal to the declared one', 'pairs', '/v1.0/me/pairs/q%2F/q%2F'],
    ['a fixed segment of a declared route', 'folder-children', '/v1.0/me/mail%2FFolders/x/childFolders'],
    ['a path the route does not match (today\'s reason, not path_unmatched)', 'folder-get', '/v1.0/me/mailFolders/x%2Fy/extra'],
    // The decoded capture: only slashes, a dot segment, another route.
    ['an id that is only %2F', 'message-raw', '/v1.0/me/messages/%2F/$value'],
    ['an id of slashes only', 'folder-get', '/v1.0/me/mailFolders/%2F%2F%2F'],
    ['a decoded traversal', 'folder-get', '/v1.0/me/mailFolders/%2F..%2F'],
    ['a decoded traversal at the start', 'folder-children', '/v1.0/me/mailFolders/..%2Fx/childFolders'],
    ['a decoded dot at the end', 'messages-list', '/v1.0/me/mailFolders/x%2F./messages'],
    ['a decoded dot-dot in the middle', 'message-raw', '/v1.0/me/messages/a%2F..%2Fb/$value'],
    ['an id reaching a sibling route (childFolders)', 'folder-get', '/v1.0/me/mailFolders/x%2FchildFolders'],
    ['an id reaching a sibling route (messages)', 'folder-get', '/v1.0/me/mailFolders/x%2Fmessages'],
    ['an id reaching the well-known route once collapsed (trailing)', 'folder-get', '/v1.0/me/mailFolders/inbox%2F'],
    ['an id reaching the well-known route once collapsed (leading)', 'folder-get', '/v1.0/me/mailFolders/%2Finbox'],
    ['an id reaching the folder listing once collapsed', 'folder-get', '/v1.0/me/mailFolders/%2F'],
  ];
  it('refused everywhere else, always with today\'s rule path_encoded_separator', () => {
    for (const [label, route, path] of REFUSE) {
      expect(sg(route, path), label).toEqual({ ok: false, reason: 'route_refused', rule: 'path_encoded_separator', route });
      // Without the declaration the same requests were refused by the same rule.
      expect(parseTarget(path), label).toEqual({ ok: false, rule: 'path_encoded_separator' });
    }
  });

  it('the strict rules that apply before it are unchanged on declared routes (dot segments, other escapes)', () => {
    expect(refused(sg('folder-get', '/v1.0/me/mailFolders/x%252Fy')).rule).toBe('path_double_encoding');
    expect(refused(sg('folder-get', '/v1.0/me/mailFolders/..')).rule).toBe('path_dot_segment');
    expect(refused(sg('folder-get', '/v1.0/me/mailFolders/.')).rule).toBe('path_dot_segment');
    expect(refused(sg('folder-children', '/v1.0/me/mailFolders//childFolders')).rule).toBe('path_empty_segment');
    expect(refused(sg('folder-get', '/v1.0/me/mailFolders/%2E%2E')).rule).toBe('path_encoded_dot');
    expect(refused(sg('folder-get', '/v1.0/me/mailFolders/a%25b')).rule).toBe('path_double_encoding');
    expect(ok(sg('folder-get', '/v1.0/me/mailFolders/.x')).captures.folder!.decoded).toBe('.x');
  });

  it('DAV routes refuse every %2F as before (no route of a basic endpoint can declare one)', () => {
    for (const path of ['/123456/calendars/home/a%2Fb.ics', '/123456/calendars/a%2Fb/x.ics']) {
      expect(refused(checkRequest(dav, 'caldav', { route: 'event-get', method: 'GET', path })).rule).toBe('path_encoded_separator');
    }
  });

  it('the cost stays small: a long hostile id is judged in well under a second (the real declaration\'s limit: route-corpus F)', () => {
    const id = 'a%2F'.repeat(16);   // 64 characters, the fixture's class bound
    expect(ok(sg('folder-children', `/v1.0/me/mailFolders/${id}/childFolders`)).target).toContain(id);
    const long = `/v1.0/me/mailFolders/${'a%2F'.repeat(500)}/childFolders`;
    const t0 = performance.now();
    for (let i = 0; i < 20; i++) expect(refused(sg('folder-children', long)).rule).toBe('path_encoded_separator');
    expect(performance.now() - t0).toBeLessThan(1000);
  });
});

describe('compile: the request ceiling (limits.concurrency) is an integer from 1 to 8, like the other limits', () => {
  const ceiling = (v: unknown): unknown => edit(DAV, (d) => { d.limits.concurrency = v; });
  const codes = (decl: unknown): string[] => {
    const r = compileManifest(decl, PUBLIC);
    return r.ok ? [] : r.problems.map((p) => p.code);
  };
  it('1 to 8 compile (8 is the contract\'s maximum since the linked work-mail declarations state their own fan-out)', () => {
    for (const v of [1, 2, 3, 4, 5, 6, 7, 8]) expect(codes(ceiling(v)), String(v)).toEqual([]);
  });
  it('0, 9, a fraction, a numeric string, a negative, NaN and a missing ceiling are limits_invalid', () => {
    for (const v of [0, 9, 64, 2.5, '4', -1, Number.NaN, null]) expect(codes(ceiling(v)), String(v)).toEqual(['limits_invalid']);
    expect(codes(edit(DAV, (d) => { delete d.limits.concurrency; }))).toEqual(['limits_invalid']);
  });
});

// =====================================================================================================================
// The per-call request ceiling (limits.requestsPerCall) at compile time, and the two guards of the encoded-slash rule
// added after the D4c-mail-3 review: the sibling-route comparison up to letter case, and dot-like decoded segments.
import { gmailMail as GMAIL_DECL_FOR_ROUTES } from '../../../src/connectors/gmail-mail/manifest';
import { graphMail as GRAPH_DECL_FOR_ROUTES } from '../../../src/connectors/graph-mail/manifest';

describe('compile: the per-call request ceiling (limits.requestsPerCall) is optional, else an integer from 1 to 1 000', () => {
  const perCall = (base: unknown, v: unknown): unknown => edit(base, (d) => { d.limits.requestsPerCall = v; });
  const codes = (decl: unknown): string[] => {
    const r = compileManifest(decl, PUBLIC);
    return r.ok ? [] : r.problems.map((p) => p.code);
  };
  it('absent compiles (the six declarations without it), and 1, 52, 66 and 1 000 compile, on a basic and a bearer declaration', () => {
    for (const base of [DAV, SLASH]) {
      expect(codes(base)).toEqual([]);
      for (const v of [1, 52, 66, 1_000]) expect(codes(perCall(base, v)), String(v)).toEqual([]);
    }
  });
  it('0, 1 001, a fraction, a numeric string, a negative, NaN, Infinity and null are limits_invalid (one problem, nothing else)', () => {
    for (const base of [DAV, SLASH]) {
      for (const v of [0, 1_001, 66.5, '66', -1, Number.NaN, Number.POSITIVE_INFINITY, null, true]) {
        expect(codes(perCall(base, v)), String(v)).toEqual(['limits_invalid']);
      }
    }
  });
});

const realGraph = bind(GRAPH_DECL_FOR_ROUTES);
const realGmail = bind(GMAIL_DECL_FOR_ROUTES);
const rg = (route: string, path: string): CheckResult => checkRequest(realGraph, 'graph', { route, method: 'GET', path });
const SEP = { ok: false, reason: 'route_refused', rule: 'path_encoded_separator' } as const;

describe('the encoded-slash rule: the sibling-route comparison is made up to ASCII letter case', () => {
  it('the reviewer\'s ids (each a sibling route in another letter case) are refused on the real Graph declaration', () => {
    const PROBES: readonly (readonly [string, string])[] = [
      ['message-meta', '/v1.0/me/messages/x%2F%24Value'],
      ['message-meta', '/v1.0/me/messages/x%2FAttachments'],
      ['folder-get', '/v1.0/me/mailFolders/x%2Fchildfolders'],
      ['folder-get', '/v1.0/me/mailFolders/x%2FMessages'],
      ['folder-get', '/v1.0/me/mailFolders/INBOX%2F'],
      // More of the same: every letter's case, and the collapsed forms.
      ['message-meta', '/v1.0/me/messages/x%2F%24VALUE'],
      ['message-meta', '/v1.0/me/messages/x%2FATTACHMENTS'],
      ['folder-get', '/v1.0/me/mailFolders/x%2FCHILDFOLDERS'],
      ['folder-get', '/v1.0/me/mailFolders/%2FSentItems'],
      ['folder-get', '/v1.0/me/mailFolders/%2F%2FJunkEmail%2F'],
    ];
    for (const [route, path] of PROBES) expect(rg(route, path), path).toEqual({ ...SEP, route });
  });

  it('everything the exact comparison refused is still refused (it still runs, first), and the lowercase forms keep their rule', () => {
    const EXACT: readonly (readonly [string, string])[] = [
      ['message-meta', '/v1.0/me/messages/x%2F%24value'], ['message-meta', '/v1.0/me/messages/x%2Fattachments'],
      ['folder-get', '/v1.0/me/mailFolders/x%2FchildFolders'], ['folder-get', '/v1.0/me/mailFolders/x%2Fmessages'],
      ['folder-get', '/v1.0/me/mailFolders/inbox%2F'], ['folder-get', '/v1.0/me/mailFolders/%2Finbox'], ['folder-get', '/v1.0/me/mailFolders/%2F'],
    ];
    for (const [route, path] of EXACT) expect(rg(route, path), path).toEqual({ ...SEP, route });
  });

  it('random letter-case variants of every sibling name are refused (seeded), and names that only resemble one are accepted', () => {
    let seed = 0x5eed;
    const rnd = (): number => { seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648; return seed / 2_147_483_648; };
    const vary = (s: string): string => [...s].map((c) => (rnd() < 0.5 ? c.toLowerCase() : c.toUpperCase())).join('');
    const SIB: readonly (readonly [string, string, string])[] = [
      ['folder-get', '/v1.0/me/mailFolders/x%2F', 'childFolders'], ['folder-get', '/v1.0/me/mailFolders/x%2F', 'messages'],
      ['message-meta', '/v1.0/me/messages/x%2F', 'attachments'], ['message-meta', '/v1.0/me/messages/x%2F%24', 'value'],
      ['folder-get', '/v1.0/me/mailFolders/%2F%2F', 'deleteditems'], ['folder-get', '/v1.0/me/mailFolders/%2F', 'archive'],
    ];
    for (const [route, prefix, name] of SIB) {
      for (let i = 0; i < 64; i++) {
        const path = `${prefix}${vary(name)}`;
        expect(rg(route, path), path).toEqual({ ...SEP, route });
      }
    }
    const NEAR: readonly (readonly [string, string])[] = [
      ['folder-get', '/v1.0/me/mailFolders/x%2FchildFolder'], ['folder-get', '/v1.0/me/mailFolders/x%2FMessagesX'],
      ['message-meta', '/v1.0/me/messages/x%2FAttachment'], ['message-meta', '/v1.0/me/messages/x%2FValue'],
      ['folder-get', '/v1.0/me/mailFolders/INBOXES%2F'], ['folder-get', '/v1.0/me/mailFolders/AAMk%2FQUJD%2B%3D'],
    ];
    for (const [route, path] of NEAR) expect(ok(rg(route, path)).target, path).toBe(path);
  });

  it('the folded comparison follows each kind of class: a negated class, a class ending in "-", a digit range, a quantified literal', () => {
    // Siblings under one bearer endpoint: an id route, and siblings whose patterns use each kind of class. A request with
    // a legitimate encoded slash is accepted (so every folded pattern compiled: a failed one would refuse every %2F).
    const S = "[A-Za-z0-9._~%!*'()-]{1,64}";
    const FOLD = edit(SLASH, (d) => {
      d.egress.http[0].routes = [
        { name: 'id', method: 'GET', path: `/s/(?<id>${S})`, class: 'read', encodedSlash: ['id'] },
        { name: 'neg', method: 'GET', path: `/s/(?<p>${S})/n/[^/aB]{2}`, class: 'read' },
        { name: 'neg-both', method: 'GET', path: `/s/(?<p>${S})/m/[^/cC]{2}`, class: 'read' },
        { name: 'dash', method: 'GET', path: `/s/(?<p>${S})/d/[q-]{2}`, class: 'read' },
        { name: 'digits', method: 'GET', path: `/s/(?<p>${S})/g/[0-9]x`, class: 'read' },
        { name: 'rep', method: 'GET', path: `/s/(?<p>${S})/r/z{3}`, class: 'read' },
      ];
    });
    const c = bind(FOLD);
    const at = (id: string): CheckResult => checkRequest(c, 'graph', { route: 'id', method: 'GET', path: `/s/${id}` });
    expect(ok(at('x%2Fy')).target).toBe('/s/x%2Fy');
    // [^/aB]: refuses 'a' and 'B' exactly; up to case, a pair whose other case it accepts ('aB' → 'Ab') reaches it.
    for (const id of ['x%2Fn%2Fqq', 'x%2Fn%2FAb', 'x%2Fn%2FaB', 'x%2Fn%2FBa']) expect(refused(at(id)).rule, id).toBe('path_encoded_separator');
    // [^/cC]: refuses both cases, so no case variant reaches it.
    for (const id of ['x%2Fm%2Fcc', 'x%2Fm%2FCc', 'x%2Fm%2FcC']) expect(ok(at(id)).target, id).toBe(`/s/${id}`);
    expect(refused(at('x%2Fm%2Fdd')).rule).toBe('path_encoded_separator');
    // [q-]: 'q', 'Q' and '-'.
    for (const id of ['x%2Fd%2Fq-', 'x%2Fd%2FQq', 'x%2Fd%2F--']) expect(refused(at(id)).rule, id).toBe('path_encoded_separator');
    expect(ok(at('x%2Fd%2Fr-')).target).toBe('/s/x%2Fd%2Fr-');
    // [0-9]x: digits stay digits; the literal folds.
    for (const id of ['x%2Fg%2F7x', 'x%2Fg%2F7X']) expect(refused(at(id)).rule, id).toBe('path_encoded_separator');
    expect(ok(at('x%2Fg%2FaX')).target).toBe('/s/x%2Fg%2FaX');
    // z{3}: a quantified literal folds as a class.
    for (const id of ['x%2Fr%2Fzzz', 'x%2Fr%2FZzZ']) expect(refused(at(id)).rule, id).toBe('path_encoded_separator');
    expect(ok(at('x%2Fr%2Fzz')).target).toBe('/s/x%2Fr%2Fzz');
  });
});

describe('the encoded-slash rule: decoded segments that only look like dot-segments are refused', () => {
  const cp = (n: number): string => String.fromCharCode(n);
  it('the reviewer\'s ids are refused on the real Graph declaration (path_encoded_separator, as every refusal of the rule)', () => {
    const PROBES: readonly (readonly [string, string])[] = [
      ['folder-get', '/v1.0/me/mailFolders/x%2F...'],
      ['folder-get', '/v1.0/me/mailFolders/x%2F.%20'],
      ['folder-get', '/v1.0/me/mailFolders/x%2F..%20'],
      ['folder-get', '/v1.0/me/mailFolders/x%2F..%3B'],
      ['folder-get', '/v1.0/me/mailFolders/x%2F%EF%BC%8E%EF%BC%8E'],
      // The route with the wider class (';' allowed raw).
      ['folder-children', '/v1.0/me/mailFolders/x%2F..;/childFolders'],
      ['folder-children', '/v1.0/me/mailFolders/..;%2Fx/childFolders'],
    ];
    for (const [route, path] of PROBES) expect(rg(route, path), path).toEqual({ ...SEP, route });
  });

  it('each of the eight dot-like code points, alone, repeated, with spaces or a parameter, on each of the six id routes', () => {
    const DOTS = [0x2e, 0xff0e, 0xfe52, 0x2024, 0x2025, 0x2026, 0x3002, 0xff61];
    const ROUTES: readonly (readonly [string, (id: string) => string])[] = [
      ['folder-children', (id) => `/v1.0/me/mailFolders/${id}/childFolders`], ['folder-get', (id) => `/v1.0/me/mailFolders/${id}`],
      ['messages-list', (id) => `/v1.0/me/mailFolders/${id}/messages`], ['message-meta', (id) => `/v1.0/me/messages/${id}`],
      ['message-raw', (id) => `/v1.0/me/messages/${id}/$value`], ['attachments', (id) => `/v1.0/me/messages/${id}/attachments`],
    ];
    for (const d of DOTS) {
      for (const seg of [cp(d), cp(d) + cp(d), `${cp(d)} `, `${cp(d)}${cp(d)}  `, `${cp(d)};`, `${cp(d)};jsessionid=1`, ` ${cp(d)}`]) {
        for (const [route, build] of ROUTES) {
          // After a slash inside the id: path_encoded_separator. As the whole id (no slash): path_dot_segment, except
          // a bare ASCII "." or ".." the strict target rule refuses first (also path_dot_segment).
          const inside = build(`x%2F${encodeURIComponent(seg)}`);
          expect(rg(route, inside), inside).toEqual({ ...SEP, route });
          const bare = build(encodeURIComponent(seg));
          expect(rg(route, bare), bare).toEqual({ ok: false, reason: 'route_refused', rule: 'path_dot_segment', route });
        }
      }
    }
  });

  it('ids that merely CONTAIN dots stay accepted, with and without a slash (real ids may)', () => {
    const KEEP = [
      'a.b', '.hidden', 'x%2F.config', 'x%2Fa.b', '.hidden%2Fx', 'x%2F...a', 'x%2Fa...', '...a', 'a...', '..a', 'a..', 'x%2F..a',
      'x%2F%20', 'x%2F%3B..', '%3B..', 'x%2F.%20a', 'x%2F%C2%B7%C2%B7', '%C2%B7', 'x%2F%E3%83%BB', 'AAMk.AGI2%2F..x%2B%3D',
    ];
    for (const id of KEEP) {
      expect(ok(rg('folder-get', `/v1.0/me/mailFolders/${id}`)).target, id).toBe(`/v1.0/me/mailFolders/${id}`);
      expect(ok(rg('message-raw', `/v1.0/me/messages/${id}/$value`)).target, id).toBe(`/v1.0/me/messages/${id}/$value`);
    }
  });

  it('nothing changes off the six declared captures: the well-known route, the folder listing, Gmail, and the DAV checker', () => {
    // Gmail declares no encodedSlash and its classes hold no dot: unchanged refusals.
    expect(refused(checkRequest(realGmail, 'gmail', { route: 'label', method: 'GET', path: '/gmail/v1/users/me/labels/...' })).rule).toBe('path_unmatched');
    expect(refused(checkRequest(realGmail, 'gmail', { route: 'message', method: 'GET', path: '/gmail/v1/users/me/messages/..%3B' })).rule).toBe('path_unmatched');
    // The DAV checker (basic, no encodedSlash): dot-like owners and items are judged exactly as before (accepted by the
    // pattern `[^/]+`; only a true "." or ".." segment is refused by the target rule).
    for (const path of ['/123456/calendars/.../x.ics', '/123456/calendars/..;/x.ics', '/123456/calendars/..%20/x.ics', '/123456/calendars/home/....ics']) {
      expect(ok(checkRequest(dav, 'caldav', { route: 'event-get', method: 'GET', path })).target, path).toBe(path);
    }
    expect(refused(checkRequest(dav, 'caldav', { route: 'event-get', method: 'GET', path: '/123456/calendars/../x.ics' })).rule).toBe('path_dot_segment');
    // A route of the declaring endpoint that declares no encodedSlash keeps today's verdicts.
    expect(refused(rg('well-known', '/v1.0/me/mailFolders/...')).rule).toBe('path_unmatched');
    expect(refused(rg('folders', '/v1.0/me/mailFolders/...')).rule).toBe('path_unmatched');
    // The synthetic fixture's undeclared capture: a dot-like value there is not judged by the rule.
    expect(ok(sg('plain', '/v1.0/me/plain/...')).target).toBe('/v1.0/me/plain/...');
    expect(ok(sg('pairs', '/v1.0/me/pairs/q/...')).target).toBe('/v1.0/me/pairs/q/...');
    expect(refused(sg('pairs', '/v1.0/me/pairs/.../q')).rule).toBe('path_dot_segment');
  });
});

// =====================================================================================================================
// S2, the reviewed bearer write rule at request time: the match carries the route's body kind and the checked body copy;
// the body kind's presence rule; the real manifests' write routes, including the encoded-slash sibling comparison against
// routes of other methods.

describe('check: bearer write routes (S2)', () => {
  it('a json PATCH, a mime POST and an empty POST match with their body kind; the body is a private copy of what was given', () => {
    const body = '{"isRead":true}';
    const m = ok(checkRequest(restw, 'graph', { route: 'flags', method: 'PATCH', path: '/v1.0/me/messages/abc', body }));
    expect(m).toMatchObject({ route: 'flags', method: 'PATCH', class: 'write', auth: 'bearer', bodyType: 'json', target: '/v1.0/me/messages/abc',
      inspect: 'graph-flags-patch', maxBodyBytes: 256 });
    expect(new TextDecoder().decode(m.body!)).toBe(body);
    const bytes = enc.encode('QUJD');
    const d = ok(checkRequest(restw, 'graph', { route: 'draft', method: 'POST', path: '/v1.0/me/messages', body: bytes }));
    expect(d.bodyType).toBe('mime-base64');
    expect([...d.body!]).toEqual([...bytes]);
    expect(d.body).not.toBe(bytes);
    bytes[0] = 0x58;
    expect(new TextDecoder().decode(d.body!)).toBe('QUJD');
    const t = ok(checkRequest(restw, 'graph', { route: 'trash', method: 'POST', path: '/gmail/v1/users/me/messages/abcdef12/trash' }));
    expect(t.bodyType).toBe('empty');
    expect(t.body).toBeNull();
  });

  it('a read route matches with bodyType null', () => {
    expect(ok(checkRequest(restw, 'graph', { route: 'meta', method: 'GET', path: '/v1.0/me/messages/abc' })).bodyType).toBeNull();
    expect(ok(rg('message-meta', '/v1.0/me/messages/abc')).bodyType).toBeNull();
  });

  it('every other method on a write route is method_mismatch (PUT, DELETE, GET, the lowercase spelling)', () => {
    for (const method of ['PUT', 'DELETE', 'GET', 'patch', 'POST']) {
      expect(refused(checkRequest(restw, 'graph', { route: 'flags', method, path: '/v1.0/me/messages/abc', body: '{}' })).rule, method).toBe('method_mismatch');
    }
  });

  it('the real Graph write routes: a message id that decodes onto another route of ANY method is refused', () => {
    const real = (route: string, method: string, path: string, body?: string): CheckResult =>
      checkRequest(realGraph, 'graph', { route, method, path, ...(body !== undefined ? { body } : {}) });
    // A flags PATCH whose id would address the move route, the raw read or the attachment list.
    for (const id of ['x%2Fmove', 'x%2FMove', 'x%2F%24value', 'x%2Fattachments']) {
      expect(real('message-flags', 'PATCH', `/v1.0/me/messages/${id}`, '{"isRead":true}'), id).toEqual({ ...SEP, route: 'message-flags' });
    }
    // A move whose id is only slashes, or forms a dot segment.
    expect(real('message-move', 'POST', '/v1.0/me/messages/%2F/move', '{"destinationId":"inbox"}')).toEqual({ ...SEP, route: 'message-move' });
    expect(refused(real('message-move', 'POST', '/v1.0/me/messages/../move', '{"destinationId":"inbox"}')).rule).toBe('path_dot_segment');
    // A legitimate encoded slash is accepted on both.
    expect(ok(real('message-flags', 'PATCH', '/v1.0/me/messages/AAMk%2FQUJD', '{"isRead":true}')).target).toBe('/v1.0/me/messages/AAMk%2FQUJD');
    expect(ok(real('message-move', 'POST', '/v1.0/me/messages/AAMk%2FQUJD/move', '{"destinationId":"inbox"}')).target)
      .toBe('/v1.0/me/messages/AAMk%2FQUJD/move');
    // The read routes now also compare against the write routes: an id that decodes onto the move route is refused.
    expect(rg('message-meta', '/v1.0/me/messages/x%2Fmove')).toEqual({ ...SEP, route: 'message-meta' });
  });

  it('the same-resource exception: a read keeps its verdict against the write twin of its path; the write never gets it', () => {
    // message-meta and message-flags share one path source. An id with a leading or trailing slash collapses onto the same
    // path: accepted on the read, as before S2 (it only repeats the read's own match), refused on the PATCH (a normalizing
    // server would write another message).
    for (const id of ['x%2F', '%2Fx', 'inbox%2F', 'INBOX%2F']) {
      expect(ok(rg('message-meta', `/v1.0/me/messages/${id}`)).target, id).toBe(`/v1.0/me/messages/${id}`);
      expect(checkRequest(realGraph, 'graph', { route: 'message-flags', method: 'PATCH', path: `/v1.0/me/messages/${id}`, body: '{"isRead":true}' }), id)
        .toEqual({ ...SEP, route: 'message-flags' });
    }
  });
});
