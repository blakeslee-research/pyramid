// src/gateway/contract.ts (GATEWAY-CONTRACTS C§1–C§5; GATEWAY-P4c plan §7 W1, §9 item 1). Most checks here are
// compile-time: `tsc --noEmit` fails if an `Expect<…>` does not hold or an `@ts-expect-error` line stops being an error.
// The runtime part checks that the module stays types only (no import, no runtime export) and that the shapes it
// declares are plain data.
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { AuthKind as ConfigAuthKind, CategoryId as ConfigCategoryId } from '../../../src/config/connectors';
import type { cacheGetFor } from '../../../src/gateway/account-state';
import * as contract from '../../../src/gateway/contract';
import type {
  AuthKind, CacheHandle, CategoryName, ConnectorDeclProblems, ConnectorHandles, ConnectorManifestDecl, HttpEndpoint,
  HttpRequest, HttpResponse, ImapHandle, ImapReadSession, ImapSessionKind, ImapWriteSession, InspectorSpec, Json, LocalId,
  OutboundDecision, ParticipantSet, RecordedSnapshot, RouteSpec, SettingsSchema,
} from '../../../src/gateway/contract';
import { defineConnectorDecl } from '../../../src/gateway/kit';
import type { imapHandle, ImapSessionOf, withImapSession } from '../../../src/gateway/sessions/imap';
import { importsOf, stripSource } from '../../security/scan-lib';

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Extends<A, B> = [A] extends [B] ? true : false;
type Expect<T extends true> = T;

const CONTRACT_SRC = Object.values(import.meta.glob('/src/gateway/contract.ts', { query: '?raw', import: 'default', eager: true }))[0] as string;

// ---------------------------------------------------------------------------------------------------------------------
// The IMAP handle as built (src/gateway/sessions/imap.ts) still satisfies the contract

export type ImapChecks = [
  Expect<Extends<ImapSessionOf<'read'>['imap'], ImapReadSession>>,
  Expect<Extends<ImapSessionOf<'write'>['imap'], ImapWriteSession>>,
  Expect<Equal<ReturnType<typeof imapHandle>, ImapReadSession | ImapWriteSession>>,
  // A read session names no write command.
  Expect<Equal<Extract<keyof ImapReadSession, 'select' | 'storeFlags' | 'move' | 'append'>, never>>,
  Expect<Equal<Exclude<keyof ImapWriteSession, keyof ImapReadSession>, 'select' | 'storeFlags' | 'move' | 'append'>>,
];

/** The C§4 ImapHandle built over withImapSession, as the handles workstream will build it: it typechecks without a cast
 *  of the session handle itself (only the overload dispatch on `fn`). Never called. */
export function imapHandleOver(run: typeof withImapSession, ...bound: [Parameters<typeof withImapSession>[0], Parameters<typeof withImapSession>[1], Parameters<typeof withImapSession>[2]]): ImapHandle {
  function h<T>(kind: 'read', fn: (s: ImapReadSession) => Promise<T>): Promise<T>;
  function h<T>(kind: 'write', fn: (s: ImapWriteSession) => Promise<T>): Promise<T>;
  function h<T>(kind: ImapSessionKind, fn: ((s: ImapReadSession) => Promise<T>) | ((s: ImapWriteSession) => Promise<T>)): Promise<T> {
    if (kind === 'write') return run(...bound, 'write', (s) => (fn as (s: ImapWriteSession) => Promise<T>)(s.imap));
    return run(...bound, 'read', (s) => (fn as (s: ImapReadSession) => Promise<T>)(s.imap));
  }
  return h;
}

// ---------------------------------------------------------------------------------------------------------------------
// Amendments

export type AmendmentChecks = [
  // A1: the cache handle's values are strings, exactly what the per-account cache helpers store.
  Expect<Equal<Awaited<ReturnType<CacheHandle['get']>>, string | null>>,
  Expect<Equal<Parameters<CacheHandle['put']>[1], string>>,
  Expect<Equal<Awaited<ReturnType<typeof cacheGetFor>>, Awaited<ReturnType<CacheHandle['get']>>>>,
  // A2: one path-plus-query string, no query record.
  Expect<Equal<'query' extends keyof HttpRequest ? true : false, false>>,
  Expect<Equal<HttpRequest['path'], string>>,
  // A3: the final URL.
  Expect<Equal<HttpResponse['finalUrl'], string>>,
  // One auth vocabulary and one category list, shared with the typed config.
  Expect<Equal<AuthKind, ConfigAuthKind>>,
  Expect<Equal<CategoryName, ConfigCategoryId>>,
  // A5: every zod schema is a settings schema.
  Expect<Extends<z.ZodObject<{ a: z.ZodString }>, SettingsSchema<{ a: string }>>>,
  // Endpoint auth agrees with the manifest's auth kind.
  Expect<Equal<Extract<ConnectorManifestDecl, { auth: { kind: 'oauth2' } }>['egress']['http'], readonly HttpEndpoint<'bearer' | 'none'>[] | undefined>>,
];

// ---------------------------------------------------------------------------------------------------------------------
// Declarations: what the types refuse

const NoSettingsZ = z.object({}).strict();
const LIMITS = { concurrency: 2, requestMs: 30_000, maxResponseBytes: 1_048_576 } as const;
const CAL = { id: 'test-cal', category: 'calendar', label: 'Test calendar', contract: 1, settings: NoSettingsZ, limits: LIMITS, baseCapabilities: [] } as const;
const BASIC = { kind: 'password', protocols: ['http-basic'] } as const;
const R = { name: 'r', method: 'GET', path: '/c/(?<owner>[^/]+)/(?<item>[^/]+)\\.ics', class: 'read' } as const;
const EP = { name: 'caldav', host: { fixed: 'caldav.example.com' }, auth: 'basic' } as const;

/** A declaration shaped like the plan's icloud-calendar manifest (§4): accepted. */
const GOOD = defineConnectorDecl({
  ...CAL,
  auth: BASIC,
  egress: {
    http: [{
      name: 'caldav',
      host: { fixed: 'caldav.example.com' },
      alsoHosts: [{ labels: 'p[0-9]{1,3}-caldav', suffix: 'example.com' }],
      auth: 'basic',
      routes: [
        { name: 'principal', method: 'PROPFIND', path: '/', class: 'read', headers: ['depth', 'content-type'] },
        { name: 'events-query', method: 'REPORT', path: '/[0-9]+/calendars/(?<owner>[^/]+)/', class: 'read', headers: ['depth'] },
        { name: 'event-get', method: 'GET', path: '/[0-9]+/calendars/(?<owner>[^/]+)/(?<item>[^/]+\\.ics)', class: 'read', item: 'item', owner: 'owner',
          snapshot: { owner: 'path', etag: 'header', parse: 'ics-participants' } },
        { name: 'event-create', method: 'PUT', path: '/[0-9]+/calendars/(?<owner>[^/]+)/(?<item>[^/]+\\.ics)', class: 'write', headers: ['content-type', 'if-none-match'],
          inspect: 'ics-participants', maxBodyBytes: 262_144 },
        { name: 'event-put', method: 'PUT', path: '/[0-9]+/calendars/(?<owner>[^/]+)/(?<item>[^/]+\\.ics)', class: 'write', headers: ['content-type', 'if-match'],
          item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, inspect: 'ics-participants' },
        { name: 'event-delete', method: 'DELETE', path: '/[0-9]+/calendars/(?<owner>[^/]+)/(?<item>[^/]+\\.ics)', class: 'write', headers: ['if-match'],
          item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true },
      ],
    }],
  },
});

/** A read-only Graph-style declaration with a forced query on a separate calendar route: accepted. */
const GOOD_OAUTH = defineConnectorDecl({
  id: 'test-graph', category: 'mail', label: 'Test mail', contract: 1, settings: NoSettingsZ, limits: LIMITS, baseCapabilities: ['mail.containers.folders'],
  auth: { kind: 'oauth2', provider: 'microsoft', scopes: { read: ['Mail.Read'], write: [] } },
  send: 'graph-sendmail',
  egress: {
    http: [{
      name: 'graph', host: { fixed: 'graph.example.com' }, auth: 'bearer',
      routes: [
        { name: 'messages-list', method: 'GET', path: '/v1\\.0/me/mailFolders/(?<owner>[^/]+)/messages', class: 'read', query: { allowed: ['$top', '$select', '$filter'] } },
        { name: 'message-raw', method: 'GET', path: '/v1\\.0/me/messages/(?<item>[^/]+)/\\$value', class: 'read', item: 'item', maxResponseBytes: 8_388_608 },
        { name: 'event-patch', method: 'PATCH', path: '/v1\\.0/me/events/(?<item>[^/]+)', class: 'write', item: 'item', owner: 'item', requiresSnapshot: true,
          query: { allowed: [], forced: { sendUpdates: 'calendar.sendUpdates' } } },
      ],
    }],
  },
});

export type DeclChecks = [
  Expect<Equal<ConnectorDeclProblems<typeof GOOD>, never>>,
  Expect<Equal<ConnectorDeclProblems<typeof GOOD_OAUTH>, never>>,
  // A declaration typed widely has nothing the literal checks can see, so they report nothing.
  Expect<Equal<ConnectorDeclProblems<ConnectorManifestDecl>, never>>,
  Expect<Equal<ConnectorDeclProblems<{ egress: { http: [{ name: 'e'; routes: [{ name: 'r'; path: '/a'; headers: ['host'] }] }] } }>, 'route r: never caller-settable header host'>>,
  Expect<Equal<ConnectorDeclProblems<{ egress: { http: [{ name: 'e'; routes: [{ name: 'r'; path: '/a/(?<id>x)'; item: 'item' }] }] } }>, 'route r: item item is not a named capture group of its path'>>,
];

/** Every line under an `@ts-expect-error` must fail to typecheck; this function is never called. */
export function refusedDeclarations(): void {
  // @ts-expect-error an unknown auth kind
  defineConnectorDecl({ ...CAL, auth: { kind: 'apikey', slots: [] }, egress: {} });
  // @ts-expect-error a password manifest that names an unknown protocol
  defineConnectorDecl({ ...CAL, auth: { kind: 'password', protocols: ['pop3'] }, egress: {} });
  // @ts-expect-error a path that does not start with '/' (an unanchored-looking source)
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, path: '.*' }] }] } });
  // @ts-expect-error a path that starts with a wildcard
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, path: '(?:.*)/events' }] }] } });
  // @ts-expect-error an unknown method
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, method: 'MKCOL' }] }] } });
  // @ts-expect-error an uppercase header name
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, headers: ['Depth'] }] }] } });
  // @ts-expect-error a forbidden caller-settable header
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, headers: ['depth', 'authorization'] }] }] } });
  // @ts-expect-error a forbidden caller-settable header (cookie)
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, headers: ['cookie'] }] }] } });
  // @ts-expect-error sendUpdates in query.allowed
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, query: { allowed: ['sendUpdates'] } }] }] } });
  // @ts-expect-error sendNotifications in query.allowed
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, query: { allowed: ['sendNotifications'] } }] }] } });
  // @ts-expect-error a forced key that is also allowed
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, query: { allowed: ['x'], forced: { x: 'calendar.sendUpdates' } } }] }] } });
  // @ts-expect-error an unknown forced query
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, query: { allowed: [], forced: { x: 'mail.anything' } } }] }] } });
  // @ts-expect-error `item` names no capture group of the path
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, item: 'event' }] }] } });
  // @ts-expect-error `owner` names no capture group of the path
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, owner: 'calendar' }] }] } });
  // @ts-expect-error requiresSnapshot without owner
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, method: 'PUT', class: 'write', item: 'item', requiresSnapshot: true }] }] } });
  // @ts-expect-error requiresSnapshot without item
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, method: 'PUT', class: 'write', owner: 'owner', requiresSnapshot: true }] }] } });
  // @ts-expect-error overwrites without requiresSnapshot
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, method: 'DELETE', class: 'write', item: 'item', owner: 'owner', overwrites: true }] }] } });
  // @ts-expect-error a snapshot route without item
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, owner: 'owner', snapshot: { owner: 'path', etag: 'header' } }] }] } });
  // @ts-expect-error a snapshot route whose owner comes from the path but declares no owner capture
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, item: 'item', snapshot: { owner: 'path', etag: 'header' } }] }] } });
  // @ts-expect-error a snapshot on a write route
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, method: 'PUT', class: 'write', item: 'item', owner: 'owner', snapshot: { owner: 'path', etag: 'header' } }] }] } });
  // @ts-expect-error a bearer endpoint on a password manifest
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, auth: 'bearer', routes: [R] }] } });
  // @ts-expect-error a basic endpoint on an OAuth manifest
  defineConnectorDecl({ ...CAL, auth: { kind: 'oauth2', provider: 'google', scopes: { read: [], write: [] } }, egress: { http: [{ ...EP, auth: 'basic', routes: [R] }] } });
  // @ts-expect-error an unknown OAuth provider
  defineConnectorDecl({ ...CAL, auth: { kind: 'oauth2', provider: 'yahoo', scopes: { read: [], write: [] } }, egress: {} });
  // @ts-expect-error secretHeaders on a non-custom endpoint
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, secretHeaders: ['x-api-key'], routes: [R] }] } });
  // @ts-expect-error a custom endpoint whose secret header is authorization
  defineConnectorDecl({ ...CAL, auth: { kind: 'custom', slots: ['key'] }, egress: { http: [{ ...EP, auth: 'custom', secretHeaders: ['authorization'], routes: [R] }] } });
  // @ts-expect-error a host that is both fixed and a setting
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, host: { fixed: 'a.example.com', setting: 'root' }, routes: [R] }] } });
  // @ts-expect-error a pattern host without its suffix
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, host: { labels: 'p[0-9]+' }, routes: [R] }] } });
  // @ts-expect-error an SMTP port other than 465 or 587
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { smtp: { host: { fixed: 'smtp.example.com' }, ports: [25] } } });
  // @ts-expect-error a send recipe on a calendar connector
  defineConnectorDecl({ ...CAL, auth: BASIC, send: 'smtp', egress: {} });
  // @ts-expect-error an unknown send recipe
  defineConnectorDecl({ ...CAL, category: 'mail', auth: BASIC, send: 'sendmail', egress: {} });
  // @ts-expect-error an unknown category
  defineConnectorDecl({ ...CAL, category: 'tasks', auth: BASIC, egress: {} });
  // @ts-expect-error a contract version other than 1
  defineConnectorDecl({ ...CAL, contract: 2, auth: BASIC, egress: {} });
  // @ts-expect-error concurrency above 8
  defineConnectorDecl({ ...CAL, limits: { ...LIMITS, concurrency: 9 }, auth: BASIC, egress: {} });
  // The per-call request ceiling is optional and a number (its 1 to 1 000 bound is the compiler's, limits_invalid).
  defineConnectorDecl({ ...CAL, limits: { ...LIMITS, requestsPerCall: 66 }, auth: BASIC, egress: {} });
  defineConnectorDecl({ ...CAL, limits: { ...LIMITS }, auth: BASIC, egress: {} });
  // @ts-expect-error a request ceiling that is not a number
  defineConnectorDecl({ ...CAL, limits: { ...LIMITS, requestsPerCall: '66' }, auth: BASIC, egress: {} });
  // @ts-expect-error a settings value that is not a schema
  defineConnectorDecl({ ...CAL, settings: {}, auth: BASIC, egress: {} });
}

// ---------------------------------------------------------------------------------------------------------------------
// Handles, inspectors and call records are constructible as plain frozen data and closures

/** A handle set built the way the handles workstream must: frozen closures, no core object reachable. Never called. */
export function handlesShape(imap: ImapHandle, cache: CacheHandle): ConnectorHandles<{ readonly root: string }> {
  const counter = { take: (n: number): boolean => n <= 0, remaining: 0 };
  return Object.freeze({
    account: Object.freeze({ id: 'icloud', address: null, selfAddresses: Object.freeze([]), timeZone: 'UTC' }),
    settings: Object.freeze({ root: 'https://caldav.example.com/' }),
    mode: Object.freeze({ read: true, write: false }),
    http: async (req: HttpRequest): Promise<HttpResponse> => ({ status: 204, headers: {}, body: new Uint8Array(0), finalUrl: `https://caldav.example.com${req.path}` }),
    imap,
    cache,
    log: Object.freeze({ event: (): void => undefined }),
    now: (): number => 0,
    deadlineAt: 0,
    signal: new AbortController().signal,
    budget: Object.freeze({ expansionIterations: counter }),
  });
}

describe('src/gateway/contract.ts', () => {
  it('is types only: no import of any kind, no runtime export, no value declaration', () => {
    expect(importsOf(stripSource(CONTRACT_SRC).noComments)).toEqual([]);
    expect(Object.keys(contract)).toEqual([]);
    expect(stripSource(CONTRACT_SRC).code).not.toMatch(/\bexport\s+(?:default|const|let|var|function|class|enum|namespace|declare)\b/);
    expect(stripSource(CONTRACT_SRC).code).not.toMatch(/\bexport\s*\{|\bexport\s*\*/);
  });

  it('keeps every P4b export (the IMAP session, account descriptor and cache types) and the C§1 primitives', () => {
    const exported = new Set([...stripSource(CONTRACT_SRC).code.matchAll(/\bexport\s+(?:type|interface)\s+([A-Za-z]+)/g)].map((m) => m[1]));
    for (const name of ['Json', 'AccountId', 'Tag', 'OpClass', 'Targeting', 'LocalId', 'RecurrenceId', 'Counter', 'SourceLabel', 'Sourced',
      'AccountDescriptor', 'ImapSessionKind', 'ImapStoreFlag', 'ImapAppendFlag', 'ImapHandle', 'ImapSessionHandle', 'ImapReadSession',
      'ImapWriteSession', 'ImapFolder', 'ImapSelected', 'ImapMailboxStatus', 'ImapSearchCriteria', 'ImapSearchResult', 'ImapSummary',
      'ImapMoveResult', 'ImapAppended', 'CacheHandle']) expect(exported.has(name), name).toBe(true);
    // And the D4c-0 additions.
    for (const name of ['CategoryName', 'AuthKind', 'AuthDecl', 'OAuthScopes', 'SendRecipe', 'HostDecl', 'EndpointAuth', 'EndpointAuthFor',
      'HttpEndpoint', 'EgressDecl', 'LimitsDecl', 'HttpMethod', 'RouteSpec', 'SnapshotSpec', 'ForcedQuery', 'SettingsSchema',
      'ConnectorManifestDecl', 'ConnectorDeclProblems', 'HttpRequest', 'HttpResponse', 'ConnectorLogCode', 'SafeLogFields', 'ConnectorLog',
      'ConnectorHandles', 'InternalReason', 'OutboundDecision', 'ResolvedContainer', 'RecordedSnapshot', 'InspectorSpec', 'InspectedRequest',
      'InspectionContext', 'InspectorVerdict', 'ParticipantSet']) expect(exported.has(name), name).toBe(true);
  });

  it('declarations written with the kit are plain data apart from the settings schema, and survive structured cloning', () => {
    for (const d of [GOOD, GOOD_OAUTH]) {
      const { settings, ...data } = d;
      expect(typeof settings.safeParse).toBe('function');
      expect(structuredClone(data)).toEqual(data);
      expect(JSON.parse(JSON.stringify(data))).toEqual(data);
    }
    const routes: readonly RouteSpec[] = GOOD.egress.http[0].routes;
    expect(routes.map((r) => r.name)).toEqual(['principal', 'events-query', 'event-get', 'event-create', 'event-put', 'event-delete']);
    expect(routes.every((r) => r.path.startsWith('/'))).toBe(true);
    expect(typeof refusedDeclarations).toBe('function');
  });

  it('call records and inspector outputs are plain data that crosses a structured-clone boundary', () => {
    const decision: OutboundDecision = { kind: 'attendee', mode: 'write', allowed: ['a@example.com'], notify: true };
    const participants: ParticipantSet = { organizer: 'a@example.com', attendees: ['b@example.com'], statuses: [{ 'b@example.com': 'NEEDS-ACTION', 'a@example.com': null }] };
    const snap: RecordedSnapshot = {
      route: 'event-get', item: 'e.ics', owner: '/1/calendars/home/', host: 'p01-caldav.example.com', collection: '/1/calendars/home', path: '/1/calendars/home/e.ics', container: { local: '/1/calendars/home/' as LocalId, role: null, entry: { name: 'Home' } },
      status: 200, etag: '"7"', parsed: participants as unknown as Json,
    };
    const res: HttpResponse = { status: 207, headers: { etag: '"7"' }, body: new Uint8Array([60, 63]), finalUrl: 'https://p01-caldav.example.com/1/' };
    for (const v of [decision, participants, snap]) {
      expect(structuredClone(v)).toEqual(v);
      expect(JSON.parse(JSON.stringify(v))).toEqual(v);
    }
    expect(structuredClone(res)).toEqual(res);
    const inspector: InspectorSpec = { id: 'noop', format: 'ics', needsOutbound: true, check: (req, cx) => (cx.outbound === null || req.body === null ? { ok: false, reason: 'unparseable' } : { ok: true }) };
    expect(inspector.check({ route: 'r', method: 'PUT', path: '/a', query: {}, body: null }, { outbound: decision, self: new Set(), snapshot: null, resolved: new Set(), composed: new Set() }))
      .toEqual({ ok: false, reason: 'unparseable' });
    expect(typeof handlesShape).toBe('function');
    expect(typeof imapHandleOver).toBe('function');
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// P4c amendment A6 (W2, SEC-76/SEC-108): the route `conditional` field. 'create' only on an unbound route, 'match' only on
// a snapshot-bound route, never on a snapshot route; optional, so declarations written before it still typecheck.

const COND_PATH = '/c/(?<owner>[^/]+)/(?<item>[^/]+\\.ics)';
const COND_CREATE = { name: 'c', method: 'PUT', path: COND_PATH, class: 'write', headers: ['if-none-match'], conditional: 'create' } as const;
const COND_MATCH = {
  name: 'm', method: 'PUT', path: COND_PATH, class: 'write', headers: ['if-match'], item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true,
  conditional: 'match',
} as const;
const CONDITIONAL_GOOD = defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [COND_CREATE, COND_MATCH] }] } });

export type ConditionalChecks = [
  Expect<Equal<contract.RouteConditional, 'create' | 'match'>>,
  Expect<Equal<NonNullable<contract.UnboundRouteSpec['conditional']>, 'create'>>,
  Expect<Equal<NonNullable<contract.SnapshotBoundRouteSpec['conditional']>, 'match'>>,
  Expect<Extends<contract.SnapshotRouteSpec['conditional'], undefined>>,
  Expect<Equal<ConnectorDeclProblems<typeof CONDITIONAL_GOOD>, never>>,
];

/** Every line under an `@ts-expect-error` must fail to typecheck; this function is never called. */
export function refusedConditionals(): void {
  // @ts-expect-error 'match' on an unbound route
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...COND_CREATE, conditional: 'match' }] }] } });
  // @ts-expect-error 'create' on a snapshot-bound route
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...COND_MATCH, conditional: 'create' }] }] } });
  // @ts-expect-error a conditional on a snapshot route
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...R, item: 'item', owner: 'owner', snapshot: { owner: 'path', etag: 'header' }, conditional: 'match' }] }] } });
  // @ts-expect-error an unknown conditional
  defineConnectorDecl({ ...CAL, auth: BASIC, egress: { http: [{ ...EP, routes: [{ ...COND_CREATE, conditional: 'always' }] }] } });
}

describe('amendment A6: the route conditional field', () => {
  it('is optional and plain data on the declaration', () => {
    const routes: readonly contract.RouteSpec[] = CONDITIONAL_GOOD.egress.http[0].routes;
    expect(routes.map((r) => r.conditional)).toEqual(['create', 'match']);
    expect(GOOD.egress.http[0].routes.every((r: contract.RouteSpec) => r.conditional === undefined)).toBe(true);
    expect(typeof refusedConditionals).toBe('function');
    expect(CONTRACT_SRC).toMatch(/export type RouteConditional = 'create' \| 'match';/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// D4c-mail-1 "realm" (plan §1.4, §2.2, §2.4): the category module, the call context, the full manifest, conformance and
// the capability vocabulary, as types. Restated shapes are tied here to their core definitions (the contract imports
// nothing, so the tie is a test).

type MutualExtends<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

export type RealmTies = [
  // The folder helpers on the read session are exactly the session module's (same parameters, same results).
  Expect<Equal<contract.ImapFolderRole, import('../../../src/core/config').MailboxRole>>,
  Expect<MutualExtends<contract.ImapFolderView, import('../../../src/gateway/sessions/imap').FolderView>>,
  Expect<MutualExtends<ImapReadSession['folders'], import('../../../src/gateway/sessions/imap').ImapSession['folders']>>,
  Expect<MutualExtends<ImapReadSession['resolveFolder'], import('../../../src/gateway/sessions/imap').ImapSession['resolveFolder']>>,
  Expect<MutualExtends<ImapReadSession['roleFolder'], import('../../../src/gateway/sessions/imap').ImapSession['roleFolder']>>,
  Expect<MutualExtends<ImapReadSession['forgetFolders'], import('../../../src/gateway/sessions/imap').ImapSession['forgetFolders']>>,
  // ...and they are read-session members, so a write session has them too and still adds exactly the four writes.
  Expect<Extends<'folders' | 'resolveFolder' | 'roleFolder' | 'forgetFolders', keyof ImapReadSession>>,
  // The policy, quota actions and compose shapes restated from core.
  Expect<MutualExtends<contract.CallPolicy, import('../../../src/core/policy').EffectivePolicy>>,
  Expect<Equal<contract.QuotaActionName, import('../../../src/config/schema').QuotaAction>>,
  Expect<Equal<contract.QuotaActionName, import('../../../src/state/state-keys').StateQuotaAction>>,
  Expect<MutualExtends<contract.ComposeOriginal, import('../../../src/protocols/mime/compose').OriginalMessage>>,
  Expect<MutualExtends<contract.ComposeRequest, Omit<import('../../../src/protocols/mime/compose').ComposeInput, 'mode' | 'from' | 'now' | 'uuid'>>>,
  Expect<Extends<import('../../../src/protocols/mime/compose').ComposeResult, Pick<contract.ComposedMessage, 'bytes' | 'messageIdHeader' | 'envelopeRecipients'>>>,
  // Every zod schema is a DTO schema of its output type.
  Expect<Extends<z.ZodObject<{ a: z.ZodString }>, contract.DtoSchema<{ a: string }>>>,
  Expect<Extends<z.ZodArray<z.ZodNumber>, contract.DtoSchema<readonly number[]>>>,
  // The capability vocabulary per category; the decls' base capabilities are in it.
  Expect<Equal<contract.CapabilityFor<'mail'>, contract.MailCapability>>,
  Expect<Equal<contract.CapabilityFor<'contacts'>, contract.ContactsCapability>>,
  Expect<Extends<'cal.recurrence.subset:rfc5545-basic', contract.CapabilityFor<'calendar'>>>,
  Expect<Extends<(typeof import('../../../src/gateway/registry').CONNECTOR_DECLS)['gmail-mail']['baseCapabilities'][number], contract.MailCapability>>,
  Expect<Extends<(typeof import('../../../src/gateway/registry').CONNECTOR_DECLS)['caldav']['baseCapabilities'][number], contract.CalendarCapability>>,
  Expect<Extends<(typeof import('../../../src/gateway/registry').CONNECTOR_DECLS)['carddav']['baseCapabilities'][number], contract.ContactsCapability>>,
  // A wide declaration still reports no problem; a literal one with a foreign capability does.
  Expect<Equal<ConnectorDeclProblems<ConnectorManifestDecl>, never>>,
  Expect<Equal<ConnectorDeclProblems<{ category: 'contacts'; baseCapabilities: readonly ['contacts.labels.free', 'mail.draft'] }>, 'category contacts: unknown base capability mail.draft'>>,
  Expect<Equal<ConnectorDeclProblems<{ category: 'mail'; baseCapabilities: readonly string[] }>, never>>,
  Expect<Equal<ConnectorDeclProblems<{ category: CategoryName; baseCapabilities: readonly ['x'] }>, never>>,
  // gate_mismatch is a closed internal reason (plan §2.4).
  Expect<Extends<'gate_mismatch', contract.InternalReason>>,
  // The method table: one row per method, optional rows flagged true exactly for optional methods.
  Expect<Equal<keyof contract.ConnectorMethodTable<{ a(): Promise<number>; b?(): Promise<string> }, 'x'>, 'a' | 'b'>>,
  Expect<Equal<contract.ConnectorMethodTable<{ a(): Promise<number>; b?(): Promise<string> }, 'x'>['b']['optional'], true>>,
  Expect<Equal<contract.ConnectorMethodTable<{ a(): Promise<number>; b?(): Promise<string> }, 'x'>['a']['optional'], false>>,
  Expect<Equal<contract.ConnectorMethodResult<(() => Promise<number>) | undefined>, number>>,
  // The module helpers.
  Expect<Equal<contract.ConnectorOfModule<contract.CategoryModule<'mail', { x(): Promise<1> }, contract.MailCapability>>, { x(): Promise<1> }>>,
  Expect<Equal<contract.CapabilityOfModule<contract.CategoryModule<'mail', { x(): Promise<1> }, contract.MailCapability>>, contract.MailCapability>>,
  // A manifest built with the kit is a ConnectorManifest and an AnyConnectorManifest.
  Expect<Extends<contract.ConnectorManifest<'mail', { x(): Promise<1> }>, contract.AnyConnectorManifest>>,
  Expect<Equal<contract.ConnectorManifest<'mail'>['decl']['category'], 'mail'>>,
  Expect<Equal<Awaited<ReturnType<contract.ConnectorManifest<'contacts'>['capabilities']>>, readonly contract.ContactsCapability[]>>,
  // The call context: single-key quota, the send variant, compose, release, live capabilities.
  Expect<Equal<Parameters<contract.CallContext<'c'>['quota']>, [action: contract.QuotaActionName, n: number, detail?: contract.QuotaRefusalDetail]>>,
  Expect<Equal<ReturnType<contract.CallContext<'c'>['quotaAllows']>, Promise<boolean>>>,
  Expect<Equal<ReturnType<contract.CallContext<'c'>['compose']>, contract.ComposedMessage>>,
  Expect<Equal<ReturnType<contract.CallContext<'c'>['liveCapabilities']>, Promise<ReadonlySet<'c'>>>>,
  Expect<Equal<Parameters<contract.CallContext<'c'>['releaseOnce']>, [purpose: 'sent-append', key: string]>>,
  Expect<Equal<contract.OutboundKind, 'email' | 'attendee'>>,
];

/** A call context and a conformance target are constructible as frozen closures over plain data. Never called. */
export function realmShapes(policy: contract.CallPolicy, log: contract.ToolLog): [contract.CallContext<contract.MailCapability>, contract.ConformanceSuite<{ x(): Promise<1> }>] {
  const ctx: contract.CallContext<contract.MailCapability> = Object.freeze({
    tool: 'mail_update',
    account: Object.freeze({ id: 'icloud', label: 'iCloud', tags: Object.freeze([]), address: null, selfAddresses: Object.freeze([]), timeZone: 'UTC' }),
    caps: new Set<contract.MailCapability>(['mail.update.move']),
    policy,
    ids: Object.freeze({ encode: (kind: string, local: LocalId): string => `${kind}.${local}` }),
    deadlineAt: 0,
    signal: new AbortController().signal,
    budget: Object.freeze({ expansionIterations: { take: (): boolean => false, remaining: 0 } }),
    log,
    idempotencyKey: null,
    clientId: (): string => 'x',
    quota: async (): Promise<void> => undefined,
    quotaAllows: async (): Promise<boolean> => true,
    outbound: (): void => undefined,
    compose: (mode: 'send' | 'draft', r: contract.ComposeRequest): contract.ComposedMessage =>
      ({ mode, bytes: new Uint8Array(0), messageIdHeader: '<a@b>', from: 'a@b', envelopeRecipients: r.to }),
    snapshotOf: (): null => null,
    backup: async (): Promise<number> => 0,
    send: async (): Promise<contract.SendOutcome> => ({ confirmed: true }),
    claimOnce: async (): Promise<boolean> => true,
    releaseOnce: async (): Promise<void> => undefined,
    liveCapabilities: async (): Promise<ReadonlySet<contract.MailCapability>> => new Set(),
  });
  const suite: contract.ConformanceSuite<{ x(): Promise<1> }> = {
    category: 'mail',
    fixtures: { containers: [] },
    cases: (t) => [{ name: 'create makes no request', run: async () => { const h = t.handles(); t.connector(h); if (h.calls.length !== 0) throw new Error('request'); } }],
  };
  return [ctx, suite];
}

/** Every line under an `@ts-expect-error` must fail to typecheck; this function is never called. */
export function refusedRealmTypes(ctx: contract.CallContext<contract.MailCapability>): void {
  // @ts-expect-error a quota action the state layer does not know
  void ctx.quota('mail-moves', 1);
  // @ts-expect-error claims exist only for the Sent copy
  void ctx.claimOnce('anything', 'k');
  // @ts-expect-error a capability outside the mail vocabulary in a mail declaration
  defineConnectorDecl({ ...CAL, category: 'mail', baseCapabilities: ['cal.respond'], auth: BASIC, egress: {} });
  // @ts-expect-error a mail capability in a calendar declaration
  defineConnectorDecl({ ...CAL, baseCapabilities: ['mail.draft'], auth: BASIC, egress: {} });
  // @ts-expect-error the read session's role helper takes only the six roles
  const role: Parameters<ImapReadSession['roleFolder']>[0] = 'outbox';
  void role;
}

describe('D4c-mail-1: the realm types', () => {
  it('the contract still exports no runtime value and imports nothing, and names every new type', () => {
    expect(Object.keys(contract)).toEqual([]);
    expect(importsOf(stripSource(CONTRACT_SRC).noComments)).toEqual([]);
    const exported = new Set([...stripSource(CONTRACT_SRC).code.matchAll(/\bexport\s+(?:type|interface)\s+([A-Za-z]+)/g)].map((m) => m[1]));
    for (const name of ['ImapFolderRole', 'ImapFolderView', 'MailCapability', 'CalendarCapability', 'ContactsCapability', 'CapabilityFor', 'DtoSchema',
      'QuotaActionName', 'ConnectorMethodResult', 'ConnectorMethodSpec', 'ConnectorMethodTable', 'Checked', 'ContainerSpec', 'IdKindSpec',
      'QuotaActionSpec', 'OutboundKind', 'BackupStrategy', 'CategoryHooks', 'CategoryModule', 'ConnectorOfModule', 'CapabilityOfModule',
      'AccountSummary', 'CallPolicyCap', 'CallPolicy', 'QuotaCharge', 'QuotaOutcome', 'QuotaRefusalDetail', 'ComposeOriginal', 'ComposeRequest',
      'ComposedMessage', 'SendRequest', 'SendOutcome', 'IdEncoder', 'ToolLog', 'CallContext', 'ConnectorImpl', 'ConnectorManifest',
      'AnyConnectorManifest', 'ConformanceCase', 'RecordedCall', 'ConformanceHandleOptions', 'ConformanceTarget', 'ConformanceSuite']) {
      expect(exported.has(name), name).toBe(true);
    }
    expect(typeof realmShapes).toBe('function');
    expect(typeof refusedRealmTypes).toBe('function');
  });
});
