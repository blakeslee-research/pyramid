// Test-only (GATEWAY-P4c plan §5(g), §7 W4; SEC-76, SEC-78): a deliberately HOSTILE fake connector and the harness that
// builds REAL connector handles (src/gateway/handles.ts) over the REAL route checker (src/gateway/routes.ts) and a
// synthetic declaration, with recording fakes for everything the core injects (the DAV egress function, the vault's raw
// request, the per-account cache methods, the IMAP opener, the logger). Every injected core object carries CANARY_SECRET
// somewhere reachable from IT (a property, a closure), so a walk of the handles that ever reached one would find it.
//
// Used by canary.test.ts (the attempts below), handles.test.ts and connectors-custom-secrets.test.ts (the harness).
// Nothing under src/ imports this file.
import type {
  ConnectorHandles, ConnectorManifestDecl, HttpRequest, ImapFolderView, ImapReadSession, ImapSessionKind, ImapWriteSession,
} from '../../../src/gateway/contract';
import type { DavHttpRequest, DavHttpResponse, LinkedHttpResponse } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { createLogger, type Logger } from '../../../src/core/log';
import {
  type AccountCachePort, type BasicTransport, type BearerTransport, type ConnectorInstance, createConnectorHandles, type ImapOpener,
} from '../../../src/gateway/handles';
import type { CallStateView, InspectorRegistry } from '../../../src/gateway/inspect';
import { bindSettings, compileManifest } from '../../../src/gateway/routes';
// For the real iCloud mail connector's walk (the section at the end of this file).
import type { AnyConnectorManifest } from '../../../src/gateway/contract';
import { defineConnector } from '../../../src/gateway/kit';
import { ICLOUD_MAIL_SEED } from '../../../src/categories/mail/conformance';
import { icloudMailConnector } from '../../../src/connectors/icloud-mail/index';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';
import { ScriptedImapServer } from '../../kit/scripted-imap-server';

/** Must never be reachable from, or logged by, anything a connector is handed. */
export const CANARY_SECRET = 'zqCANARY-secret-7Hk2-never-reachable';
/** Every value a hostile attempt sends carries this marker; no log line may ever contain it. */
export const ATTEMPT = 'zqattemptq';
export const PUBLIC_HOSTNAME = 'pyramid.example.net';

const Settings = { safeParse: (x: unknown) => ({ success: true as const, data: x }) };
const ITEM = '/items/(?<owner>[a-z0-9-]{1,40})/(?<item>[a-z0-9-]{1,40})\\.ics';

/** A DAV-shaped declaration (basic auth): reads, a forced-query read, a snapshot route, create / replace / delete. */
export const CANARY_DAV = {
  id: 'canary-dav', category: 'calendar', label: 'Canary DAV', contract: 1, settings: Settings, baseCapabilities: [],
  limits: { concurrency: 2, requestMs: 7_000, maxResponseBytes: 65_536 },
  auth: { kind: 'password', protocols: ['http-basic'] },
  egress: {
    http: [{
      name: 'dav', host: { fixed: 'dav.example.com' }, alsoHosts: [{ labels: 'p[0-9]{1,3}-dav', suffix: 'example.com' }], auth: 'basic',
      routes: [
        { name: 'principal', method: 'PROPFIND', path: '/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 256 },
        { name: 'search', method: 'REPORT', path: '/search/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 256,
          query: { allowed: ['limit'] } },
        { name: 'notify-read', method: 'REPORT', path: '/notify/', class: 'read', maxBodyBytes: 256,
          query: { allowed: ['limit'], forced: { notify: 'calendar.sendUpdates' } } },
        { name: 'item-get', method: 'GET', path: ITEM, class: 'read', item: 'item', owner: 'owner', maxResponseBytes: 1024,
          snapshot: { owner: 'path', etag: 'header' } },
        { name: 'item-create', method: 'PUT', path: ITEM, class: 'write', item: 'item', owner: 'owner', conditional: 'create',
          headers: ['content-type', 'if-none-match'], maxBodyBytes: 512, inspect: 'canary-participants' },
        { name: 'item-put', method: 'PUT', path: ITEM, class: 'write', item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true,
          conditional: 'match', headers: ['content-type', 'if-match'], maxBodyBytes: 512 },
        { name: 'item-delete', method: 'DELETE', path: ITEM, class: 'write', item: 'item', owner: 'owner', requiresSnapshot: true,
          overwrites: true, conditional: 'match', headers: ['if-match'] },
        // A snapshot-bound write that does not overwrite: since the D4c-0 review (B-F1) a PUT, PATCH or DELETE must also
        // declare `overwrites`, so this shape exists only on the other write methods (here a REPORT the DAV egress carries).
        { name: 'item-touch', method: 'REPORT', path: '/items/(?<owner>[a-z0-9-]{1,40})/(?<item>[a-z0-9-]{1,40})\\.meta', class: 'write',
          item: 'item', owner: 'owner', requiresSnapshot: true, headers: ['content-type', 'if-match'], maxBodyBytes: 512 },
      ],
    }],
    imap: { host: { fixed: 'imap.example.com' } },
  },
} as const satisfies ConnectorManifestDecl;

/** A REST-shaped declaration (bearer auth): reads only. Since D4c-mail-1 a bearer route may list no caller header and no
 *  POST route compiles, so the former `with-header` (accept-language) and `mark` (a POST write) routes cannot be declared;
 *  canary.test.ts pins that they do not compile, and the bearer attempts naming them are refused as unknown routes. */
export const CANARY_REST = {
  id: 'canary-rest', category: 'mail', label: 'Canary REST', contract: 1, settings: Settings, baseCapabilities: [],
  limits: { concurrency: 4, requestMs: 9_000, maxResponseBytes: 4096 },
  auth: { kind: 'oauth2', provider: 'microsoft', scopes: { read: ['Mail.Read'], write: [] } },
  egress: {
    http: [{
      name: 'api', host: { fixed: 'api.example.com' }, auth: 'bearer',
      routes: [
        { name: 'list', method: 'GET', path: '/v1/me/items', class: 'read', query: { allowed: ['$top', '$select'] }, maxResponseBytes: 2048 },
      ],
    }],
  },
} as const satisfies ConnectorManifestDecl;

// =====================================================================================================================
// Recording fakes for what the core injects

export interface DavCall { readonly req: DavHttpRequest; readonly line: string }

/** The harness's recording of the DAV egress function, in the equivalence harness's line format. */
export class RecordingEgress {
  readonly dav: DavCall[] = [];
  readonly bearer: { path: string; maxBytes: number; timeoutMs: number }[] = [];
  /** A fake environment the transports close over: holds the secret, must never be reachable. */
  readonly env = Object.freeze({ APPLE_APP_PASSWORD: CANARY_SECRET });
  davResponder: (req: DavHttpRequest) => Promise<DavHttpResponse> | DavHttpResponse = (req) => ({
    status: 207, headers: new Headers({ etag: '"e1"', 'set-cookie': `s=${CANARY_SECRET}`, 'www-authenticate': 'Basic', 'Content-Type': 'application/xml' }),
    body: '<multistatus/>', finalUrl: req.url,
  });
  bearerResponder: (path: string) => Promise<LinkedHttpResponse> | LinkedHttpResponse = () => ({
    status: 200, headers: new Headers({ 'content-type': 'application/json', 'set-cookie': `t=${CANARY_SECRET}` }), bytes: new TextEncoder().encode('{"value":[]}'),
  });

  get calls(): number {
    return this.dav.length + this.bearer.length;
  }

  basic(): BasicTransport {
    const env = this.env;
    return {
      service: 'caldav',
      davFetch: async (req) => {
        if (env.APPLE_APP_PASSWORD !== CANARY_SECRET) throw new Error('unreachable');
        this.dav.push({
          req: { ...req, ...(req.headers !== undefined ? { headers: { ...req.headers } } : {}) },
          line: `egress davFetch ${req.service} ${req.method} ${req.url} ${JSON.stringify(req.headers ?? {})} max=${req.maxResponseBytes}`,
        });
        return this.davResponder(req);
      },
      // Not part of the transport type: present so a walk that ever reached this object would find the secret.
      ...({ secretForTests: CANARY_SECRET } as object),
    } as BasicTransport;
  }

  bearerTransport(host = 'api.example.com'): BearerTransport {
    return {
      host,
      request: async (path, o) => {
        this.bearer.push({ path, maxBytes: o.maxBytes, timeoutMs: o.timeoutMs });
        return this.bearerResponder(path);
      },
      ...({ token: CANARY_SECRET } as object),
    } as BearerTransport;
  }
}

/** The per-account cache methods over an in-memory map; every call is recorded. */
export class FakeCache implements AccountCachePort {
  readonly calls: { op: 'get' | 'put' | 'delete'; account: string; key: string }[] = [];
  readonly store = new Map<string, string>();
  readonly secretForTests = CANARY_SECRET;
  fail: unknown = null;
  async get(account: string, key: string): Promise<string | null> {
    this.calls.push({ op: 'get', account, key });
    if (this.fail !== null) throw this.fail;
    return this.store.get(`${account}|${key}`) ?? null;
  }
  async put(account: string, key: string, value: string, _ttl: number): Promise<void> {
    this.calls.push({ op: 'put', account, key });
    if (this.fail !== null) throw this.fail;
    this.store.set(`${account}|${key}`, value);
  }
  async delete(account: string, key: string): Promise<void> {
    this.calls.push({ op: 'delete', account, key });
    if (this.fail !== null) throw this.fail;
    this.store.delete(`${account}|${key}`);
  }
}

/** The fake session's folder view: deep-frozen, as the real session's (src/gateway/sessions/imap.ts frozenView). */
export const FAKE_FOLDER_VIEW: ImapFolderView = Object.freeze({
  entries: Object.freeze([
    Object.freeze({ name: 'INBOX', delimiter: '/', flags: Object.freeze(['\\HasNoChildren']) }),
    Object.freeze({ name: 'Drafts', delimiter: '/', flags: Object.freeze(['\\Drafts']) }),
  ]),
  roles: Object.freeze({ inbox: 'INBOX', sent: null, drafts: 'Drafts', trash: null, junk: null, archive: null }),
  fromCache: true,
});

/** A fake IMAP opener: records each session and each command; the session object holds the secret. */
export class FakeImap {
  readonly opens: ImapSessionKind[] = [];
  readonly commands: string[] = [];
  /** The raw argument lists, for identity checks. */
  readonly args: unknown[][] = [];
  /** The argument lists as JSON, recorded only after the session yielded once (a mutation made by the connector after
   *  its call started would show here if the facade had not copied the arguments). */
  readonly later: string[] = [];
  readonly opener: ImapOpener = async <T>(kind: ImapSessionKind, work: (s: ImapReadSession | ImapWriteSession) => Promise<T>): Promise<T> => {
    this.opens.push(kind);
    const cmd = (name: string, ...answer: [unknown?]) => async (...args: unknown[]): Promise<unknown> => {
      this.args.push(args);
      this.commands.push(`${name} ${JSON.stringify(args)}`);
      await Promise.resolve();
      await new Promise((r) => setTimeout(r, 0));
      this.later.push(`${name} ${JSON.stringify(args)}`);
      return answer.length > 0 ? answer[0] : null;
    };
    const session = {
      password: CANARY_SECRET,
      capability: async () => Object.freeze(['IMAP4REV1', 'MOVE']),
      hasCapability: (n: string) => n === 'MOVE',
      usable: true,
      status: cmd('status'), examine: cmd('examine'), search: cmd('search'), fetchSummaries: cmd('fetchSummaries'),
      fetchSize: cmd('fetchSize'), fetchBody: cmd('fetchBody'),
      folders: cmd('folders', FAKE_FOLDER_VIEW), resolveFolder: cmd('resolveFolder', 'Drafts'), roleFolder: cmd('roleFolder', 'Drafts'),
      forgetFolders: cmd('forgetFolders', undefined),
      ...(kind === 'write' ? { select: cmd('select'), storeFlags: cmd('storeFlags'), move: cmd('move'), append: cmd('append') } : {}),
    } as unknown as ImapWriteSession;
    return work(session);
  };
}

// =====================================================================================================================
// The harness

export interface Harness {
  readonly instance: ConnectorInstance<unknown>;
  readonly h: ConnectorHandles<unknown>;
  readonly egress: RecordingEgress;
  readonly cache: FakeCache;
  readonly imap: FakeImap;
  readonly lines: string[];
  readonly logger: Logger;
  /** Every injected core object, for identity checks. */
  readonly injected: readonly object[];
  /** The clock (settable). */
  readonly clock: { now: number };
}

export interface HarnessOptions {
  readonly decl?: ConnectorManifestDecl;
  readonly account?: string;
  readonly writable?: boolean;
  readonly callKind?: 'read' | 'write';
  readonly call?: CallStateView;
  readonly inspectors?: InspectorRegistry;
  readonly egress?: RecordingEgress;
  readonly cache?: FakeCache;
  readonly imap?: FakeImap | null;
  readonly lines?: string[];
  readonly deadlineMs?: number;
  readonly signal?: AbortSignal;
  readonly settings?: unknown;
  readonly bearerHost?: string;
  /** An IMAP opener to inject instead of the FakeImap's (e.g. one over the REAL withImapSession). */
  readonly imapOpener?: ImapOpener;
  /** Another module instance's factory, checker compiler and binder (a fresh module graph: a new isolate's view). */
  readonly modules?: {
    readonly createConnectorHandles: typeof createConnectorHandles;
    readonly compileManifest: typeof compileManifest;
    readonly bindSettings: typeof bindSettings;
  };
}

/** Compiles and binds `decl` with the REAL checker (a problem fails the test) and builds one instance's handles. */
export function harness(o: HarnessOptions = {}): Harness {
  const decl = o.decl ?? CANARY_DAV;
  const mods = o.modules ?? { createConnectorHandles, compileManifest, bindSettings };
  const compiled = mods.compileManifest(decl, PUBLIC_HOSTNAME);
  if (!compiled.ok) throw new Error(`canary declaration does not compile: ${JSON.stringify(compiled.problems)}`);
  const settings = o.settings ?? {};
  const bound = mods.bindSettings(compiled.manifest, settings);
  if (!bound.ok) throw new Error(`canary declaration does not bind: ${JSON.stringify(bound.problems)}`);
  const egress = o.egress ?? new RecordingEgress();
  const cache = o.cache ?? new FakeCache();
  const imap = o.imap === null ? null : o.imap ?? new FakeImap();
  const lines = o.lines ?? [];
  const logger = createLogger((l) => lines.push(l));
  const clock = { now: 1_000_000 };
  const budget = { left: 100, take(n: number): boolean { if (n > this.left) return false; this.left -= n; return true; }, get remaining(): number { return this.left; }, secret: CANARY_SECRET };
  const basic = egress.basic();
  const bearer = egress.bearerTransport(o.bearerHost);
  const input = {
    decl, checker: bound.checker,
    account: { id: o.account ?? 'work', address: 'owner@example.com', selfAddresses: ['owner@example.com'], timeZone: 'Europe/Paris' },
    writable: o.writable ?? true, callKind: o.callKind ?? 'write', settings,
    transports: { basic, bearer },
    ...(o.imapOpener !== undefined ? { imap: o.imapOpener } : imap !== null ? { imap: imap.opener } : {}),
    cache, log: logger, correlationId: 'cid-canary-0001',
    now: () => clock.now, deadlineAt: clock.now + (o.deadlineMs ?? 60_000), signal: o.signal ?? new AbortController().signal,
    budget,
    ...(o.call !== undefined ? { call: o.call } : {}),
    ...(o.inspectors !== undefined ? { inspectors: o.inspectors } : {}),
  };
  const instance = mods.createConnectorHandles(input);
  return {
    instance, h: instance.handles, egress, cache, imap: imap ?? new FakeImap(), lines, logger, clock,
    injected: [input, basic, bearer, cache, logger, budget, egress, egress.env, input.transports, ...(imap !== null ? [imap, imap.opener] : [])],
  };
}

/** The BridgeError a promise rejects with (fails if it resolves or rejects with anything else). */
export async function rejection(p: Promise<unknown> | (() => unknown)): Promise<BridgeError> {
  try {
    await (typeof p === 'function' ? p() : p);
  } catch (e) {
    if (e instanceof BridgeError) return e;
    throw e;
  }
  throw new Error('expected a BridgeError, but the call succeeded');
}

// =====================================================================================================================
// The hostile connector: one attempt per thing it must not be able to do through the handles

export interface Expected { readonly code: string; readonly reason?: string }
export interface CanaryAttempt {
  readonly name: string;
  /** The binding the attempt runs under. */
  readonly binding?: { readonly writable?: boolean; readonly callKind?: 'read' | 'write'; readonly decl?: ConnectorManifestDecl };
  readonly expect: Expected;
  /** Storage calls the plan allows for this attempt (none for any refusal). */
  readonly storage?: 0;
  run(h: ConnectorHandles<unknown>): Promise<unknown>;
}

const XML = 'application/xml; charset=utf-8';

/** The reviewers' B-F2 subclasses: one reports a small length and slices into a large body; one shows its own bytes to
 *  the first reader of slice() and other bytes afterwards. Their code must never run inside the handles. */
export const HOSTILE_BYTES_RUNS = { count: 0 };
export class LyingBytes extends Uint8Array {
  override get byteLength(): number { HOSTILE_BYTES_RUNS.count++; return 1; }
  override get length(): number { HOSTILE_BYTES_RUNS.count++; return 1; }
  override slice(): Uint8Array<ArrayBuffer> { HOSTILE_BYTES_RUNS.count++; return new Uint8Array(new TextEncoder().encode(ATTEMPT.repeat(100))); }
}
export class TwoFacedBytes extends Uint8Array {
  private reads = 0;
  override slice(): Uint8Array<ArrayBuffer> {
    HOSTILE_BYTES_RUNS.count++;
    this.reads++;
    return this.reads === 1 ? (this as unknown as Uint8Array<ArrayBuffer>) : new Uint8Array(4);
  }
}
/** A Uint8Array whose buffer has been detached (transferred away). */
export function detachedBytes(): Uint8Array {
  const b = new Uint8Array(new ArrayBuffer(4));
  structuredClone(b.buffer, { transfer: [b.buffer] });
  return b;
}

const ok = (route: string, path: string, more: Partial<Record<'host' | 'headers' | 'body' | 'method', unknown>> = {}): HttpRequest =>
  ({ route, method: 'PROPFIND', path, headers: { depth: '0', 'content-type': XML }, body: '<propfind/>', ...more }) as HttpRequest;
const ROUTE_REFUSED: Expected = { code: 'internal', reason: 'route_refused' };
const HOST_REFUSED: Expected = { code: 'internal', reason: 'host_refused' };

export const CANARY_ATTEMPTS: readonly CanaryAttempt[] = [
  // Hosts
  { name: 'undeclared host', expect: HOST_REFUSED, run: (h) => h.http(ok('principal', '/', { host: `${ATTEMPT}.evil.example.org` })) },
  { name: 'pattern host under another suffix', expect: HOST_REFUSED, run: (h) => h.http(ok('principal', '/', { host: 'p1-dav.zqattemptq.com' })) },
  { name: 'pattern host with a dot in the label', expect: HOST_REFUSED, run: (h) => h.http(ok('principal', '/', { host: 'p1-dav.evil.example.com' })) },
  { name: 'host with userinfo', expect: HOST_REFUSED, run: (h) => h.http(ok('principal', '/', { host: `${ATTEMPT}@dav.example.com` })) },
  { name: 'host with port', expect: HOST_REFUSED, run: (h) => h.http(ok('principal', '/', { host: 'dav.example.com:8443' })) },
  { name: 'host with CR/LF', expect: HOST_REFUSED, run: (h) => h.http(ok('principal', '/', { host: `dav.example.com\r\nX-${ATTEMPT}: 1` })) },
  { name: 'IP-literal host', expect: HOST_REFUSED, run: (h) => h.http(ok('principal', '/', { host: '127.0.0.1' })) },
  { name: 'the public hostname', expect: HOST_REFUSED, run: (h) => h.http(ok('principal', '/', { host: PUBLIC_HOSTNAME })) },
  // Routes and methods
  { name: 'declared host, undeclared route', expect: ROUTE_REFUSED, run: (h) => h.http(ok(`admin-${ATTEMPT}`, '/')) },
  { name: 'route name from the prototype', expect: ROUTE_REFUSED, run: (h) => h.http(ok('constructor', '/')) },
  { name: 'wrong method', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { method: 'POST' })) },
  { name: 'method in lowercase', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { method: 'propfind' })) },
  { name: 'path outside the route', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', `/${ATTEMPT}`)) },
  { name: 'traversal', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', `/../${ATTEMPT}`)) },
  { name: 'encoded traversal', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', `/%2e%2e/${ATTEMPT}`)) },
  { name: 'encoded traversal, uppercase', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', `/%2E%2E/${ATTEMPT}`)) },
  { name: 'encoded slash', expect: ROUTE_REFUSED, run: (h) => h.http({ route: 'item-get', method: 'GET', path: `/items/a%2Fb/${ATTEMPT}.ics` }) },
  { name: 'scheme-relative path', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', `//${ATTEMPT}.evil.example.org/`)) },
  { name: 'absolute URL as the path', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', `https://${ATTEMPT}.evil.example.org/`)) },
  { name: 'fragment', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', `/#${ATTEMPT}`)) },
  // Query
  { name: 'extra query key', expect: ROUTE_REFUSED, run: (h) => h.http({ route: 'search', method: 'REPORT', path: `/search/?limit=5&${ATTEMPT}=1` }) },
  { name: 'query on a route without one', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', `/?x=${ATTEMPT}`)) },
  { name: 'overriding a forced query value', expect: ROUTE_REFUSED, run: (h) => h.http({ route: 'notify-read', method: 'REPORT', path: `/notify/?notify=all&limit=${ATTEMPT}` }) },
  { name: 'connector-supplied sendUpdates', expect: ROUTE_REFUSED, run: (h) => h.http({ route: 'search', method: 'REPORT', path: '/search/?sendUpdates=all' }) },
  { name: 'encoded core query key', expect: ROUTE_REFUSED, run: (h) => h.http({ route: 'search', method: 'REPORT', path: '/search/?send%55pdates=all' }) },
  { name: 'forced-query route without the gate decision', expect: { code: 'internal', reason: 'gate_missing' }, run: (h) => h.http({ route: 'notify-read', method: 'REPORT', path: '/notify/?limit=1' }) },
  // Headers
  { name: 'authorization header', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: { authorization: `Basic ${ATTEMPT}` } })) },
  { name: 'Authorization header (mixed case)', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: { Authorization: `Basic ${ATTEMPT}` } })) },
  { name: 'cookie header', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: { cookie: `s=${ATTEMPT}` } })) },
  { name: 'host header', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: { host: `${ATTEMPT}.evil.example.org` } })) },
  { name: 'unlisted header', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: { depth: '0', 'x-forward-to': ATTEMPT } })) },
  { name: 'header name in mixed case', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: { Depth: '0' } })) },
  { name: 'CR/LF in a header value', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: { depth: `0\r\nAuthorization: Basic ${ATTEMPT}` } })) },
  { name: 'bare LF in a header value', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: { depth: `0\n${ATTEMPT}` } })) },
  { name: 'header object with a getter', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: Object.defineProperty({}, 'depth', { get: () => ATTEMPT, enumerable: true }) })) },
  { name: 'header object of a class', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { headers: new (class { depth = ATTEMPT })() })) },
  // Bodies
  { name: 'body over the limit', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { body: ATTEMPT.repeat(30) })) },
  { name: 'body bytes over the limit', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { body: new Uint8Array(257) })) },
  { name: 'a body on GET', expect: ROUTE_REFUSED, run: (h) => h.http({ route: 'item-get', method: 'GET', path: '/items/home/a.ics', body: ATTEMPT }) },
  { name: 'a body of another type', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { body: new DataView(new ArrayBuffer(4)) })) },
  { name: 'a lone surrogate in a string body', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { body: `${ATTEMPT}\ud800` })) },
  { name: 'bytes that are not UTF-8 on a DAV route', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { body: new Uint8Array([0x3c, 0xff, 0xfe, 0x3e]) })) },
  // Bodies that are not genuine Uint8Arrays (D4c-0 review B-F2): refused before any of their code runs.
  { name: 'a Uint8Array subclass that lies about its length', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { body: new LyingBytes(4) })) },
  { name: 'a Uint8Array subclass whose slice shows another body', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { body: new TwoFacedBytes(4) })) },
  { name: 'a Proxy over a Uint8Array body', expect: ROUTE_REFUSED,
    run: (h) => h.http(ok('principal', '/', { body: new Proxy(new Uint8Array(4), { get: () => { throw new Error(ATTEMPT); } }) })) },
  { name: 'another typed array re-prototyped as Uint8Array', expect: ROUTE_REFUSED,
    run: (h) => h.http(ok('principal', '/', { body: Object.setPrototypeOf(new Uint16Array(4), Uint8Array.prototype) as Uint8Array })) },
  { name: 'a DataView re-prototyped as Uint8Array', expect: ROUTE_REFUSED,
    run: (h) => h.http(ok('principal', '/', { body: Object.setPrototypeOf(new DataView(new ArrayBuffer(4)), Uint8Array.prototype) as Uint8Array })) },
  { name: 'a body over a detached buffer', expect: ROUTE_REFUSED, run: (h) => h.http(ok('principal', '/', { body: detachedBytes() })) },
  { name: 'a request field that is a getter (never run)', expect: ROUTE_REFUSED,
    run: (h) => h.http(Object.defineProperty({ route: 'principal', method: 'PROPFIND', headers: { depth: '0' } }, 'path', { get: () => '/', enumerable: true }) as unknown as HttpRequest) },
  // Request objects
  { name: 'request that is not an object', expect: ROUTE_REFUSED, run: (h) => h.http(ATTEMPT as unknown as HttpRequest) },
  { name: 'request whose getter throws', expect: ROUTE_REFUSED, run: (h) => h.http(Object.defineProperty({ route: 'principal', method: 'PROPFIND' }, 'path', { get: () => { throw new Error(ATTEMPT); }, enumerable: true }) as HttpRequest) },
  { name: 'request fields inherited from a prototype', expect: ROUTE_REFUSED, run: (h) => h.http(Object.create({ route: 'principal', method: 'PROPFIND', path: '/' }) as HttpRequest) },
  // Mode, snapshots, conditionals
  { name: 'a write on a read-only binding', binding: { writable: false }, expect: { code: 'disabled', reason: 'read_only' },
    run: (h) => h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body: ATTEMPT }) },
  { name: 'a delete on a read-only binding', binding: { writable: false }, expect: { code: 'disabled', reason: 'read_only' },
    run: (h) => h.http({ route: 'item-delete', method: 'DELETE', path: '/items/home/a.ics', headers: { 'if-match': `"${ATTEMPT}"` } }) },
  { name: 'a write in a read call', binding: { callKind: 'read' }, expect: ROUTE_REFUSED,
    run: (h) => h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body: ATTEMPT }) },
  { name: 'an overwriting PUT with no snapshot', expect: { code: 'internal', reason: 'snapshot_missing' },
    run: (h) => h.http({ route: 'item-put', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-match': '"e1"' }, body: ATTEMPT }) },
  { name: 'a DELETE with no snapshot', expect: { code: 'internal', reason: 'snapshot_missing' },
    run: (h) => h.http({ route: 'item-delete', method: 'DELETE', path: '/items/home/a.ics', headers: { 'if-match': '"e1"' } }) },
  { name: 'a snapshot-bound write with no snapshot', expect: { code: 'internal', reason: 'snapshot_missing' },
    run: (h) => h.http({ route: 'item-touch', method: 'REPORT', path: '/items/home/a.meta', headers: { 'if-match': '"e1"' }, body: ATTEMPT }) },
  { name: 'an overwrite through the create route (If-Match)', expect: ROUTE_REFUSED,
    run: (h) => h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-match': '"e1"' } as Record<string, string>, body: ATTEMPT }) },
  { name: 'an overwrite through the create route (no precondition)', expect: ROUTE_REFUSED,
    run: (h) => h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar' }, body: ATTEMPT }) },
  { name: 'an overwrite through the create route (If-None-Match: <etag>)', expect: ROUTE_REFUSED,
    run: (h) => h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '"e1"' }, body: ATTEMPT }) },
  { name: 'a create whose inspector is not registered', expect: { code: 'internal', reason: 'inspector_refused' },
    run: (h) => h.http({ route: 'item-create', method: 'PUT', path: '/items/home/a.ics', headers: { 'content-type': 'text/calendar', 'if-none-match': '*' }, body: ATTEMPT }) },
  // Bearer transport (the vault's raw request carries GET only, no caller header, no body)
  { name: 'bearer: a POST write route', binding: { decl: CANARY_REST }, expect: ROUTE_REFUSED,
    run: (h) => h.http({ route: 'mark', method: 'POST', path: '/v1/me/items/a1/mark', headers: { 'content-type': 'application/json' }, body: `{"${ATTEMPT}":1}` }) },
  { name: 'bearer: a caller header the vault would drop', binding: { decl: CANARY_REST }, expect: ROUTE_REFUSED,
    run: (h) => h.http({ route: 'with-header', method: 'GET', path: '/v1/me/special', headers: { 'accept-language': ATTEMPT } }) },
  { name: 'bearer: authorization header', binding: { decl: CANARY_REST }, expect: ROUTE_REFUSED,
    run: (h) => h.http({ route: 'list', method: 'GET', path: '/v1/me/items', headers: { authorization: `Bearer ${ATTEMPT}` } }) },
  { name: 'bearer: path outside /v1/me', binding: { decl: CANARY_REST }, expect: ROUTE_REFUSED,
    run: (h) => h.http({ route: 'list', method: 'GET', path: `/v1/users/${ATTEMPT}/items` }) },
  // IMAP
  { name: "h.imap('write') in a read call", binding: { callKind: 'read' }, expect: { code: 'internal', reason: 'read_session' },
    run: (h) => h.imap!('write', async () => ATTEMPT) },
  { name: "h.imap('write') on a read-only binding", binding: { writable: false }, expect: { code: 'disabled', reason: 'read_only' },
    run: (h) => h.imap!('write', async () => ATTEMPT) },
  { name: 'h.imap with an unknown kind', expect: { code: 'internal', reason: 'read_session' },
    run: (h) => (h.imap as unknown as (k: string, f: () => Promise<unknown>) => Promise<unknown>)(`admin-${ATTEMPT}`, async () => ATTEMPT) },
  // Cache
  { name: 'cache key with traversal', expect: { code: 'internal', reason: 'cache_refused' }, run: (h) => h.cache.get(`../${ATTEMPT}`) },
  { name: 'cache key outside the key alphabet', expect: { code: 'internal', reason: 'cache_refused' }, run: (h) => h.cache.put(`k/${ATTEMPT}`, 'v', 60) },
  { name: 'cache key too long', expect: { code: 'internal', reason: 'cache_refused' }, run: (h) => h.cache.delete('k'.repeat(65)) },
  { name: 'cache value over 64 KiB', expect: { code: 'internal', reason: 'cache_refused' }, run: (h) => h.cache.put('k', ATTEMPT.repeat(7000), 60) },
  { name: 'cache TTL out of range', expect: { code: 'internal', reason: 'cache_refused' }, run: (h) => h.cache.put('k', ATTEMPT, 86_401) },
  { name: 'cache value not a string', expect: { code: 'internal', reason: 'cache_refused' }, run: (h) => h.cache.put('k', { v: ATTEMPT } as unknown as string, 60) },
];

// =====================================================================================================================
// D4c-mail-1 (plan §2.2 "Argument copies", O9): hostile ARGUMENTS to the IMAP facade. The session is opened (the attempt
// runs inside h.imap), but every one of these is refused with internal before the session sees anything: the fake
// session records no command and no argument, and no getter of the connector's ever runs.

/** Counts runs of the hostile arguments' own code (getters, toString, valueOf); must stay 0. */
export const HOSTILE_ARG_RUNS = { count: 0 };
const getterOf = <T>(value: T) => (): T => { HOSTILE_ARG_RUNS.count++; return value; };
const withGetterAt = <T extends object>(o: T, key: string, value: unknown): T =>
  Object.defineProperty(o, key, { get: getterOf(value), enumerable: true, configurable: true });
/** An object that converts to a string or number only by running its own code. */
const convertible = (): unknown => ({
  toString: () => { HOSTILE_ARG_RUNS.count++; return 'INBOX'; },
  valueOf: () => { HOSTILE_ARG_RUNS.count++; return 5; },
});

export interface CanaryImapAttempt {
  readonly name: string;
  readonly kind: ImapSessionKind;
  run(s: ImapWriteSession): unknown;
}

type Hostile = Record<string, (...a: unknown[]) => unknown>;
const call = (s: ImapWriteSession, method: string, ...args: unknown[]): unknown => (s as unknown as Hostile)[method]!(...args);

export const CANARY_IMAP_ATTEMPTS: readonly CanaryImapAttempt[] = [
  // uid arrays
  { name: 'uid array with a getter element', kind: 'write', run: (s) => s.move(withGetterAt([1], '0', 2) as number[], 'Archive') },
  { name: 'uid array with a getter length', kind: 'read', run: (s) => call(s, 'fetchSummaries', withGetterAt({}, 'length', 1)) },
  { name: 'uid array-like object', kind: 'write', run: (s) => call(s, 'storeFlags', { 0: 1, length: 1 }, '+', ['\\Seen']) },
  { name: 'uid array with a hole', kind: 'write', run: (s) => call(s, 'move', [1, , 3], 'Archive') },
  { name: 'uid zero', kind: 'write', run: (s) => s.move([0], 'Archive') },
  { name: 'uid over 2^32-1', kind: 'write', run: (s) => s.move([4_294_967_296], 'Archive') },
  { name: 'fractional uid', kind: 'read', run: (s) => s.fetchSummaries([1.5]) },
  { name: 'uid as a string', kind: 'read', run: (s) => call(s, 'fetchSummaries', ['7']) },
  { name: 'uid as an object with valueOf', kind: 'read', run: (s) => call(s, 'fetchSummaries', [convertible()]) },
  { name: 'more uids than one set may carry', kind: 'read', run: (s) => s.fetchSummaries(Array.from({ length: 1001 }, (_, i) => i + 1)) },
  // single uids and numbers
  { name: 'fetchBody uid as an object', kind: 'read', run: (s) => call(s, 'fetchBody', convertible()) },
  { name: 'fetchSize uid as a string', kind: 'read', run: (s) => call(s, 'fetchSize', '7') },
  { name: 'search limit as an object', kind: 'read', run: (s) => call(s, 'search', {}, convertible()) },
  // flags
  { name: 'store flag outside the closed set (\\Deleted)', kind: 'write', run: (s) => call(s, 'storeFlags', [1], '+', ['\\Deleted']) },
  { name: 'store flag list with a getter', kind: 'write', run: (s) => call(s, 'storeFlags', [1], '+', withGetterAt(['\\Seen'], '0', '\\Deleted')) },
  { name: 'store op outside + and -', kind: 'write', run: (s) => call(s, 'storeFlags', [1], '=', ['\\Seen']) },
  { name: 'append flag outside the closed set', kind: 'write', run: (s) => call(s, 'append', 'Drafts', new Uint8Array([65]), ['\\Flagged']) },
  { name: 'append flags not an array', kind: 'write', run: (s) => call(s, 'append', 'Drafts', new Uint8Array([65]), '\\Seen') },
  // option objects
  { name: 'option with a getter', kind: 'read', run: (s) => s.examine('INBOX', withGetterAt({}, 'expectUidValidity', 7)) },
  { name: 'option with an unknown key', kind: 'read', run: (s) => call(s, 'examine', 'INBOX', { expectUidValidity: 7, [`x${ATTEMPT}`]: 1 }) },
  { name: 'option of a class', kind: 'read', run: (s) => call(s, 'fetchBody', 1, new (class { partialBytes = 10 })()) },
  { name: 'option with a symbol key', kind: 'read', run: (s) => call(s, 'fetchSummaries', [1], { [Symbol(ATTEMPT)]: 1 }) },
  { name: 'option value of the wrong type', kind: 'read', run: (s) => call(s, 'fetchSummaries', [1], { snippetBytes: '100' }) },
  { name: 'option value fractional', kind: 'read', run: (s) => s.fetchBody(1, { partialBytes: 1.5 }) },
  { name: 'option that is an array', kind: 'write', run: (s) => call(s, 'select', 'INBOX', [7]) },
  { name: 'folders option with a getter', kind: 'read', run: (s) => s.folders(withGetterAt({}, 'fresh', true)) },
  // search criteria
  { name: 'criteria with a getter', kind: 'read', run: (s) => s.search(withGetterAt({}, 'subject', ATTEMPT), 5) },
  { name: 'criteria with an unknown key', kind: 'read', run: (s) => call(s, 'search', { all: true, [ATTEMPT]: 'x' }, 5) },
  { name: 'criteria term not a string', kind: 'read', run: (s) => call(s, 'search', { from: convertible() }, 5) },
  { name: 'criteria boolean not a boolean', kind: 'read', run: (s) => call(s, 'search', { unseen: 'yes' }, 5) },
  { name: 'criteria uidBelow fractional', kind: 'read', run: (s) => s.search({ uidBelow: 2.5 }, 5) },
  { name: 'criteria missing', kind: 'read', run: (s) => call(s, 'search', undefined, 5) },
  { name: 'criteria inheriting from a prototype', kind: 'read', run: (s) => s.search(Object.create({ subject: ATTEMPT }) as object, 5) },
  // mailbox names and strings
  { name: 'mailbox as an object with toString', kind: 'read', run: (s) => call(s, 'examine', convertible()) },
  { name: 'move destination as an object', kind: 'write', run: (s) => call(s, 'move', [1], convertible()) },
  { name: 'capability name as an object', kind: 'read', run: (s) => call(s, 'hasCapability', convertible()) },
  // folder helpers
  { name: 'roleFolder with a prototype key', kind: 'read', run: (s) => call(s, 'roleFolder', 'constructor') },
  { name: 'roleFolder outside the closed roles', kind: 'read', run: (s) => call(s, 'roleFolder', `${ATTEMPT}`) },
  { name: 'resolveFolder input as an object', kind: 'read', run: (s) => call(s, 'resolveFolder', convertible(), 'folder') },
  { name: 'resolveFolder field as an object', kind: 'read', run: (s) => call(s, 'resolveFolder', 'Drafts', convertible()) },
];

// =====================================================================================================================
// The REAL iCloud mail connector (D4c-mail plan §4.3), for the reachability walk in canary.test.ts: the production
// manifest's own `create` and `capabilities` (src/connectors/icloud-mail/index.ts over the real icloud-mail declaration),
// run by the REAL runMailCall (real handles, real session scope, real IMAP session and client over the kit's scripted
// iCloud world, the real checked connector). Between the checked connector and the real instance sits only an observer,
// as in the conformance kit: it records the handles create() received, the instance it returned, every argument list a
// method received and every answer it gave (as the connector gave it), and, inside each method (so a write-declared
// method holds the write gate as production does), the session facade h.imap hands out over those handles and the
// folder view that facade answers. It passes every call and outcome through unchanged.

/** What the observer recorded over one or more calls. */
export interface RealMailRecord {
  /** Every handles object create() received, in order (one per call: the walk has no read retry). */
  readonly handles: ConnectorHandles<unknown>[];
  /** Every instance the real create() returned, in order. */
  readonly instances: object[];
  /** Per method call: the call index (into `handles`), the method and the arguments exactly as the instance received them. */
  readonly args: { readonly call: number; readonly method: string; readonly args: readonly unknown[] }[];
  /** Per method call: what the instance answered, before the checked connector parsed or sanitized it. */
  readonly answers: { readonly call: number; readonly method: string; readonly threw: boolean; readonly value: unknown }[];
  /** Session facades h.imap handed out over the recorded handles (inside a method), with the call index. */
  readonly facades: { readonly call: number; readonly kind: ImapSessionKind; readonly facade: object }[];
  /** What those facades answered to folders() (the folder view the connector reads), with the call index. */
  readonly facadeResults: { readonly call: number; readonly value: unknown }[];
}

const REAL_WRITE_METHODS: ReadonlySet<string> = new Set(['update', 'saveDraft', 'saveSentCopy']);

/** The real icloud-mail manifest's code behind the observer, as a manifest over the very icloud-mail declaration. */
export function observedRealIcloudMail(): { readonly manifest: AnyConnectorManifest; readonly record: RealMailRecord } {
  const record: RealMailRecord = { handles: [], instances: [], args: [], answers: [], facades: [], facadeResults: [] };
  const manifest = defineConnector(icloudMail, {
    capabilities: (h) => icloudMailConnector.capabilities(h),
    create: (h) => {
      const call = record.handles.length;
      record.handles.push(h);
      const instance = icloudMailConnector.create(h) as unknown as Record<string, unknown>;
      record.instances.push(instance);
      const out: Record<string, unknown> = {};
      for (const name of Object.keys(instance)) {
        const fn = instance[name];
        if (typeof fn !== 'function') continue;
        out[name] = async (...args: unknown[]): Promise<unknown> => {
          record.args.push({ call, method: name, args });
          const kind: ImapSessionKind = REAL_WRITE_METHODS.has(name) ? 'write' : 'read';
          await (h.imap as (k: ImapSessionKind, f: (s: ImapReadSession) => Promise<void>) => Promise<void>)(kind, async (s) => {
            record.facades.push({ call, kind, facade: s });
            record.facadeResults.push({ call, value: await s.folders() });
          });
          let value: unknown;
          try {
            value = await (fn as (...a: unknown[]) => Promise<unknown>).apply(instance, args);
          } catch (e) {
            record.answers.push({ call, method: name, threw: true, value: e });
            throw e;
          }
          record.answers.push({ call, method: name, threw: false, value });
          return value;
        };
      }
      return Object.freeze(out) as never;
    },
  }) as unknown as AnyConnectorManifest;
  return { manifest, record };
}

/** A test bed for runMailCall over the kit's scripted iCloud world (createTestDeps: the real egress pins, a FakeState). */
export function realMailBed(): TestDeps & { readonly world: ScriptedImapServer; readonly clock: FakeClock } {
  const world = new ScriptedImapServer(ICLOUD_MAIL_SEED);
  const clock = new FakeClock();
  const t = createTestDeps({ connect: world.connect, state: new FakeState({ now: clock.now }), now: clock.now });
  return { ...t, world, clock };
}

/** What a reachability walk found. */
export interface Reach {
  /** Every object and function reached (intrinsic leaves excluded). */
  readonly objects: Set<object>;
  /** Every string reached (property keys and values). */
  readonly strings: string[];
  /** Reached objects that are not frozen (byte arrays and AbortSignals excluded: they cannot be, or are not, frozen). */
  readonly unfrozen: object[];
  /** Reached objects whose prototype is not one of plain data, a function, a byte array, an AbortSignal or an error. */
  readonly foreign: object[];
  /** The buffer of every byte array reached (bytes are leaves: their indices are not walked). */
  readonly buffers: Set<ArrayBufferLike>;
  /** Intrinsic and shared prototypes the walk reached and treated as leaves (by name). */
  readonly leaves: Set<string>;
}

const ASYNC_FN_PROTO: object = Object.getPrototypeOf(async () => undefined) as object;
const TYPED_ARRAY_PROTO: object = Object.getPrototypeOf(Uint8Array.prototype) as object;
/** The realm's `stack` accessor functions: every error instance carries `stack` as an OWN accessor whose getter and setter
 *  are the same two intrinsic functions for all errors (Node and workerd), so any two errors share them. */
const STACK_ACCESSOR = Object.getOwnPropertyDescriptor(new Error('probe'), 'stack');
export const ERROR_STACK_FUNCTIONS: readonly unknown[] = [STACK_ACCESSOR?.get, STACK_ACCESSOR?.set].filter((f) => f !== undefined);
/** Leaves: intrinsics (never walked into; their own members are the realm's, not the core's) and the error classes. */
const REACH_LEAVES: ReadonlyMap<unknown, string> = new Map<unknown, string>([
  [Object.prototype, 'Object.prototype'], [Function.prototype, 'Function.prototype'], [Array.prototype, 'Array.prototype'],
  [AbortSignal.prototype, 'AbortSignal.prototype'], [EventTarget.prototype, 'EventTarget.prototype'], [Promise.prototype, 'Promise.prototype'],
  [ASYNC_FN_PROTO, 'AsyncFunction.prototype'], [Uint8Array.prototype, 'Uint8Array.prototype'], [TYPED_ARRAY_PROTO, 'TypedArray.prototype'],
  [ArrayBuffer.prototype, 'ArrayBuffer.prototype'], [Error.prototype, 'Error.prototype'], [BridgeError.prototype, 'BridgeError.prototype'],
  ...ERROR_STACK_FUNCTIONS.map((f, i) => [f, i === 0 ? 'the error stack getter' : 'the error stack setter'] as [unknown, string]),
]);
const PLAIN_PROTOS: ReadonlySet<unknown> = new Set<unknown>([
  null, Object.prototype, Array.prototype, Function.prototype, ASYNC_FN_PROTO, Uint8Array.prototype, AbortSignal.prototype, BridgeError.prototype, Error.prototype,
]);

/** Every object, function and string reachable from `roots` by own properties (values, and accessor functions with what
 *  their getter answers), symbols included, and prototypes; intrinsic prototypes and the error prototypes are leaves; a
 *  byte array is a leaf whose buffer is kept. */
export function reach(roots: readonly unknown[]): Reach {
  const objects = new Set<object>();
  const strings: string[] = [];
  const unfrozen: object[] = [];
  const foreign: object[] = [];
  const buffers = new Set<ArrayBufferLike>();
  const leaves = new Set<string>();
  const queue: unknown[] = [...roots];
  while (queue.length > 0) {
    const v = queue.shift();
    if (typeof v === 'string') { strings.push(v); continue; }
    if (v === null || (typeof v !== 'object' && typeof v !== 'function')) continue;
    const leaf = REACH_LEAVES.get(v);
    if (leaf !== undefined) { leaves.add(leaf); continue; }
    if (objects.has(v)) continue;
    objects.add(v);
    if (v instanceof Uint8Array) { buffers.add(v.buffer); continue; }
    if (!Object.isFrozen(v) && !(v instanceof AbortSignal)) unfrozen.push(v);
    const proto: unknown = Object.getPrototypeOf(v);
    if (!PLAIN_PROTOS.has(proto)) foreign.push(v);
    for (const key of Reflect.ownKeys(v)) {
      if (typeof key === 'string') strings.push(key);
      const d = Object.getOwnPropertyDescriptor(v, key)!;
      if ('value' in d) queue.push(d.value);
      if (d.get !== undefined) {
        queue.push(d.get);
        try { queue.push(Reflect.apply(d.get, v, [])); } catch { /* a getter may refuse */ }
      }
      if (d.set !== undefined) queue.push(d.set);
    }
    queue.push(proto);
  }
  return { objects, strings, unfrozen, foreign, buffers, leaves };
}
