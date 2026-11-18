// Test kit (D4c-mail-3 "linked mail, enforcing"): REAL connector handles for one bearer-authenticated (OAuth) connector
// instance, over a scripted transport that stands where the token vault's raw `request` (LinkedApi.request) stands in
// production. Test code. The checker, connector, call-path and conformance work of this step build on it.
//
//   const f = fakeBearer(graphMail, [bearerResponse(200, { value: [] })]);
//   const res = await f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$top=100' });
//   expect(res.status).toBe(200);
//   expect(f.calls).toEqual([{ path: '/v1.0/me/mailFolders?$top=100', maxBytes: 2_097_152, timeoutMs: 20_000 }]);
//   // A request no declared route accepts never reaches the script:
//   await expect(f.handles.http({ route: 'folders', method: 'GET', path: '/v1.0/me/contacts' }))
//     .rejects.toMatchObject({ code: 'internal', detail: { reason: 'route_refused' } });
//   f.end();                                   // the call ends: every handle refuses from now on
//   f.lines;                                   // every log line (the handles' refusal lines included)
//
// What is real: createConnectorHandles (src/gateway/handles.ts), the route checker compiled from the declaration with
// compileManifest(decl, KIT_PUBLIC_HOSTNAME) and bound with bindSettings(…, {}) (src/gateway/routes.ts; a problem fails
// loudly), the logger (src/core/log.ts createLogger, its lines captured in `lines`). What is fake: the bearer transport
// `{ host, request }` (host: the declaration's fixed host of its bearer endpoint unless `host` is given; request: the
// caller's script), the clock (test/kit/fake-clock.ts; the handles' deadline is `clock.now() + deadlineMs`), the
// per-account cache port (an in-memory map: the linked connectors never call h.cache) and the expansion budget.
//
// The script answers `request(path, { maxBytes, timeoutMs })` exactly as the vault's raw request does: it RETURNS the
// final response whatever its status (LinkedHttpResponse: status, a Headers object, the body bytes) and THROWS only for
// what the vault and the egress throw (a BridgeError such as disabled{relink_required} or upstream_unavailable{timeout};
// the handle turns any other thrown value into upstream_unavailable{network}). Either one function (called for every
// request), or a queue consumed in order whose entries are a response, a value to throw, or a function for that one
// request. A request after the queue is empty throws `FakeBearerExhausted` (the handle reports it as a network error;
// `exhausted` counts them so a test can assert there was none). Every request that reached the script is recorded in
// `calls`, in order, as `{ path, maxBytes, timeoutMs }`, BEFORE the script runs.
//
// `recordError` (optional) is forwarded unchanged as the handle input's `recordError` property (the handles' error hook
// of amendment A-M16). The option is typed from the handle input, `ConnectorInstanceInput<unknown>['recordError']`, so a
// test passing anything else is a type error.
//
// S2 (bearer writes): a write route reaches the script as `request(path, { maxBytes, timeoutMs, method, body, bodyType })`
// (handles.ts BearerRequestOptions); its call record then also carries `method`, `body` (a private copy of the bytes the
// handle sent; zero-length for an 'empty' route) and `bodyType`, while a GET's record stays exactly `{ path, maxBytes,
// timeoutMs }`. A write route exists only in a write call of a writable binding, so a write test passes
// `{ callKind: 'write', writable: true }`; `call` (optional) is the call state handed to the handles (draft and thread
// inspectors read its composedDrafts and threadRefs; default NO_CALL_STATE, under which every draft route is refused).
// `bodyText(call)` decodes a recorded body as UTF-8 for assertions.
import type { LinkedHttpResponse } from '../../src/core/egress';
import { createLogger, type Logger } from '../../src/core/log';
import type { AccountDescriptor, ConnectorHandles, ConnectorManifestDecl, Counter, Json, RouteBodyType } from '../../src/gateway/contract';
import {
  type AccountCachePort, type BearerRequestOptions as HandleBearerOptions, type BearerTransport, type ConnectorInstance, type ConnectorInstanceInput,
  createConnectorHandles,
} from '../../src/gateway/handles';
import type { CallStateView } from '../../src/gateway/inspect';
import { bindSettings, compileManifest } from '../../src/gateway/routes';
import { FakeClock } from './fake-clock';
import { KIT_CORRELATION_ID, KIT_DEADLINE_MS, KIT_PUBLIC_HOSTNAME } from './fake-handles';

/** The options the vault's raw request receives from the handle (a GET: maxBytes and timeoutMs only). */
export type BearerRequestOptions = HandleBearerOptions;
/** One answer of the script for one request. */
export type BearerAnswer = (path: string, o: BearerRequestOptions) => LinkedHttpResponse | Promise<LinkedHttpResponse>;
/** A queue entry: a response, a function for that one request, or anything else, which is THROWN. */
export type BearerQueueEntry = LinkedHttpResponse | BearerAnswer | Error;
export type BearerScript = BearerAnswer | readonly BearerQueueEntry[];
/** One request that reached the transport (a write also records its method, body copy and body kind). */
export interface BearerCall {
  readonly path: string; readonly maxBytes: number; readonly timeoutMs: number;
  readonly method?: 'POST' | 'PATCH'; readonly body?: Uint8Array; readonly bodyType?: RouteBodyType;
}

/** A recorded write body as UTF-8 text ('' when the call carried none). */
export function bodyText(c: BearerCall): string {
  return c.body === undefined ? '' : new TextDecoder().decode(c.body);
}

/** Thrown by the transport for a request after the queue is empty. */
export class FakeBearerExhausted extends Error {
  constructor() {
    super('fakeBearer: the script has no answer left');
  }
}

/** The account the handles serve when the options name none. */
export const BEARER_ACCOUNT: AccountDescriptor = Object.freeze({
  id: 'm365', address: 'owner@work.example', selfAddresses: Object.freeze([]) as readonly string[], timeZone: 'Europe/Paris',
});

export interface FakeBearerOptions {
  /** The host the transport pins (default: the fixed host of the declaration's bearer endpoint). */
  readonly host?: string;
  /** The tool call's op class (default 'read', as every linked call). */
  readonly callKind?: 'read' | 'write';
  /** The binding is writable under policy (default false, as every linked binding). */
  readonly writable?: boolean;
  /** Default BEARER_ACCOUNT (id `m365`; pass `gmail` for the Google declaration if a test cares). */
  readonly account?: AccountDescriptor;
  /** The clock (default a new FakeClock at KIT_EPOCH, or at `now`). */
  readonly clock?: FakeClock;
  readonly now?: number;
  /** The handles' deadline, ms after the clock's current time (default KIT_DEADLINE_MS, 120 s). */
  readonly deadlineMs?: number;
  /** The call's signal (default a fresh one that is never aborted). */
  readonly signal?: AbortSignal;
  /** Forwarded unchanged as the handle input's `recordError` (see the header); omitted when undefined. */
  readonly recordError?: ConnectorInstanceInput<unknown>['recordError'];
  /** S2: the call state handed to the handles (default: none, so NO_CALL_STATE). */
  readonly call?: CallStateView;
  /** S2 (review finding C-2): forwarded unchanged as the handle input's `writeRoutes` (the tool's write routes); omitted
   *  when undefined. */
  readonly writeRoutes?: ConnectorInstanceInput<unknown>['writeRoutes'];
  /** S2 (review finding C-2): forwarded unchanged as the handle input's `writeGate`; omitted when undefined. */
  readonly writeGate?: ConnectorInstanceInput<unknown>['writeGate'];
}

export interface FakeBearer {
  /** The real handles object createConnectorHandles returned. */
  readonly handles: ConnectorHandles<unknown>;
  /** The real instance (its `end` is `end` below). */
  readonly instance: ConnectorInstance<unknown>;
  /** Every request that reached the transport, in order. */
  readonly calls: readonly BearerCall[];
  /** Ends the call (the instance's end()): every handle refuses with internal{session_closed}. Idempotent. */
  end(): void;
  /** Every log line of the call (JSON strings). */
  readonly lines: readonly string[];
  /** The call's logger and correlation id (for a checked connector built over the same call). */
  readonly log: Logger;
  readonly correlationId: string;
  readonly clock: FakeClock;
  readonly deadlineAt: number;
  /** The transport handed to the handles. */
  readonly transport: BearerTransport;
  /** The exact input createConnectorHandles received. */
  readonly input: ConnectorInstanceInput<unknown>;
  /** Requests answered FakeBearerExhausted. */
  readonly exhausted: number;
  /** Queue entries not consumed yet (0 for a function script). */
  readonly pending: number;
}

/** A response in the vault's shape: a JSON value (an object or array is serialized), a string (UTF-8) or bytes. */
export function bearerResponse(status: number, body: Json | Uint8Array = '', headers: Readonly<Record<string, string>> = {}): LinkedHttpResponse {
  const bytes = body instanceof Uint8Array ? body : new TextEncoder().encode(typeof body === 'string' ? body : JSON.stringify(body));
  const h = new Headers(headers);
  if (typeof body === 'object' && !(body instanceof Uint8Array) && !h.has('content-type')) h.set('content-type', 'application/json');
  return { status, headers: h, bytes };
}

/** The fixed host of the declaration's (single) bearer endpoint, or null. */
function bearerHostOf(decl: ConnectorManifestDecl): string | null {
  for (const ep of decl.egress.http ?? []) {
    if (ep.auth === 'bearer' && 'fixed' in ep.host && typeof ep.host.fixed === 'string') return ep.host.fixed;
  }
  return null;
}

class MapCache implements AccountCachePort {
  private readonly m = new Map<string, string>();
  async get(account: string, key: string): Promise<string | null> { return this.m.get(`${account}|${key}`) ?? null; }
  async put(account: string, key: string, value: string): Promise<void> { this.m.set(`${account}|${key}`, value); }
  async delete(account: string, key: string): Promise<void> { this.m.delete(`${account}|${key}`); }
}

/**
 * REAL handles for `decl` (a bearer declaration: graph-mail, gmail-mail, or a test's own) over `script`. A declaration
 * that does not compile or bind with the real checker, or that has no bearer endpoint with a fixed host when no `host`
 * is given, throws.
 */
export function fakeBearer(decl: ConnectorManifestDecl, script: BearerScript, o: FakeBearerOptions = {}): FakeBearer {
  const compiled = compileManifest(decl, KIT_PUBLIC_HOSTNAME);
  if (!compiled.ok) throw new Error(`fakeBearer: the declaration does not compile: ${JSON.stringify(compiled.problems)}`);
  const bound = bindSettings(compiled.manifest, {});
  if (!bound.ok) throw new Error(`fakeBearer: the declaration does not bind with {}: ${JSON.stringify(bound.problems)}`);
  const host = o.host ?? bearerHostOf(decl);
  if (host === null) throw new Error('fakeBearer: the declaration has no bearer endpoint with a fixed host (pass `host`)');

  const calls: BearerCall[] = [];
  const queue: BearerQueueEntry[] | null = typeof script === 'function' ? null : [...script];
  let exhausted = 0;
  const request = async (path: string, ro: BearerRequestOptions): Promise<LinkedHttpResponse> => {
    const write = ro.method !== undefined
      ? { method: ro.method, body: new Uint8Array(ro.body ?? new Uint8Array(0)), ...(ro.bodyType !== undefined ? { bodyType: ro.bodyType } : {}) }
      : {};
    calls.push(Object.freeze({ path, maxBytes: ro.maxBytes, timeoutMs: ro.timeoutMs, ...write }));
    const opts: BearerRequestOptions = Object.freeze({ maxBytes: ro.maxBytes, timeoutMs: ro.timeoutMs, ...write });
    if (queue === null) return (script as BearerAnswer)(path, opts);
    if (queue.length === 0) {
      exhausted++;
      throw new FakeBearerExhausted();
    }
    const next = queue.shift()!;
    if (typeof next === 'function') return next(path, opts);
    if (next instanceof Error) throw next;
    return next;
  };
  const transport: BearerTransport = Object.freeze({ host, request });

  const lines: string[] = [];
  const log = createLogger((l) => lines.push(l));
  const clock = o.clock ?? new FakeClock(o.now);
  const deadlineAt = clock.now() + (o.deadlineMs ?? KIT_DEADLINE_MS);
  const budget: Counter = { left: 1_000, take(n: number): boolean { if (n > this.left) return false; this.left -= n; return true; }, get remaining(): number { return this.left; } } as Counter & { left: number };
  const input: ConnectorInstanceInput<unknown> = {
    decl, checker: bound.checker, account: o.account ?? BEARER_ACCOUNT, writable: o.writable ?? false, callKind: o.callKind ?? 'read',
    settings: {}, transports: { bearer: transport }, cache: new MapCache(), log, correlationId: KIT_CORRELATION_ID, now: clock.now,
    deadlineAt, signal: o.signal ?? new AbortController().signal, budget,
    ...(o.recordError !== undefined ? { recordError: o.recordError } : {}),
    ...(o.call !== undefined ? { call: o.call } : {}),
    ...(o.writeRoutes !== undefined ? { writeRoutes: o.writeRoutes } : {}),
    ...(o.writeGate !== undefined ? { writeGate: o.writeGate } : {}),
  };
  const instance = createConnectorHandles(input);
  return {
    handles: instance.handles, instance, calls, end: () => instance.end(), lines, log, correlationId: KIT_CORRELATION_ID, clock, deadlineAt,
    transport, input,
    get exhausted(): number { return exhausted; },
    get pending(): number { return queue === null ? 0 : queue.length; },
  };
}
