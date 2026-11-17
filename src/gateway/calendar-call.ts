// The call entry of a calendar call (GATEWAY-CONTRACTS C§2.2, C§2.3, C§23.1, C§23.4). Core. The calendar
// service facade (src/calendar/service.ts) calls `runCalendarCall` once per tool call, after it checked the family,
// validated the input and resolved the write policy, exactly where the old service made its first CalDAV or storage
// call. Value-imported by src/calendar/service.ts only. "The old service" in this file is src/calendar/service.ts as it
// was at commit e06082c, before it became the facade; that version is kept as the test oracle
// test/oracle/calendar-service-head.ts.
//
//   runCalendarCall(deps, sctx, { tool, kind, policy?, dav, backupTarget? }, (ctx, conn) => operation(ctx, conn, …))
//
// It makes no storage call and no network request and writes no log line of its own, before or after the operation: every
// one a call makes is the operation's, the connector's, the handles' or the DAV client's, at the old service's points.
//  1. The spec, each part read once as an own data property: one of the seven tools, the kind that tool has ('read' for
//     the three read tools, 'write' for the four write tools), the facade's DAV client (an object with a `send` method),
//     the backup target (absent or a string), and an operation. Anything else → the bare internal error, with no log line
//     and no I/O. Then a write call without a policy → internal{policy_unavailable} (the facade always passes its
//     writePolicy()).
//  2. The wiring, from a fixed table, never from the typed config model (the old calendar service never read it, so a
//     model failure cannot fail a read; a write still fails closed through the facade's policy): the legacy account
//     `icloud` → the connector `icloud-calendar` (CALENDAR_CONNECTORS); its manifest from the CONNECTORS table (or the test
//     seam's overlay; a missing entry fails closed); a declaration of that id and of the calendar category; the route
//     checker, compiled once per isolate (per declaration and public hostname) and bound per call to the empty settings
//     (the iCloud preset's host is fixed and its settings are never read); the declaration's base capabilities, all in the
//     calendar vocabulary (CATEGORIES.calendar.capabilities). A failure writes ONE `internal_error` line {cid, tool,
//     reason, connector, code?} with a closed reason (connector_unavailable, connector_malformed, connector_mismatch,
//     checker_unavailable, capabilities_invalid) and answers the bare internal error, before any I/O (unreachable in the
//     live configuration).
//  3. Fresh per call: the call state (createCallState, src/gateway/inspect.ts), the recorder of the errors raised below the
//     connector (httpCoreErrors, src/gateway/call-context.ts), and the handles (createConnectorHandles): the basic
//     transport `{ service: 'caldav', davFetch }`, davFetch being the recorder's wrap of the facade client's `send` (so the
//     circuit, the retries, the per-attempt lines and the status mapping stay today's DavClient's, once per service
//     instance); the account `icloud` with the owner's own addresses (what the `ics-participants` inspector takes as the
//     owner); writable exactly in a write call (the facade's writePolicy() already refused a read-only binding); the
//     account cache port (the account-state helpers over the state stub; the legacy key `dav:caldav`); the service log,
//     correlation id, deadline and signal; the clock Date.now; a fresh expansion budget; the call state; `davLegacy`
//     (today's three request spellings and today's `href_skipped` line; this entry alone sets it); the recorder's
//     `record` as the error hook.
//  4. The connector from the manifest's create(handles): anything it throws is the bare internal error and one
//     `internal_error` line {cid, connector, tool, method: 'create', reason: 'connector_error', errName} (create does no
//     I/O, so nothing it throws is an error raised below it). Then the checked connector (checkedMailConnector, the one
//     trust boundary of every category's connector): the calendar method table, the calendar capability vocabulary,
//     CalendarConnectorErrorDto, the call's kind, the recorder's coreError; then the calendar call context (below).
//  5. fn(ctx, conn). Its errors propagate UNCHANGED: what the category raises is never sanitized; what connector code
//     throws was checked by the checked connector against the closed calendar vocabulary (outside it: the bare internal
//     error and one `connector_error` line); an error raised below the connector (the DAV client, the egress, the handle)
//     passes by identity. In `finally`, on success and on every failure, the context, the checked connector, the handle
//     instance (its queued requests refused, the connector's signal aborted, every handle refusing from then on) and the
//     recorder are ended, in that order.
//
// THE CALL CONTEXT (CalendarCallContext; not mail's CallContext). Its storage calls are the old service's, made the way
// it made them: directly on the state stub, never through stateCall or the mail context's quota helpers, so a missing
// method and every failure behave exactly as they did there. Every member refuses once the call ended
// (internal{session_closed}); quota, outbound and backup also refuse in a read call (internal{read_session}).
//
// TEST SEAM: __setCalendarConnectorsForTest(table) overlays connector manifests by id; inert outside test mode (the guarded
// pattern of src/app.ts and src/gateway/call-context.ts, pinned by test/security/source-scan.test.ts).
import { CalendarConnectorErrorDto, type CalendarConnector } from '../categories/calendar/dto';
import type { AppDeps, ServiceContext } from '../core/context';
import type { DavHttpRequest, DavHttpResponse } from '../core/egress';
import { BridgeError } from '../core/errors';
import { decodePathId } from '../core/ids';
import {
  apply, defineProperty, freeze, hasOwn, hasOwnProperty, isArray, isSafeInteger, mapGet, mapSet, newMap, newSet, newWeakMap,
  ownDescriptor, setAdd, setHas, weakMapGet, weakMapSet,
} from '../core/intrinsics';
import { LIMITS } from '../core/limits';
import type { LogFields } from '../core/log';
import { capFor, type EffectivePolicy } from '../core/policy';
import type { DailyQuotaKey, QuotaResult } from '../core/state';
import type { DavClient } from '../protocols/dav/client';
import { cacheDeleteFor, cacheGetFor, cachePutFor, LEGACY_ACCOUNT } from './account-state';
import { checkedMailConnector, type CheckedMailConnector, httpCoreErrors, thrownKind } from './call-context';
import type {
  AnyConnectorManifest, Checked, ConnectorHandles, ConnectorManifestDecl, Counter, InternalReason, OutboundDecision, RecordedSnapshot,
} from './contract';
import { type AccountCachePort, type BasicTransport, createConnectorHandles, type ConnectorInstance } from './handles';
import { type CallStateWriter, createCallState } from './inspect';
import { CATEGORIES, connectorManifest } from './registry';
import { bindSettings, type BoundChecker, compileManifest, type CompileResult } from './routes';
import { createWriteGate } from './session-scope';

/** The seven calendar tools, by their published names. */
export type CalendarTool = 'calendar_list_calendars' | 'calendar_list_events' | 'calendar_get_event'
  | 'calendar_create_event' | 'calendar_update_event' | 'calendar_delete_event' | 'calendar_respond';

export interface CalendarCallSpec {
  /** The tool (log lines). */
  readonly tool: CalendarTool;
  /** 'read' for the three read tools; 'write' for the four write tools (any other pairing is refused; a write-op connector
   *  method in a read call is refused, internal{read_session}). */
  readonly kind: 'read' | 'write';
  /** The binding's effective policy the facade resolved (its memoized writePolicy()): required for a write call (refused
   *  without it, internal{policy_unavailable}, before any I/O); absent for a read call (reads never consult policy). */
  readonly policy?: EffectivePolicy;
  /** The facade's per-instance DAV client: the circuit is checked once per service instance and noteAuthFor('ok')
   *  written after its first 2xx, exactly as today; the handles reach the network only through its `send`. */
  readonly dav: DavClient;
  /** The client's `e1.` event id, stored as today's putBackup target (update, delete, respond); checked against the
   *  snapshot's request path by ctx.backup. */
  readonly backupTarget?: string;
}

/**
 * What a calendar operation receives besides the checked connector. Not mail's CallContext: the calendar's quota differs
 * (a failing consumeQuota is the bare internal error with no log line; delete-all charges twice).
 */
export interface CalendarCallContext {
  /**
   * One unit of the action's daily cap, the old service's consume(key, capFor(policy, key)) verbatim: no cap → counted
   * with the state's countQuota, a failure only logged (`quota` warn line, decision count_failed, with the error-name
   * field `errName` of the old line: the thrown error's constructor name when it is an Error, else typeof) and never
   * blocking; a cap → the state's consumeQuota(key, 1, limit, 'utc-day'): a typed error (BridgeError) it throws passes
   * UNCHANGED, anything else becomes the bare internal error with no log line, and a refusal writes one `quota` warn line
   * and raises daily_cap_reached{limit}. The state's count and consume methods are called DIRECTLY, never through a wrapper
   * (such as the shared quota helper of the mail call context) that would change the error raised for a state without that
   * method or the `errName` of the log line. The cap is capFor(spec.policy, action), read at the charge.
   */
  quota(action: 'calendar-writes' | 'deletes'): Promise<void>;
  /** Records the gate's decision for this call (`attendee`) in the call state; the `ics-participants` inspector refuses a
   *  write without it. A malformed decision → internal{gate_mismatch}. */
  outbound(d: OutboundDecision): void;
  /**
   * The snapshot the handles recorded in this call (the last GET on `event-get`), or null. A snapshot is recorded even
   * when the GET carried no entity tag (`etag` null). It carries the checked request's own `host`, its raw `path` and the
   * `collection` (RecordedSnapshot): the write operations check that `collection + '/'` equals, raw and byte for byte, the
   * collection path containerOf returned and probeCalendar was given, else the bare internal error, raised before
   * ctx.outbound and before any quota charge.
   */
  snapshotOf(): RecordedSnapshot | null;
  /**
   * That snapshot's body as text (core-recorded, never a connector's return value), or null without a snapshot. It is
   * the EXACT string the transport returned for the snapshot GET, never a re-decode of bytes (the egress has already
   * removed one byte-order mark from the start of the body; a second decode would remove another and change what the
   * iCalendar parser sees). An empty successful body gives the empty string, not null.
   */
  snapshotText(): string | null;
  /**
   * Stores this call's snapshot as the backup, then marks it backed up (SEC-47, SEC-108): no snapshot →
   * internal{snapshot_missing}; the path decoded from the spec's backup target (`decodePathId('e1', spec.backupTarget)`)
   * must equal `snapshotOf().path`, raw and byte for byte, else (a missing target, a target that does not decode, or any
   * difference) the bare internal error; then the old backup() exactly: over LIMITS.maxBackupChars →
   * too_large{backup_too_large}; state.putBackup({cid, kind: 'event', target, op, body}) (nothing added for the legacy
   * account), a failure one `upstream` error line (reason backup_failed) and internal{backup_failed}. The body stored is
   * the recorded snapshot's text (snapshotText(), exactly the string the transport returned), and the target stored is the
   * spec's `backupTarget` as given. `op` is the operation name of the old call: 'update' for every write that PUTs,
   * including the deletion of ONE occurrence; 'delete' only for the deletion of a whole event. THE ORDER IS THE SAFETY
   * RULE: the text is read, the backup write is awaited, and only once it has RESOLVED is the snapshot marked (the mark the
   * handles require before an overwrite or a delete is sent); a write that fails leaves it unmarked. Answers the backup
   * id (what the state's putBackup answered).
   */
  backup(op: 'update' | 'delete'): Promise<number>;
}

/** A category operation: it receives the calendar call context and the checked connector and returns the tool's result. */
export type CalendarOperation<T> = (ctx: CalendarCallContext, conn: Checked<CalendarConnector>) => Promise<T>;

/** Account → its calendar connector. Fixed (step 2 of the header): today's calendar tools serve the legacy account only. */
export const CALENDAR_CONNECTORS: Readonly<{ icloud: 'icloud-calendar' }> = freeze({ icloud: 'icloud-calendar' } as const);

/** The kind of each tool (step 1): the call kind the facade must pass with it. */
const TOOL_KINDS: Readonly<Record<CalendarTool, 'read' | 'write'>> = freeze({
  calendar_list_calendars: 'read',
  calendar_list_events: 'read',
  calendar_get_event: 'read',
  calendar_create_event: 'write',
  calendar_update_event: 'write',
  calendar_delete_event: 'write',
  calendar_respond: 'write',
} as const);

/** The calendar capability vocabulary (the category module's), for the wiring's check of the base capabilities. */
const CALENDAR_CAPABILITY_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const c of CATEGORIES.calendar.capabilities) setAdd(s, c);
  return s;
})();

const internal = (reason: InternalReason): BridgeError => new BridgeError('internal', { reason });

/** An own data property's value, or ABSENT (no such property, or an accessor, which is never run). */
const ABSENT: unique symbol = Symbol('absent');
function ownData(o: object, key: string): unknown {
  const d = ownDescriptor(o, key);
  return d === undefined || !hasOwn(d, 'value') ? ABSENT : (d.value as unknown);
}

// =====================================================================================================================
// The call

/**
 * Runs one calendar tool call: `fn` with the calendar call context and the checked connector of the account's connector
 * (see the header). Errors raised below the connector reach `fn` by identity; what connector code throws is rebuilt from
 * the closed calendar vocabulary (or is the bare internal error); errors of the call context and of `fn` propagate
 * unchanged.
 */
export async function runCalendarCall<T>(deps: AppDeps, sctx: ServiceContext, spec: CalendarCallSpec, fn: CalendarOperation<T>): Promise<T> {
  const call = calendarCallOf(spec, fn);
  const w = calendarWiring(deps, sctx, call.tool);
  const recorder = httpCoreErrors();
  const state = createCallState();
  const client = call.dav;
  const send = call.send;
  // The DAV transport below the handle: the facade's client, its errors recorded (and frozen) by identity as they pass.
  const davFetch = recorder.wrap((req: DavHttpRequest): Promise<DavHttpResponse> => apply(send, client, [
    req.method, req.url, req.headers ?? {}, req.body, req.onRedirect !== undefined ? { onRedirect: req.onRedirect } : undefined,
  ]) as Promise<DavHttpResponse>);
  const basic: BasicTransport = freeze({ service: 'caldav' as const, davFetch });
  let instance: ConnectorInstance<unknown> | null = null;
  let checked: CheckedMailConnector | null = null;
  let context: ContextHandle | null = null;
  try {
    instance = createConnectorHandles<unknown>({
      decl: w.decl,
      checker: w.checker,
      account: { id: LEGACY_ACCOUNT, address: null, selfAddresses: [...deps.cfg.selfAddresses], timeZone: deps.cfg.timeZone },
      writable: call.kind === 'write',
      callKind: call.kind,
      settings: {},
      transports: { basic },
      cache: cachePort(deps),
      log: sctx.log,
      correlationId: sctx.correlationId,
      now: () => Date.now(),
      deadlineAt: sctx.deadlineAt,
      signal: sctx.signal,
      budget: expansionBudget(),
      call: state,
      davLegacy: true,
      recordError: recorder.record,
    });
    let made: unknown;
    try {
      made = apply(w.create, w.manifest, [instance.handles]);
    } catch (e) {
      sctx.log.error('internal_error', {
        cid: sctx.correlationId, connector: w.decl.id, tool: call.tool, method: 'create', reason: 'connector_error', errName: thrownKind(e),
      });
      throw new BridgeError('internal');
    }
    checked = checkedMailConnector({
      connector: made, methods: CATEGORIES.calendar.connectorMethods, decl: w.decl, kind: call.kind, baseCapabilities: w.baseCaps,
      capabilityVocabulary: CATEGORIES.calendar.capabilities, errorDto: CalendarConnectorErrorDto,
      log: sctx.log, correlationId: sctx.correlationId, tool: call.tool, coreError: recorder.coreError, writes: createWriteGate(),
    });
    context = calendarCallContext(deps, sctx, call, state);
    return await fn(context.ctx, checked.conn as unknown as Checked<CalendarConnector>);
  } finally {
    context?.end();
    checked?.end();
    instance?.end();
    recorder.end();
  }
}

/** The spec's parts, each read once (step 1 of the header). */
interface CalendarCall {
  readonly tool: CalendarTool;
  readonly kind: 'read' | 'write';
  /** The facade's very policy object (a write call); null for a read call. */
  readonly policy: EffectivePolicy | null;
  readonly dav: object;
  /** The client's `send`, read once. */
  readonly send: (...args: unknown[]) => unknown;
  readonly backupTarget: string | null;
}

/** Step 1: the spec, each part read once as an own data property; anything else → bare internal (no line, no I/O); then a
 *  write call without a policy → internal{policy_unavailable}. */
function calendarCallOf(spec: unknown, fn: unknown): CalendarCall {
  const refused = (): never => { throw new BridgeError('internal'); };
  if (typeof spec !== 'object' || spec === null || typeof fn !== 'function') return refused();
  const tool = ownData(spec, 'tool');
  const kind = ownData(spec, 'kind');
  const policy = ownData(spec, 'policy');
  const dav = ownData(spec, 'dav');
  const backupTarget = ownData(spec, 'backupTarget');
  if (typeof tool !== 'string' || !hasOwnProperty(TOOL_KINDS, tool) || TOOL_KINDS[tool as CalendarTool] !== kind) return refused();
  if (typeof dav !== 'object' || dav === null) return refused();
  const send: unknown = (dav as { readonly send?: unknown }).send;
  if (typeof send !== 'function') return refused();
  if (backupTarget !== ABSENT && backupTarget !== undefined && typeof backupTarget !== 'string') return refused();
  if (kind === 'write' && (typeof policy !== 'object' || policy === null)) throw internal('policy_unavailable');
  return freeze({
    tool: tool as CalendarTool, kind: kind as 'read' | 'write',
    policy: kind === 'write' ? policy as EffectivePolicy : null,
    dav, send: send as CalendarCall['send'],
    backupTarget: typeof backupTarget === 'string' ? backupTarget : null,
  });
}

// =====================================================================================================================
// Wiring (before any I/O; fails closed with one line)

interface CalendarWiring {
  readonly manifest: AnyConnectorManifest;
  readonly decl: ConnectorManifestDecl;
  readonly checker: BoundChecker;
  readonly baseCaps: readonly string[];
  readonly create: (h: ConnectorHandles<unknown>) => unknown;
}

/** Declarations compiled once per isolate, per declaration object and public hostname (a failure is kept too). */
const COMPILED = newWeakMap<object, Map<string, CompileResult>>();
const MAX_HOSTNAMES = 4;

function compiledFor(decl: ConnectorManifestDecl, hostname: string): CompileResult {
  let per = weakMapGet(COMPILED, decl);
  if (per === undefined) {
    per = newMap<string, CompileResult>();
    weakMapSet(COMPILED, decl, per);
  }
  const hit = mapGet(per, hostname);
  if (hit !== undefined) return hit;
  if (per.size >= MAX_HOSTNAMES) per.clear();
  const r = compileManifest(decl, hostname);
  mapSet(per, hostname, r);
  return r;
}

/** Step 2 of the header: the account's connector, its declaration, the bound checker and the base capabilities. */
function calendarWiring(deps: AppDeps, sctx: ServiceContext, tool: string): CalendarWiring {
  const fail = (reason: string, f: LogFields = {}): never => {
    sctx.log.error('internal_error', { cid: sctx.correlationId, tool, reason, ...f });
    throw new BridgeError('internal');
  };
  const id = CALENDAR_CONNECTORS.icloud;
  const manifest = manifestFor(id);
  if (manifest === undefined || typeof manifest !== 'object' || manifest === null) return fail('connector_unavailable', { connector: id });
  const decl = ownData(manifest, 'decl');
  const create = ownData(manifest, 'create');
  const capabilities = ownData(manifest, 'capabilities');
  if (typeof decl !== 'object' || decl === null || typeof create !== 'function' || typeof capabilities !== 'function') {
    return fail('connector_malformed', { connector: id });
  }
  if (ownData(decl, 'id') !== id || ownData(decl, 'category') !== 'calendar') return fail('connector_mismatch', { connector: id });
  const d = decl as ConnectorManifestDecl;
  let hostname = '';
  try {
    hostname = typeof deps.cfg.hostname === 'string' ? deps.cfg.hostname : '';
  } catch {
    hostname = '';
  }
  const compiled = compiledFor(d, hostname);
  if (!compiled.ok) return fail('checker_unavailable', { connector: id, code: compiled.problems[0]?.code ?? 'declaration_malformed' });
  const bound = bindSettings(compiled.manifest, {});
  if (!bound.ok) return fail('checker_unavailable', { connector: id, code: bound.problems[0]?.code ?? 'checker_unknown' });
  const declared = ownData(decl, 'baseCapabilities');
  if (!isArray(declared)) return fail('capabilities_invalid', { connector: id });
  const baseCaps: string[] = [];
  for (const c of declared as readonly unknown[]) {
    if (typeof c !== 'string' || !setHas(CALENDAR_CAPABILITY_SET, c)) return fail('capabilities_invalid', { connector: id });
    baseCaps.push(c);
  }
  return freeze({ manifest, decl: d, checker: bound.checker, baseCaps: freeze(baseCaps), create: create as CalendarWiring['create'] });
}

/** The per-account cache methods the handles take (the account-state helpers over the state stub). */
function cachePort(deps: AppDeps): AccountCachePort {
  const state = deps.state;
  return freeze({
    get: (account: string, key: string) => cacheGetFor(state, account, key),
    put: (account: string, key: string, value: string, ttlSec: number) => cachePutFor(state, account, key, value, ttlSec),
    delete: (account: string, key: string) => cacheDeleteFor(state, account, key),
  });
}

/** The call's expansion budget (SEC-59; the calendar connectors expand nothing, the handles require one). */
function expansionBudget(): Counter {
  let left: number = LIMITS.expansionMaxIterations;
  const c = {
    take: freeze((n: number): boolean => {
      if (typeof n !== 'number' || !isSafeInteger(n) || n < 0 || n > left) return false;
      left -= n;
      return true;
    }),
  };
  defineProperty(c, 'remaining', { enumerable: true, get: freeze((): number => left) });
  return freeze(c) as unknown as Counter;
}

// =====================================================================================================================
// The context

interface ContextHandle {
  readonly ctx: CalendarCallContext;
  end(): void;
}

/** The path a client's `e1.` id names, or null when it does not decode. */
function eventPathOf(id: string): string | null {
  try {
    return decodePathId('e1', id);
  } catch {
    return null;
  }
}

function calendarCallContext(deps: AppDeps, sctx: ServiceContext, call: CalendarCall, state: CallStateWriter): ContextHandle {
  const store = deps.state;
  const log = sctx.log;
  const cid = sctx.correlationId;
  const write = call.kind === 'write';
  let ended = false;
  const live = (): void => {
    if (ended) throw internal('session_closed');
  };
  /** A member that charges, records a decision or stores a backup: never in a read call. */
  const writing = (): void => {
    live();
    if (!write) throw internal('read_session');
  };

  const ctx: CalendarCallContext = freeze({
    quota: freeze(async (action: 'calendar-writes' | 'deletes'): Promise<void> => {
      writing();
      if (action !== 'calendar-writes' && action !== 'deletes') throw new BridgeError('internal');
      const policy = call.policy;
      if (policy === null) throw internal('policy_unavailable');
      const key: DailyQuotaKey = action;
      const limit = capFor(policy, key);
      // The old service's consume(key, limit), statement by statement.
      if (limit === null) {
        try {
          await store.countQuota(key, 1);
        } catch (e) {
          log.warn('quota', { cid, reason: key, decision: 'count_failed', errName: e instanceof Error ? e.constructor.name : typeof e });
        }
        return;
      }
      let r: QuotaResult;
      try {
        r = await store.consumeQuota(key, 1, limit, 'utc-day');
      } catch (e) {
        if (e instanceof BridgeError) throw e;
        throw new BridgeError('internal');
      }
      if (!r.allowed) {
        log.warn('quota', { cid, reason: key, count: r.used });
        throw new BridgeError('daily_cap_reached', { limit: r.limit });
      }
    }),

    outbound: freeze((d: OutboundDecision): void => {
      writing();
      state.recordOutbound(d);
    }),

    snapshotOf: freeze((): RecordedSnapshot | null => {
      live();
      const s = state.snapshot();
      return s === null ? null : s.recorded;
    }),

    snapshotText: freeze((): string | null => {
      live();
      return state.snapshotText();
    }),

    backup: freeze(async (op: 'update' | 'delete'): Promise<number> => {
      writing();
      if (op !== 'update' && op !== 'delete') throw new BridgeError('internal');
      const s = state.snapshot();
      if (s === null) throw internal('snapshot_missing');
      const target = call.backupTarget;
      if (target === null || eventPathOf(target) !== s.recorded.path) throw new BridgeError('internal');
      // Reading the text names the reading the mark below goes to: this one, unless another snapshot is recorded before
      // the backup write resolved (then nothing is marked).
      const body = state.snapshotText();
      if (body === null) throw internal('snapshot_missing');
      // The old service's backup(op, target, body), statement by statement.
      if (body.length > LIMITS.maxBackupChars) throw new BridgeError('too_large', { reason: 'backup_too_large' });
      let id: number;
      try {
        id = await store.putBackup({ cid, kind: 'event', target, op, body });
      } catch {
        log.error('upstream', { cid, reason: 'backup_failed' });
        throw new BridgeError('internal', { reason: 'backup_failed' });
      }
      // Only now, the backup write having resolved, may an overwrite or a delete of this reading be sent (SEC-108).
      state.markBackedUp();
      return id;
    }),
  });

  return freeze({ ctx, end: freeze((): void => { ended = true; }) });
}

// =====================================================================================================================
// The test seam (inert outside test mode)

/** Test mode (Vite/Vitest set `import.meta.env.MODE`; the wrangler bundle leaves it undefined). Same check as app.ts. */
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

/** Tests only: manifests that take precedence over CONNECTORS, by connector id. */
let connectorsForTest: Readonly<Record<string, AnyConnectorManifest>> | null = null;

/**
 * Test hook: runCalendarCall takes connector `id`'s manifest from `table` when it has that own key (any other id still
 * comes from CONNECTORS); null restores the registry. Inert outside test mode (it neither sets nor is read), so a deployed
 * Worker always uses the CONNECTORS table. Never call this from src/.
 */
export function __setCalendarConnectorsForTest(table: Readonly<Record<string, AnyConnectorManifest>> | null): void {
  if (!isTestMode()) return;
  connectorsForTest = table;
}

function manifestFor(id: string): AnyConnectorManifest | undefined {
  const overlay = isTestMode() ? connectorsForTest : null;
  if (overlay !== null && typeof id === 'string' && hasOwnProperty(overlay, id)) return overlay[id];
  return connectorManifest(id);
}
