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
//     (today's three request spellings and today's `href_skipped` line; set by the two DAV call entries alone, this one
//     and src/gateway/contacts-call.ts); the recorder's `record` as the error hook.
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
// Steps 1 to 5 run in the shared DAV call wiring (src/gateway/dav-call.ts runDavCall, D4c-contacts), unchanged, with the
// calendar's tables (CALENDAR_CATEGORY below); this file keeps the calendar call context and the test seam.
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
import { BridgeError } from '../core/errors';
import { decodePathId } from '../core/ids';
import { freeze, hasOwnProperty } from '../core/intrinsics';
import { LIMITS } from '../core/limits';
import { capFor, type EffectivePolicy } from '../core/policy';
import type { DailyQuotaKey, QuotaResult } from '../core/state';
import type { DavClient } from '../protocols/dav/client';
import type { AnyConnectorManifest, Checked, InternalReason, OutboundDecision, RecordedSnapshot, ToolLog } from './contract';
import { createToolLog, type DavCall, type DavCallCategory, type DavContextHandle, runDavCall } from './dav-call';
import type { CallStateWriter } from './inspect';
import { CATEGORIES, connectorManifest } from './registry';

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
  /** D6a: the call's log (contract ToolLog): `line` writes the lines the operations wrote through the service logger
   *  before D6a (CalendarOpsTrace), byte for byte; nothing once the call has ended. Allowed in a read call. */
  readonly log: ToolLog;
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

/** The calendar category, as the shared DAV call wiring takes it (src/gateway/dav-call.ts, steps 1 to 5). */
const CALENDAR_CATEGORY: DavCallCategory<CalendarTool> = freeze({
  category: 'calendar' as const,
  service: 'caldav' as const,
  connectors: CALENDAR_CONNECTORS,
  tools: TOOL_KINDS,
  methods: CATEGORIES.calendar.connectorMethods,
  capabilities: CATEGORIES.calendar.capabilities,
  errorDto: CalendarConnectorErrorDto,
  manifestFor: (id: string) => manifestFor(id),
});

const internal = (reason: InternalReason): BridgeError => new BridgeError('internal', { reason });

// =====================================================================================================================
// The call

/**
 * Runs one calendar tool call: `fn` with the calendar call context and the checked connector of the account's connector
 * (see the header). Errors raised below the connector reach `fn` by identity; what connector code throws is rebuilt from
 * the closed calendar vocabulary (or is the bare internal error); errors of the call context and of `fn` propagate
 * unchanged.
 */
export async function runCalendarCall<T>(deps: AppDeps, sctx: ServiceContext, spec: CalendarCallSpec, fn: CalendarOperation<T>): Promise<T> {
  return runDavCall<CalendarTool, CalendarCallContext, CalendarConnector, T>(deps, sctx, CALENDAR_CATEGORY, spec, fn,
    (call, state) => calendarCallContext(deps, sctx, call, state));
}

/** The spec's parts, each read once (step 1 of the header; dav-call.ts DavCall). */
type CalendarCall = DavCall<CalendarTool>;

// =====================================================================================================================
// The context

type ContextHandle = DavContextHandle<CalendarCallContext>;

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
    log: createToolLog(log, cid, () => ended),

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
