// D6b stage 1: the calendar category's ENTRY, moved here AS IT WAS from src/calendar/service.ts (statement for statement,
// only the import paths adjusted; src/calendar/service.ts was a re-export shim of this file, `createCalendarEntry` under
// its old name `createCalendarService`, until D6c deleted it). `createCalendarEntry(deps, sctx, account = 'icloud')` takes the account the call
// reaches. D6b stage 2: the account is the call's target binding (its DAV circuit, its policy via requireBindingPolicy and its
// call spec); `icloud` is today's behaviour exactly. Etags are 1 to 512 characters (was 256).
//
// CalendarService (DESIGN §6.7, §6.9, §9.4, §9.7; SEC-20, SEC-22, SEC-28, SEC-38, SEC-42, SEC-43, SEC-47) for the live
// iCloud account: the FACADE of the calendar category. The entry keeps today's signature and results, so the tool layer
// (src/categories/calendar/tools.ts) and every caller see the same service. Each method does HERE, in the
// old service's order and with its errors, everything that service did before its first CalDAV or storage call: the
// family check, the re-validation of the input, the write policy and, for a create, the pure build of the new event. It
// then runs ONE call through the calendar call entry (src/gateway/calendar-call.ts runCalendarCall: the iCloud CalDAV
// connector behind the checked connector, the connector handles with the request checker, and the calendar call context)
// with ONE category operation (src/categories/calendar/ops/), which does the rest in the old order. "The old service" is
// this file as it was before it became the facade, kept as the test oracle test/oracle/calendar-service-head.ts.
//
//   method         tool                     here, before the call, in this order                     kind   operation
//   listCalendars  calendar_list_calendars  family calendar.read                                     read   listCalendarsOp
//   listEvents     calendar_list_events     family calendar.read; start; end; the range; limit;      read   listEventsOp
//                                           text (checked, then cleaned); calendarIds (the count,
//                                           then each id decoded); the query hash; the cursor
//   getEvent       calendar_get_event       family calendar.read                                     read   getEventOp
//   createEvent    calendar_create_event    family calendar.write; an object; the write policy; the   write  createEventOp
//                                           new event (the clock, then the gate view; the UID drawn)
//   updateEvent    calendar_update_event    family calendar.write; etag; scope; changes; the policy  write  updateEventOp
//   deleteEvent    calendar_delete_event    family calendar.write; etag; scope; a recurrenceId with  write  deleteEventOp
//                                           scope 'this'; the write policy
//   respond        calendar_respond         family calendar.write; etag; response; the write policy  write  respondOp
//
// Ids. An event or calendar id is never decoded here for the operation: it is handed over as the client gave it, and the
// operation decodes it before the connector is called, so a bad id is refused after the home acquisition, as before
// (listEvents' calendarIds are the exception, decoded here, as before). The client's event id of an update, a delete or a
// respond is also the call's backup target (the putBackup target, as before). This service accepts the first-format ids
// only (`k1.`, `e1.`), as before: a second-format id (`k2.icloud.…`, `e2.icloud.…`) never reaches it from the tools, whose
// input schemas translate it to the first-format id of the same path before the tool calls this service
// (src/mcp/schemas.ts over src/gateway/ids.ts). Nothing this service returns carries a second-format id.
//
// The DAV client. ONE per service instance, built when the instance is created, as before (building it does no I/O: the
// secret fingerprint is read, and the circuit checked, before the client's first request), and passed in every call, so
// the circuit is checked once per instance and noteAuthFor('ok') written after its first 2xx, exactly as before.
//
// The write policy is resolved once per instance, by the write methods only, at the point the old service resolved it:
// after the input checks and before any I/O (no policy → internal{policy_unavailable}, read-only → disabled{read_only};
// nothing is written). Reads never consult it. No Workers-runtime module is imported (the Node integration tests load
// this module).
import type { AppDeps, ServiceContext } from '../../core/context';
import { icloudUserOf, passwordLoginOf } from '../../core/config';
import { accountFingerprint, secretFingerprint } from '../../core/secrets';
import { BridgeError } from '../../core/errors';
import type { GateView } from '../../core/gate';
import type { EffectivePolicy } from '../../core/policy';
import { requireBindingPolicy } from '../../config/binding-policy';
import { decodeCursor, decodePathId, encodePathId, queryHash, type EventId } from '../../core/ids';
import { LIMITS } from '../../core/limits';
import type {
  CalendarInfo, CalendarService, CalendarWriteResult, EventDetail, EventFields, EventInstance, ListEventsQuery, Page,
} from '../../core/services';
import { DavClient } from '../../protocols/dav/client';
import { davCircuitPort } from '../../gateway/account-state';
import type { AccountId } from '../../gateway/contract';
import { runCalendarCall, type CalendarCallSpec, type CalendarTool } from '../../gateway/calendar-call';
import { getEventOp } from './ops/get';
import { listCalendarsOp, listEventsOp, type CalendarOpsEnv } from './ops/list';
import {
  createEventOp, deleteEventOp, respondOp, updateEventOp, type CheckedDelete, type CheckedRespond, type CheckedUpdate,
} from './ops/write';
import { buildNewEvent, parseTimeIn, type BuildContext } from '../../protocols/ical/ical-map';

const DAY_MS = 86_400_000;

// ---- test seam (no-op outside Vitest; same pattern as app.ts) --------------------------------------------------
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}
let icsMutatorForTest: ((ics: string) => string) | null = null;
/**
 * Test-only: lets a test simulate a broken ICS builder by rewriting the generated body just before
 * `assertParticipants` runs. Ignored unless running under Vitest.
 */
export function __setIcsMutatorForTest(f: ((ics: string) => string) | null): void {
  icsMutatorForTest = isTestMode() ? f : null;
}
function finalBody(ics: string): string {
  return isTestMode() && icsMutatorForTest !== null ? icsMutatorForTest(ics) : ics;
}
// -----------------------------------------------------------------------------------------------------------------

/** An etag: 1 to 512 characters (D6b: was 256), no control character. */
function checkEtag(v: unknown): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > 512 || /[\u0000-\u001f\u007f]/.test(v)) {
    throw new BridgeError('invalid_input', { field: 'etag' });
  }
  return v;
}

export function createCalendarEntry(deps: AppDeps, sctx: ServiceContext, account: AccountId = 'icloud'): CalendarService {
  // D6b stage 2: `account` is the call's target binding: the DAV circuit, the binding's policy and the call spec follow it
  // (`icloud`, the default, is today's behaviour exactly).
  const { cfg, state } = deps;
  const log = sctx.log;
  // S5a: the account's login (another provider's, or iCloud's password set on the panel); undefined: the Worker secret.
  // The login decides the client's hosts and the request's password; the breaker is fed that password's fingerprint.
  const login = passwordLoginOf(cfg);
  const fingerprint = async (): Promise<string> => {
    if (login === undefined) return secretFingerprint(deps.env, 'APPLE_APP_PASSWORD');
    const fp = await accountFingerprint(deps.env, login);
    if (fp === null) throw new BridgeError('disabled', { reason: 'account_password_missing' });
    return fp;
  };
  // S5b: iCloud's sign-in name when it comes from the panel; undefined: the config file's, which the egress knows.
  const icloudUser = icloudUserOf(cfg);
  const dav = new DavClient({ egress: deps.egress, service: 'caldav',
    circuit: davCircuitPort(state, account, fingerprint), log, sctx, ...(login !== undefined ? { login } : {}), ...(icloudUser !== undefined ? { icloudUser } : {}) });
  const ownerTz = cfg.timeZone;
  /**
   * The calendar binding's effective policy (GATEWAY-DESIGN §8), resolved once per instance. Called by every write
   * after input validation and before any I/O: no policy → internal{policy_unavailable}, read-only →
   * disabled{read_only}, and nothing is written. Reads never call it.
   */
  let resolvedPolicy: EffectivePolicy | null = null;
  function writePolicy(): EffectivePolicy {
    if (resolvedPolicy === null) resolvedPolicy = requireBindingPolicy(deps, 'calendar', account);
    return resolvedPolicy;
  }
  /** The gate rules' input: the policy's allowlist and draft-only flag, and the owner's own addresses (identity). */
  const gateView = (): GateView => ({ policy: writePolicy(), selfAddresses: cfg.selfAddresses });
  /** The new event's build context: the clock read, then the gate view, in that order (as before). */
  const ctx = (): BuildContext => ({ cfg, nowMs: deps.now(), gate: gateView() });
  /** What every operation receives: the clock, the gate view (never called by a read) and the test seam at the old
   *  points. */
  const env: CalendarOpsEnv = Object.freeze({
    cfg, now: () => deps.now(), gate: gateView, finalBody,
  });

  function require(family: 'calendar.read' | 'calendar.write'): void {
    if (cfg.dav === null || cfg.effective[family] !== true) throw new BridgeError('disabled');
  }

  /** A read call's spec: no policy, no backup target. */
  // The spec names the account only when it is not `icloud` (absent = `icloud`, dav-call.ts), so an `icloud` spec is today's.
  const acct = account !== 'icloud' ? { account } : {};
  const readSpec = (tool: CalendarTool): CalendarCallSpec => ({ tool, ...acct, kind: 'read', dav });
  /**
   * A write call's spec: the policy just resolved and, for a write that starts from the event (update, delete, respond),
   * the client's event id as the backup target. A target that is not a string is left out: the old service refused such an
   * id only after the home acquisition (as an invalid event id), and so does the operation, while the call entry would
   * refuse the spec before any I/O.
   */
  const writeSpec = (tool: CalendarTool, policy: EffectivePolicy, eventId?: unknown): CalendarCallSpec => ({
    tool, ...acct, kind: 'write', policy, dav, ...(typeof eventId === 'string' ? { backupTarget: eventId } : {}),
  });

  return {
    async listCalendars(): Promise<CalendarInfo[]> {
      require('calendar.read');
      return runCalendarCall(deps, sctx, readSpec('calendar_list_calendars'), listCalendarsOp(env));
    },

    async listEvents(q: ListEventsQuery): Promise<Page<EventInstance>> {
      require('calendar.read');
      const start = parseTimeIn(q.start, ownerTz, 'start');
      const end = parseTimeIn(q.end, ownerTz, 'end');
      if (end.ms <= start.ms || end.ms - start.ms > LIMITS.eventRangeMaxDays * DAY_MS) throw new BridgeError('invalid_input', { field: 'end' });
      const limit = q.limit;
      if (!Number.isInteger(limit) || limit < 1 || limit > LIMITS.eventsMax) throw new BridgeError('invalid_input', { field: 'limit' });
      let text: string | null = null;
      if (q.text !== undefined) {
        if (typeof q.text !== 'string' || q.text.length > 200) throw new BridgeError('invalid_input', { field: 'text' });
        text = q.text.replace(/[\u0000-\u001f\u007f-\u009f]/g, '').trim() || null;
      }
      let wanted: Set<string> | null = null;
      if (q.calendarIds !== undefined) {
        if (!Array.isArray(q.calendarIds) || q.calendarIds.length > 20) throw new BridgeError('invalid_input', { field: 'calendarIds' });
        wanted = new Set(q.calendarIds.map((id) => encodePathId('k1', decodePathId('k1', id))));
      }
      const qh = await queryHash({ start: q.start, end: q.end, calendarIds: q.calendarIds ?? null, text: q.text ?? null });
      const offset = q.cursor === undefined ? 0 : Number(decodeCursor(q.cursor, 'cal', qh).o);
      return runCalendarCall(deps, sctx, readSpec('calendar_list_events'), listEventsOp(env, { start, end, limit, text, wanted, offset, qh }));
    },

    async getEvent(eventId: EventId, recurrenceId?: string): Promise<EventDetail> {
      require('calendar.read');
      return runCalendarCall(deps, sctx, readSpec('calendar_get_event'), getEventOp(env, eventId, recurrenceId));
    },

    async createEvent(i): Promise<CalendarWriteResult> {
      require('calendar.write');
      if (i === null || typeof i !== 'object') throw new BridgeError('invalid_input', { field: 'summary' });
      // Typed input only → the complete body (pure; fails before any network I/O). It validates and applies the attendee
      // gate together, so the policy is resolved just before it.
      const policy = writePolicy();
      const built = buildNewEvent(i, ctx());
      return runCalendarCall(deps, sctx, writeSpec('calendar_create_event', policy), createEventOp(env, built, i.calendarId));
    },

    async updateEvent(i): Promise<CalendarWriteResult> {
      require('calendar.write');
      const etag = checkEtag(i?.etag);
      if (i.scope !== 'this' && i.scope !== 'all') throw new BridgeError('invalid_input', { field: 'scope' });
      const changes: EventFields = i.changes;
      if (changes === null || typeof changes !== 'object') throw new BridgeError('invalid_input', { field: 'changes' });
      const policy = writePolicy();
      const checked: CheckedUpdate = {
        eventId: i.eventId, etag, scope: i.scope, changes, ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}),
      };
      return runCalendarCall(deps, sctx, writeSpec('calendar_update_event', policy, i.eventId), updateEventOp(env, checked));
    },

    async deleteEvent(i): Promise<CalendarWriteResult> {
      require('calendar.write');
      const etag = checkEtag(i?.etag);
      if (i.scope !== 'this' && i.scope !== 'all') throw new BridgeError('invalid_input', { field: 'scope' });
      if (i.scope === 'this' && i.recurrenceId === undefined) throw new BridgeError('invalid_input', { field: 'recurrenceId' });
      const policy = writePolicy();
      const checked: CheckedDelete = i.scope === 'this'
        ? { eventId: i.eventId, etag, scope: 'this', recurrenceId: i.recurrenceId! }
        : { eventId: i.eventId, etag, scope: 'all', ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}) };
      return runCalendarCall(deps, sctx, writeSpec('calendar_delete_event', policy, i.eventId), deleteEventOp(env, checked));
    },

    async respond(i): Promise<CalendarWriteResult> {
      require('calendar.write');
      const etag = checkEtag(i?.etag);
      if (i.response !== 'accepted' && i.response !== 'declined' && i.response !== 'tentative') throw new BridgeError('invalid_input', { field: 'response' });
      const policy = writePolicy();
      const checked: CheckedRespond = {
        eventId: i.eventId, etag, response: i.response, ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}),
      };
      return runCalendarCall(deps, sctx, writeSpec('calendar_respond', policy, i.eventId), respondOp(env, checked));
    },
  };
}
