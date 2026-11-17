// The four calendar write tools as category operations (GATEWAY-CONTRACTS C§23.1, C§23.4): the old service's createEvent,
// updateEvent, deleteEvent and respond, with the shared readForWrite and commitEdit, from their first CalDAV call on
// (src/calendar/service.ts at commit e06082c, kept as test/oracle/calendar-service-head.ts), over the checked calendar
// connector. CATEGORY code. The old `consume` is ctx.quota, `backup` is ctx.backup, and the body and tag a write starts
// from are this call's core-recorded snapshot (ctx.snapshotText(), ctx.snapshotOf().etag, SEC-86), never a connector's
// return value.
//
// The collection rule. Before a write that starts from a snapshot (update, delete, respond) the operation checks, before
// ctx.outbound and before any quota charge, that `ctx.snapshotOf().collection + '/'` equals, raw and byte for byte (no
// decoding, no case folding), the collection path that `containerOf` returned for the event and that was given to
// `probeCalendar`; any difference is the bare internal error (no detail, no log line of its own). (The core binds a later
// write to the same collection, host, item and owner; this check ties the snapshot to the calendar that was probed for
// writability.)
//
// The outbound decision. The operation records ctx.outbound({kind: 'attendee', mode, allowed, notify}) with `allowed` the
// exact set assertParticipants was given, `mode` 'respond' for respond and 'write' otherwise, and `notify` true when a
// participant other than self remains. A whole-event delete (scope 'all') records the SAME decision shape, mode 'write',
// with `allowed` the attendees of the gate's `allow` decision (empty for any other decision) and `notify` true exactly
// for an `allow` decision; it is recorded after the gate check and before ctx.quota, as for the other writes.
//
// Ids. A client's `e1.`/`k1.` id is decoded (decodePathId) BEFORE containerOf, probeCalendar or any other path method of
// the connector is called, and an id that does not decode is passed as the empty string: the connector then raises the
// invalid-id error (invalid_input{eventId} or {calendarId}) after the home acquisition, exactly as the old code did. The
// operation never raises it itself.
//
// Backup operation names. ctx.backup is called with 'update' for every write that PUTs (update, respond, and the deletion
// of ONE occurrence, which is an edit committed like an update) and with 'delete' only for the deletion of a whole event.
//
// The order of every write, as the old service ran it (a step that fails ends the call; nothing after it happens):
//   create:  [listCalendars, the default calendar] · probeCalendar · checkCalendarWrite · finalBody + assertParticipants ·
//            outbound · quota(calendar-writes) · createEvent (withOutcomeHint) · the gate line · the address check (the
//            `local` the connector returned must be exactly the calendar path + the new UID + '.ics', else the bare
//            internal error; it adds no request and no line)
//   update, delete one occurrence, respond:  readForWrite (containerOf · probeCalendar · checkCalendarWrite · snapshot ·
//            tag checks · the collection rule) · parse · clock · editEvent inside withZones (clock again; a gate refusal
//            logged) · commitEdit (finalBody + assertParticipants · outbound · quota(calendar-writes) · backup('update') ·
//            putEvent (withOutcomeHint) · the gate line)
//   delete a whole event:  readForWrite · parse · existingParticipantsGate (a refusal logged) · outbound ·
//            quota(deletes) · quota(calendar-writes) · backup('delete') · deleteEvent (withOutcomeHint) · the gate line
// An optional write method the connector lacks is unsupported{capability_missing}, before anything else (the mail
// category's rule; both CalDAV connectors have all three, so it never fires for them).
import { BridgeError } from '../../../core/errors';
import { sameEtagVersion } from '../../../core/etag';
import { checkCalendarWrite, type AttendeeGate } from '../../../core/gate';
import { decodePathId, encodePathId, type CalendarId, type EventId, type RecurrenceId } from '../../../core/ids';
import type { CalendarInfo, CalendarWriteResult, EventFields } from '../../../core/services';
import type { CalendarCallContext, CalendarOperation } from '../../../gateway/calendar-call';
import type { Checked, OutboundDecision, ToolLog, ToolLogDecision, ToolLogReason } from '../../../gateway/contract';
import {
  assertParticipants, editEvent, existingParticipantsGate, type BuildContext, type BuiltEvent, type EditOutcome, type EditRequest,
} from '../../../protocols/ical/ical-map';
import { parseIcs, withZones } from '../../../protocols/ical/recurrence';
import type { CalendarConnector } from '../dto';
import { presentCalendars } from '../present/icloud';
import type { CalendarOpsEnv } from './list';

/** calendar_update_event's input as the facade checked it (the old updateEvent before its first CalDAV call). */
export interface CheckedUpdate {
  /** The client's `e1.` id as given: decoded by the operation before containerOf is called ('' when it does not decode,
   *  so the connector raises invalid_input{eventId} after the home acquisition, as readForWrite did), and the backup
   *  target (the spec's `backupTarget`; ctx.backup refuses a target that does not decode to the snapshot's path). */
  readonly eventId: EventId;
  /** checkEtag(i.etag): 1 to 512 characters (D6b: was 256), no control character; compared with the snapshot's tag (sameEtagVersion). */
  readonly etag: string;
  /** As given (editEvent validates it). */
  readonly recurrenceId?: RecurrenceId;
  readonly scope: 'this' | 'all';
  /** A non-null object (editEvent validates its fields). */
  readonly changes: EventFields;
}

/** calendar_delete_event's input as the facade checked it: scope 'this' carries a recurrence id (invalid_input{recurrenceId}
 *  otherwise, in the facade); with scope 'all' a given recurrence id is ignored, as today. */
export type CheckedDelete =
  | { readonly eventId: EventId; readonly etag: string; readonly scope: 'this'; readonly recurrenceId: RecurrenceId }
  | { readonly eventId: EventId; readonly etag: string; readonly scope: 'all'; readonly recurrenceId?: RecurrenceId };

/** calendar_respond's input as the facade checked it. */
export interface CheckedRespond {
  readonly eventId: EventId;
  readonly etag: string;
  readonly recurrenceId?: RecurrenceId;
  readonly response: 'accepted' | 'declined' | 'tentative';
}

// =====================================================================================================================
// The old service's helpers, moved

/** withOutcomeHint's hint (the old service's OUTCOME_HINT). */
const OUTCOME_HINT = 'Fetch the event or list that time range before retrying.';

type CheckedCalendarConnector = Checked<CalendarConnector>;
type With<M extends 'createEvent' | 'putEvent' | 'deleteEvent'> = CheckedCalendarConnector & { readonly [K in M]-?: NonNullable<CalendarConnector[K]> };

function yearOf(ms: number): number {
  return new Date(ms).getUTCFullYear();
}

/** The connector with its optional write method `m`, or unsupported{capability_missing} before anything is sent. */
function requireMethod<M extends 'createEvent' | 'putEvent' | 'deleteEvent'>(conn: CheckedCalendarConnector, m: M): With<M> {
  if (typeof conn[m] !== 'function') throw new BridgeError('unsupported', { reason: 'capability_missing' });
  return conn as With<M>;
}

/** The path a client's `k1.`/`e1.` id names, or '' when it does not decode (decodePathId's invalid_input): the connector
 *  then raises the invalid-id error after the home acquisition, where the old code raised it. */
function pathOrEmpty(kind: 'k1' | 'e1', id: string): string {
  try {
    return decodePathId(kind, id);
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'invalid_input') return '';
    throw e;
  }
}

/** The old ctx(): the build context with the clock read and then the gate's view, in that order. */
function buildContext(env: CalendarOpsEnv): BuildContext {
  return { cfg: env.cfg, nowMs: env.now(), gate: env.gate() };
}

/** The old logGate. */
function logGate(log: ToolLog, g: AttendeeGate, op: ToolLogReason): void {
  log.line({ level: 'info', event: 'gate', decision: g.decision === 'refused' ? `refused:${g.reason}` : g.decision, reason: op });
}

/** §6.9 rule 5 on a fresh probe (the old probeWritable); probe errors propagate (nothing is written). The info is the old
 *  CalDav.probeCalendar's tail: the entry with the requested path through toCalendarInfos, the info of that path. */
async function probeWritable(env: CalendarOpsEnv, log: ToolLog, conn: CheckedCalendarConnector, calendarPath: string): Promise<CalendarInfo> {
  const entry = await conn.probeCalendar(calendarPath);
  const info = presentCalendars([{ ...entry, local: calendarPath }], env.cfg).find((c) => c.id === encodePathId('k1', calendarPath));
  if (info === undefined) throw new BridgeError('not_found');
  const check = checkCalendarWrite(env.cfg, info);
  if (!check.ok) {
    log.line({ level: 'warn', event: 'gate', decision: check.code === 'readonly_calendar' ? 'readonly' : 'refused:shared_calendar', reason: 'calendar_write' });
    if (check.code === 'readonly_calendar') throw new BridgeError('readonly_calendar');
    throw new BridgeError('gate_refused', { reason: check.reason });
  }
  return info;
}

/** SEC-43 on the exact bytes to be written (the old assertBody): finalBody, then assertParticipants; a mismatch is logged. */
function assertBody(env: CalendarOpsEnv, log: ToolLog, ics: string, expected: ReadonlySet<string>): string {
  const body = env.finalBody(ics);
  try {
    assertParticipants(body, expected);
  } catch (e) {
    log.line({ level: 'error', event: 'gate', decision: 'refused:participant_mismatch', reason: 'assert_participants' });
    throw e;
  }
  return body;
}

/** The decision for a body checked by assertParticipants: `allowed` exactly its expected set. */
function bodyDecision(env: CalendarOpsEnv, mode: 'write' | 'respond', expected: ReadonlySet<string>): OutboundDecision {
  const allowed = [...expected];
  return { kind: 'attendee', mode, allowed, notify: allowed.some((k) => !env.cfg.selfAddresses.has(k)) };
}

async function withOutcomeHint<T>(f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'outcome_unknown') throw new BridgeError('outcome_unknown', { hint: OUTCOME_HINT });
    throw e;
  }
}

/**
 * Steps 1–2 of §9.7 "Update" (the old readForWrite): the event's collection (containerOf), the probe and writability, then
 * the snapshot GET with the tag checks. The client's etag must name the same version as the snapshot's (RFC 9110 weak
 * comparison, D4c-0a); the returned `etag` is the snapshot's (strong form), which is what the write sends in If-Match.
 * Then the collection rule (see the header). No snapshot recorded after a successful GET (a core defect) is the bare
 * internal error.
 */
async function readForWrite(env: CalendarOpsEnv, ctx: CalendarCallContext, conn: CheckedCalendarConnector, eventId: EventId, etag: string)
  : Promise<{ path: string; original: string; etag: string }> {
  const path = pathOrEmpty('e1', eventId);
  const calendarPath = await conn.containerOf(path);
  await probeWritable(env, ctx.log, conn, calendarPath);
  await conn.snapshot(path);
  const snap = ctx.snapshotOf();
  const original = ctx.snapshotText();
  if (snap === null || original === null) throw new BridgeError('internal');
  if (snap.etag === null) throw new BridgeError('upstream_unavailable', { reason: 'etag_missing' });
  if (!sameEtagVersion(snap.etag, etag)) throw new BridgeError('conflict');
  if (`${snap.collection}/` !== calendarPath) throw new BridgeError('internal');
  return { path, original, etag: snap.etag };
}

/** The old runEdit: parse, the year from the clock, editEvent inside withZones (whose build context reads the clock again);
 *  a gate refusal of the edit is logged with the operation's name. */
function runEdit(env: CalendarOpsEnv, log: ToolLog, original: string, req: EditRequest, op: ToolLogReason): EditOutcome {
  const root = parseIcs(original);
  const y = yearOf(env.now());
  try {
    return withZones(root, { fromYear: y - 1, toYear: y + 2 }, () => editEvent(root, req, buildContext(env)));
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'gate_refused') log.line({ level: 'warn', event: 'gate', decision: `refused:${e.detail.reason ?? ''}` as ToolLogDecision, reason: op });
    throw e;
  }
}

/** Assert → outbound → quota → backup → PUT with If-Match (the old commitEdit: the shared tail of update, delete-instance
 *  and respond). The backup is always op 'update', as the old commitEdit hardcoded it. */
async function commitEdit(env: CalendarOpsEnv, ctx: CalendarCallContext, conn: With<'putEvent'>, eventId: EventId, path: string, etag: string,
  out: EditOutcome, op: ToolLogReason, mode: 'write' | 'respond'): Promise<CalendarWriteResult> {
  const body = assertBody(env, ctx.log, out.ics, out.expected);
  ctx.outbound(bodyDecision(env, mode, out.expected));
  await ctx.quota('calendar-writes');
  const backupId = await ctx.backup('update');
  const res = await withOutcomeHint(() => conn.putEvent(path, body, etag));
  logGate(ctx.log, out.gate, op);
  return { eventId, etag: res.etag, recurrenceId: out.recurrenceId, gate: out.gate, backupId };
}

// =====================================================================================================================
// The operations

/**
 * calendar_create_event: with `calendarId`, the home and that collection (decoded before probeCalendar is called, '' for an id
 * that does not decode); without, the listing's default calendar (invalid_input{calendarId} when there is none); the fresh
 * probe and checkCalendarWrite; assertParticipants on finalBody(built.ics); the attendee decision; ctx.quota
 * ('calendar-writes'); createEvent with built.uid under withOutcomeHint; the gate line. `built` is buildNewEvent's result,
 * computed by the facade before the call (pure; it draws the UID).
 * The address check: the `local` the connector answers must be exactly the probed calendar's path + built.uid + '.ics'
 * (raw, byte for byte), else the bare internal error (a core defect: the create route is bound to no reading, so a
 * connector could have written into a calendar that was neither probed nor gated). It runs after the gate line, which
 * therefore still records that a write was sent; it adds no request and no line, so for a connector that answers the
 * address it was asked to create nothing observable changes.
 */
export function createEventOp(env: CalendarOpsEnv, built: BuiltEvent, calendarId?: CalendarId): CalendarOperation<CalendarWriteResult> {
  return async (ctx, checked) => {
    const conn = requireMethod(checked, 'createEvent');
    // 2. Target calendar: the given id, or the default from a listing.
    let calendarPath: string;
    if (calendarId !== undefined) {
      calendarPath = pathOrEmpty('k1', calendarId);
    } else {
      const infos = presentCalendars(await conn.listCalendars(), env.cfg);
      const def = infos.find((c) => c.isDefault);
      if (def === undefined) throw new BridgeError('invalid_input', { field: 'calendarId' });
      calendarPath = decodePathId('k1', def.id);
    }
    // 3. Fresh probe + rule 5.
    await probeWritable(env, ctx.log, conn, calendarPath);
    // 4. SEC-43 assertion on the exact bytes, the decision, then quota, then PUT If-None-Match: *.
    const body = assertBody(env, ctx.log, built.ics, built.expected);
    ctx.outbound(bodyDecision(env, 'write', built.expected));
    await ctx.quota('calendar-writes');
    const res = await withOutcomeHint(() => conn.createEvent(calendarPath, built.uid, body));
    logGate(ctx.log, built.gate, 'create');
    if (res.local !== `${calendarPath}${built.uid}.ics`) throw new BridgeError('internal');
    return { eventId: encodePathId('e1', res.local), etag: res.etag, recurrenceId: null, gate: built.gate, backupId: null };
  };
}

/**
 * calendar_update_event: readForWrite (containerOf, probe, checkCalendarWrite, snapshot; no tag → upstream_unavailable
 * {etag_missing}; another version → conflict; then the collection rule above, which every operation that starts from a
 * snapshot applies at the end of readForWrite), editEvent inside withZones (gate refusals logged), then commitEdit:
 * assertParticipants, the attendee decision, ctx.quota('calendar-writes'), ctx.backup('update'), putEvent with the
 * snapshot's tag under withOutcomeHint, the gate line.
 */
export function updateEventOp(env: CalendarOpsEnv, i: CheckedUpdate): CalendarOperation<CalendarWriteResult> {
  return async (ctx, checked) => {
    const conn = requireMethod(checked, 'putEvent');
    const { path, original, etag: current } = await readForWrite(env, ctx, conn, i.eventId, i.etag);
    const req: EditRequest = { kind: 'update', scope: i.scope, changes: i.changes, ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}) };
    const out = runEdit(env, ctx.log, original, req, 'update');
    return commitEdit(env, ctx, conn, i.eventId, path, current, out, 'update', 'write');
  };
}

/**
 * calendar_delete_event: readForWrite; scope 'this' is an edit (delete-instance) committed as for update (so its backup is
 * ctx.backup('update'), not 'delete'); scope 'all':
 * rule 3 over every VEVENT (existingParticipantsGate; refusals logged), the attendee decision (mode 'write', as above),
 * ctx.quota('deletes') then
 * ctx.quota('calendar-writes') (two single charges), ctx.backup('delete'), deleteEvent with the snapshot's tag under
 * withOutcomeHint, the gate line. (The DELETE route carries no body and no inspector.)
 */
export function deleteEventOp(env: CalendarOpsEnv, i: CheckedDelete): CalendarOperation<CalendarWriteResult> {
  return async (ctx, checked) => {
    if (i.scope === 'this') {
      const conn = requireMethod(checked, 'putEvent');
      const { path, original, etag: current } = await readForWrite(env, ctx, conn, i.eventId, i.etag);
      const out = runEdit(env, ctx.log, original, { kind: 'delete-instance', recurrenceId: i.recurrenceId }, 'delete');
      return commitEdit(env, ctx, conn, i.eventId, path, current, out, 'delete', 'write');
    }
    const conn = requireMethod(checked, 'deleteEvent');
    const { path, original, etag: current } = await readForWrite(env, ctx, conn, i.eventId, i.etag);
    // Scope 'all': rule 3 over every VEVENT, then deletes + calendar-writes quotas, backup, DELETE If-Match.
    const root = parseIcs(original);
    let gate: AttendeeGate;
    try {
      gate = existingParticipantsGate(root, env.gate());
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'gate_refused') ctx.log.line({ level: 'warn', event: 'gate', decision: `refused:${e.detail.reason ?? ''}` as ToolLogDecision, reason: 'delete' });
      throw e;
    }
    ctx.outbound({ kind: 'attendee', mode: 'write', allowed: gate.decision === 'allow' ? [...gate.attendees] : [], notify: gate.decision === 'allow' });
    await ctx.quota('deletes');
    await ctx.quota('calendar-writes');
    const backupId = await ctx.backup('delete');
    await withOutcomeHint(() => conn.deleteEvent(path, current));
    logGate(ctx.log, gate, 'delete');
    return { eventId: i.eventId, etag: null, recurrenceId: null, gate, backupId };
  };
}

/** calendar_respond: readForWrite, the respond edit (editEvent; not_found{not_invited} as today), committed as for update
 *  with the attendee decision in mode 'respond'. */
export function respondOp(env: CalendarOpsEnv, i: CheckedRespond): CalendarOperation<CalendarWriteResult> {
  return async (ctx, checked) => {
    const conn = requireMethod(checked, 'putEvent');
    const { path, original, etag: current } = await readForWrite(env, ctx, conn, i.eventId, i.etag);
    const req: EditRequest = { kind: 'respond', response: i.response, ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}) };
    const out = runEdit(env, ctx.log, original, req, 'respond');
    return commitEdit(env, ctx, conn, i.eventId, path, current, out, 'respond', 'respond');
  };
}
