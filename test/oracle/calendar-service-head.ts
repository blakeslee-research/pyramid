// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/calendar/service.ts as it was at commit e06082c (D4c-mail-4; blob
// 4097e39dcc0d9f4dae2eef79301371c6d6a7eb05), the last version of the calendar service before it became a facade over the
// calendar call entry, the calendar category operations and the CalDAV connectors. Only the relative import specifiers
// differ from that file: they resolve from test/oracle/, and the three modules frozen beside it (src/calendar/caldav.ts,
// src/protocols/dav/client.ts, src/protocols/dav/discovery.ts) are imported as their frozen copies instead of the tree's;
// every other byte below the end marker is the original. test/unit/oracle/calendar-heads.test.ts pins it: it strips this
// header, undoes the specifier change, and compares the result with the sha256 of
// `git show e06082c:src/calendar/service.ts`; any edit to the body fails it. The same test pins the sha256 of every tree
// module this copy and its three siblings still share with the facade (CALENDAR_SHARED_MODULES), so an edit of shared code
// cannot silently change both sides of the comparison.
//
// What it is for: the 'today' side of the calendar comparison tests. They drive this service and the facade
// (src/calendar/service.ts) through identical CalDAV and state worlds and compare everything observable. It is test code:
// nothing under src/ may import it (the pin test checks that no file under src/ imports anything under test/).
//
// When it goes: delete it, its three siblings and the comparison tests together when the tool-surface phase (P6) replaces
// the legacy tool behaviour these copies define.
// ===== end of the oracle header; below: src/calendar/service.ts at e06082c, byte for byte except relative import specifiers =====
// CalendarService (DESIGN §6.7, §6.9, §9.4, §9.7; SEC-20, SEC-22, SEC-28, SEC-38, SEC-42, SEC-43, SEC-47).
// No Workers-runtime imports (the Node integration tests load this module); egress is reached only through
// DavClient. The constructor does no I/O.
//
// Every write follows the same order, failing closed at each step:
//   validate typed input (no raw ICS is ever accepted) → fresh Depth-0 probe of the target calendar →
//   checkCalendarWrite (read-only / shared) → [GET + etag check + rule 3 over every VEVENT] → build/modify →
//   assertParticipants on the exact bytes to be PUT → quotas → backup of the previous body (failure = no write) →
//   PUT/DELETE with If-None-Match / If-Match.
import type { DailyCap } from '../../src/core/config';
import type { AppDeps, ServiceContext } from '../../src/core/context';
import { secretFingerprint } from '../../src/core/secrets';
import { BridgeError } from '../../src/core/errors';
import { sameEtagVersion } from '../../src/core/etag';
import { checkCalendarWrite, type AttendeeGate, type GateView } from '../../src/core/gate';
import { capFor, type EffectivePolicy } from '../../src/core/policy';
import { requireBindingPolicy } from '../../src/config/binding-policy';
import { decodeCursor, decodePathId, encodeCursor, encodePathId, queryHash, type CalendarId, type EventId } from '../../src/core/ids';
import { LIMITS } from '../../src/core/limits';
import type { DailyQuotaKey } from '../../src/core/state';
import type {
  CalendarInfo, CalendarService, CalendarWriteResult, EventDetail, EventFields, EventInstance, ListEventsQuery, Page,
} from '../../src/core/services';
import { DavClient } from './dav-client-head';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../src/gateway/account-state';
import { discoverHome, withHome, type DavHome } from './dav-discovery-head';
import { resolveResourcePath } from '../../src/protocols/dav/href';
import { CalDav, parentCollection, toCalendarInfos } from './calendar-caldav-head';
import { assertParticipants, buildNewEvent, editEvent, existingParticipantsGate, matchesText, parseTimeIn, toDetail, toInstance, type BuildContext, type EditRequest } from '../../src/protocols/ical/ical-map';
import { expandInWindow, findInstance, masterOccurrence, newExpansionBudget, newZoneBudget, parseIcs, withZones } from '../../src/protocols/ical/recurrence';

const DAY_MS = 86_400_000;
const MAX_INSTANCES = 10_000;
const OUTCOME_HINT = 'Fetch the event or list that time range before retrying.';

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

function yearOf(ms: number): number {
  return new Date(ms).getUTCFullYear();
}

function checkEtag(v: unknown): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > 256 || /[\u0000-\u001f\u007f]/.test(v)) {
    throw new BridgeError('invalid_input', { field: 'etag' });
  }
  return v;
}

export function createCalendarService(deps: AppDeps, sctx: ServiceContext): CalendarService {
  const { cfg, state } = deps;
  const log = sctx.log;
  const cid = sctx.correlationId;
  const dav = new DavClient({ egress: deps.egress, service: 'caldav',
    circuit: davCircuitPort(state, LEGACY_ACCOUNT, () => secretFingerprint(deps.env, 'APPLE_APP_PASSWORD')), log, sctx });
  const caldav = new CalDav(dav, () => discoverHome(dav, 'caldav', state));
  const ownerTz = cfg.timeZone;
  /**
   * The calendar binding's effective policy (GATEWAY-DESIGN §8), resolved once per instance. Called by every write
   * after input validation and before any I/O: no policy → internal{policy_unavailable}, read-only →
   * disabled{read_only}, and nothing is written. Reads never call it.
   */
  let resolvedPolicy: EffectivePolicy | null = null;
  function writePolicy(): EffectivePolicy {
    if (resolvedPolicy === null) resolvedPolicy = requireBindingPolicy(deps, 'calendar');
    return resolvedPolicy;
  }
  /** The gate rules' input: the policy's allowlist and draft-only flag, and the owner's own addresses (identity). */
  const gateView = (): GateView => ({ policy: writePolicy(), selfAddresses: cfg.selfAddresses });
  const ctx = (): BuildContext => ({ cfg, nowMs: deps.now(), gate: gateView() });

  function require(family: 'calendar.read' | 'calendar.write'): void {
    if (cfg.dav === null || cfg.effective[family] !== true) throw new BridgeError('disabled');
  }

  /** State calls throw only BridgeError. */
  async function st<T>(f: () => Promise<T>): Promise<T> {
    try {
      return await f();
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      throw new BridgeError('internal');
    }
  }

  /**
   * One unit of a daily cap. A configured cap fails closed (a DO failure → internal); with no cap (null) the write is
   * only counted, and a failure to count is logged and never blocks it.
   */
  async function consume(key: DailyQuotaKey, limit: DailyCap): Promise<void> {
    if (limit === null) {
      try {
        await state.countQuota(key, 1);
      } catch (e) {
        log.warn('quota', { cid, reason: key, decision: 'count_failed', errName: e instanceof Error ? e.constructor.name : typeof e });
      }
      return;
    }
    const r = await st(() => state.consumeQuota(key, 1, limit, 'utc-day'));
    if (!r.allowed) {
      log.warn('quota', { cid, reason: key, count: r.used });
      throw new BridgeError('daily_cap_reached', { limit: r.limit });
    }
  }

  /** SEC-47: the previous body is stored before any overwrite or delete; failure → nothing is written. */
  async function backup(op: 'update' | 'delete', target: EventId, body: string): Promise<number> {
    if (body.length > LIMITS.maxBackupChars) throw new BridgeError('too_large', { reason: 'backup_too_large' });
    try {
      return await state.putBackup({ cid, kind: 'event', target, op, body });
    } catch {
      log.error('upstream', { cid, reason: 'backup_failed' });
      throw new BridgeError('internal', { reason: 'backup_failed' });
    }
  }

  function logGate(g: AttendeeGate, op: string): void {
    log.info('gate', { cid, decision: g.decision === 'refused' ? `refused:${g.reason}` : g.decision, reason: op });
  }

  /** §6.9 rule 5 on a fresh probe; probe errors propagate (nothing is written). */
  async function probeWritable(home: DavHome, calendarPath: string): Promise<CalendarInfo> {
    const info = await caldav.probeCalendar(home, calendarPath, cfg);
    const check = checkCalendarWrite(cfg, info);
    if (!check.ok) {
      log.warn('gate', { cid, decision: check.code === 'readonly_calendar' ? 'readonly' : 'refused:shared_calendar', reason: 'calendar_write' });
      if (check.code === 'readonly_calendar') throw new BridgeError('readonly_calendar');
      throw new BridgeError('gate_refused', { reason: check.reason });
    }
    return info;
  }

  function assertBody(ics: string, expected: ReadonlySet<string>): string {
    const body = finalBody(ics);
    try {
      assertParticipants(body, expected);
    } catch (e) {
      log.error('gate', { cid, decision: 'refused:participant_mismatch', reason: 'assert_participants' });
      throw e;
    }
    return body;
  }

  async function withOutcomeHint<T>(f: () => Promise<T>): Promise<T> {
    try {
      return await f();
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'outcome_unknown') throw new BridgeError('outcome_unknown', { hint: OUTCOME_HINT });
      throw e;
    }
  }

  function eventLocation(home: DavHome, eventId: EventId): { path: string; calendarPath: string } {
    const path = decodePathId('e1', eventId);
    resolveResourcePath(home, path, 'event');
    return { path, calendarPath: parentCollection(path) };
  }

  /**
   * Steps 1–2 of §9.7 "Update": probe + writability, then GET with the etag check. The client's etag must name the
   * same version as the GET's (RFC 9110 weak comparison, D4c-0a); the returned `etag` is the GET's (strong form),
   * which is what the write sends in If-Match.
   */
  async function readForWrite(eventId: EventId, etag: string): Promise<{ home: DavHome; path: string; original: string; etag: string }> {
    const home = await caldav.getHome();
    const { path, calendarPath } = eventLocation(home, eventId);
    await probeWritable(home, calendarPath);
    const cur = await caldav.getEvent(home, path);
    if (cur.etag === null) throw new BridgeError('upstream_unavailable', { reason: 'etag_missing' });
    if (!sameEtagVersion(cur.etag, etag)) throw new BridgeError('conflict');
    return { home, path, original: cur.ics, etag: cur.etag };
  }

  function runEdit(original: string, req: EditRequest, op: string): ReturnType<typeof editEvent> {
    const root = parseIcs(original);
    const y = yearOf(deps.now());
    try {
      return withZones(root, { fromYear: y - 1, toYear: y + 2 }, () => editEvent(root, req, ctx()));
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'gate_refused') log.warn('gate', { cid, decision: `refused:${e.detail.reason ?? ''}`, reason: op });
      throw e;
    }
  }

  /** Assert → quota → backup → PUT with If-Match (shared tail of update, delete-instance and respond). */
  async function commitEdit(eventId: EventId, home: DavHome, path: string, etag: string, original: string,
    out: ReturnType<typeof editEvent>, op: string): Promise<CalendarWriteResult> {
    const body = assertBody(out.ics, out.expected);
    await consume('calendar-writes', capFor(writePolicy(), 'calendar-writes'));
    const backupId = await backup('update', eventId, original);
    const res = await withOutcomeHint(() => caldav.putEvent(home, path, body, etag));
    logGate(out.gate, op);
    return { eventId, etag: res.etag, recurrenceId: out.recurrenceId, gate: out.gate, backupId };
  }

  return {
    async listCalendars(): Promise<CalendarInfo[]> {
      require('calendar.read');
      const entries = await withHome(dav, 'caldav', state, (h) => caldav.listCalendarsAt(h));
      return toCalendarInfos(entries, cfg);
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

      const { home, infos } = await withHome(dav, 'caldav', state, async (h) => ({ home: h, infos: toCalendarInfos(await caldav.listCalendarsAt(h), cfg) }));
      const cals = wanted === null ? infos : infos.filter((c) => wanted!.has(c.id));
      if (wanted !== null && cals.length !== wanted.size) throw new BridgeError('not_found');

      const window = { fromYear: yearOf(start.ms), toYear: yearOf(end.ms) };
      const all: { inst: EventInstance; startMs: number }[] = [];
      let limitHits = 0;
      let skipped = 0;
      // D-1 / P-1: one work budget and one zone budget for the whole listing; series and zones beyond them are
      // skipped (reported in `skipped` and logged by reason), never iterated.
      const budget = newExpansionBudget();
      const zoneBudget = newZoneBudget();
      const seriesSkips = new Map<string, number>();
      const zoneSkips = new Map<string, number>();
      const bump = (m: Map<string, number>, reason: string): void => { m.set(reason, (m.get(reason) ?? 0) + 1); };
      for (const cal of cals) {
        const calPath = decodePathId('k1', cal.id);
        let resources;
        try {
          resources = await caldav.queryEvents(home, calPath, start.ms, end.ms);
        } catch (e) {
          if (e instanceof BridgeError && e.code === 'not_found') continue;   // calendar vanished meanwhile
          throw e;
        }
        for (const r of resources) {
          try {
            const root = parseIcs(r.ics);
            const eventId = encodePathId('e1', r.path);
            withZones(root, window, () => {
              const opts = { ownerTz, onLimit: () => { limitHits++; }, onSkip: (reason: string) => bump(seriesSkips, reason), budget };
              for (const occ of expandInWindow(root, start.ms, end.ms, opts)) {
                if (text !== null && !matchesText(occ.item, text)) continue;
                if (all.length >= MAX_INSTANCES) break;
                all.push({ inst: toInstance(occ, { eventId, calendarId: cal.id, etag: r.etag, writable: cal.writable, cfg }), startMs: occ.startMs });
              }
            }, { zoneBudget, onZoneSkip: (reason) => bump(zoneSkips, reason) });
          } catch (e) {
            if (e instanceof BridgeError && e.code !== 'upstream_unavailable' && e.code !== 'invalid_input') throw e;
            skipped++;
          }
        }
      }
      if (skipped > 0) log.warn('upstream', { cid, upstream: 'caldav', reason: 'ical_skipped', count: skipped });
      if (limitHits > 0) log.warn('upstream', { cid, upstream: 'caldav', reason: 'expansion_limit', count: limitHits });
      for (const [reason, count] of seriesSkips) log.warn('upstream', { cid, upstream: 'caldav', reason: `series_skipped:${reason}`, count });
      for (const [reason, count] of zoneSkips) log.warn('upstream', { cid, upstream: 'caldav', reason, count });
      let seriesSkipped = limitHits;
      for (const count of seriesSkips.values()) seriesSkipped += count;
      all.sort((a, b) => a.startMs - b.startMs
        || (a.inst.eventId < b.inst.eventId ? -1 : a.inst.eventId > b.inst.eventId ? 1 : 0)
        || ((a.inst.recurrenceId ?? '') < (b.inst.recurrenceId ?? '') ? -1 : (a.inst.recurrenceId ?? '') > (b.inst.recurrenceId ?? '') ? 1 : 0));
      const items = all.slice(offset, offset + limit).map((x) => x.inst);
      const nextCursor = offset + limit < all.length ? encodeCursor({ k: 'cal', q: qh, o: offset + limit }) : null;
      return { items, nextCursor, ...(seriesSkipped > 0 ? { skipped: seriesSkipped } : {}) };
    },

    async getEvent(eventId: EventId, recurrenceId?: string): Promise<EventDetail> {
      require('calendar.read');
      const home = await caldav.getHome();
      const { path, calendarPath } = eventLocation(home, eventId);
      const info = await caldav.probeCalendar(home, calendarPath, cfg);
      const cur = await caldav.getEvent(home, path);
      const root = parseIcs(cur.ics);
      const y = yearOf(deps.now());
      const ridYear = recurrenceId === undefined ? y : Number(recurrenceId.slice(0, 4)) || y;
      return withZones(root, { fromYear: Math.min(y, ridYear) - 1, toYear: Math.max(y, ridYear) + 1 }, () => {
        const occ = recurrenceId === undefined ? masterOccurrence(root, ownerTz) : findInstance(root, recurrenceId, ownerTz);
        if (occ === null) throw new BridgeError('not_found');
        return toDetail(occ, { eventId, calendarId: encodePathId('k1', calendarPath) as CalendarId, etag: cur.etag, writable: info.writable, cfg });
      });
    },

    async createEvent(i): Promise<CalendarWriteResult> {
      require('calendar.write');
      if (i === null || typeof i !== 'object') throw new BridgeError('invalid_input', { field: 'summary' });
      // 1. Typed input only → the complete body (pure; fails before any network I/O). It validates and applies the
      // attendee gate together, so the policy is resolved just before it.
      writePolicy();
      const built = buildNewEvent(i, ctx());
      // 2. Target calendar: the given id, or the default from a listing.
      let home: DavHome;
      let calendarPath: string;
      if (i.calendarId !== undefined) {
        home = await caldav.getHome();
        calendarPath = decodePathId('k1', i.calendarId);
        resolveResourcePath(home, calendarPath, 'calendar');
      } else {
        const listed = await withHome(dav, 'caldav', state, async (h) => ({ h, infos: toCalendarInfos(await caldav.listCalendarsAt(h), cfg) }));
        const def = listed.infos.find((c) => c.isDefault);
        if (def === undefined) throw new BridgeError('invalid_input', { field: 'calendarId' });
        home = listed.h;
        calendarPath = decodePathId('k1', def.id);
      }
      // 3. Fresh probe + rule 5.
      await probeWritable(home, calendarPath);
      // 4. SEC-43 assertion on the exact bytes, then quota, then PUT If-None-Match: *.
      const body = assertBody(built.ics, built.expected);
      await consume('calendar-writes', capFor(writePolicy(), 'calendar-writes'));
      const res = await withOutcomeHint(() => caldav.createEvent(home, calendarPath, built.uid, body));
      logGate(built.gate, 'create');
      return { eventId: encodePathId('e1', res.path), etag: res.etag, recurrenceId: null, gate: built.gate, backupId: null };
    },

    async updateEvent(i): Promise<CalendarWriteResult> {
      require('calendar.write');
      const etag = checkEtag(i?.etag);
      if (i.scope !== 'this' && i.scope !== 'all') throw new BridgeError('invalid_input', { field: 'scope' });
      const changes: EventFields = i.changes;
      if (changes === null || typeof changes !== 'object') throw new BridgeError('invalid_input', { field: 'changes' });
      writePolicy();
      const { home, path, original, etag: current } = await readForWrite(i.eventId, etag);
      const req: EditRequest = { kind: 'update', scope: i.scope, changes, ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}) };
      const out = runEdit(original, req, 'update');
      return commitEdit(i.eventId, home, path, current, original, out, 'update');
    },

    async deleteEvent(i): Promise<CalendarWriteResult> {
      require('calendar.write');
      const etag = checkEtag(i?.etag);
      if (i.scope !== 'this' && i.scope !== 'all') throw new BridgeError('invalid_input', { field: 'scope' });
      if (i.scope === 'this' && i.recurrenceId === undefined) throw new BridgeError('invalid_input', { field: 'recurrenceId' });
      writePolicy();
      const { home, path, original, etag: current } = await readForWrite(i.eventId, etag);
      if (i.scope === 'this') {
        const out = runEdit(original, { kind: 'delete-instance', recurrenceId: i.recurrenceId! }, 'delete');
        return commitEdit(i.eventId, home, path, current, original, out, 'delete');
      }
      // Scope 'all': rule 3 over every VEVENT, then deletes + calendar-writes quotas, backup, DELETE If-Match.
      const root = parseIcs(original);
      let gate: AttendeeGate;
      try {
        gate = existingParticipantsGate(root, gateView());
      } catch (e) {
        if (e instanceof BridgeError && e.code === 'gate_refused') log.warn('gate', { cid, decision: `refused:${e.detail.reason ?? ''}`, reason: 'delete' });
        throw e;
      }
      await consume('deletes', capFor(writePolicy(), 'deletes'));
      await consume('calendar-writes', capFor(writePolicy(), 'calendar-writes'));
      const backupId = await backup('delete', i.eventId, original);
      await withOutcomeHint(() => caldav.deleteEvent(home, path, current));
      logGate(gate, 'delete');
      return { eventId: i.eventId, etag: null, recurrenceId: null, gate, backupId };
    },

    async respond(i): Promise<CalendarWriteResult> {
      require('calendar.write');
      const etag = checkEtag(i?.etag);
      if (i.response !== 'accepted' && i.response !== 'declined' && i.response !== 'tentative') throw new BridgeError('invalid_input', { field: 'response' });
      writePolicy();
      const { home, path, original, etag: current } = await readForWrite(i.eventId, etag);
      const req: EditRequest = { kind: 'respond', response: i.response, ...(i.recurrenceId !== undefined ? { recurrenceId: i.recurrenceId } : {}) };
      const out = runEdit(original, req, 'respond');
      return commitEdit(i.eventId, home, path, current, original, out, 'respond');
    },
  };
}

