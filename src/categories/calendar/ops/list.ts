// calendar_list_calendars and calendar_list_events as category operations, and the types every calendar operation shares
// (GATEWAY-CONTRACTS C§23.1). CATEGORY code. Each operation is the old service's method body (src/calendar/service.ts at
// commit e06082c, kept as the test oracle test/oracle/calendar-service-head.ts) from its first CalDAV call on, moved
// statement by statement over the checked calendar connector; the facade keeps the family check and the input checks,
// all before the call, as the old service ran them before any I/O.
//
// What changed in the move, and nothing else: `withHome(dav, 'caldav', state, (h) => caldav.listCalendarsAt(h))` is
// conn.listCalendars() (the connector holds the home), `caldav.queryEvents(home, path, …)` is conn.queryEvents(path, …),
// `toCalendarInfos` and `toInstance` are the presenter's (the one place untrusted text is built), and the service's
// `log`/`cid` are the call context's log (ctx.log.line). The listing reads no clock, charges no quota and records nothing in the call context.
import { BridgeError } from '../../../core/errors';
import type { Config } from '../../../core/config';
import type { GateView } from '../../../core/gate';
import { decodePathId, encodeCursor, encodePathId } from '../../../core/ids';
import type { CalendarInfo, EventInstance, Page } from '../../../core/services';
import type { CalendarOperation } from '../../../gateway/calendar-call';
import type { ToolLogReason } from '../../../gateway/contract';
import { matchesText, type NormTime } from '../../../protocols/ical/ical-map';
import { expandInWindow, newExpansionBudget, newZoneBudget, parseIcs, withZones } from '../../../protocols/ical/recurrence';
import type { EventResourceDto } from '../dto';
import { presentCalendars, presentInstance } from '../present/icloud';

/** The old service's MAX_INSTANCES: instances kept per listing before the sort and the page. */
const MAX_INSTANCES = 10_000;
/** Instances one event may add to a listing: above an hourly event over the longest range (93 days), so that no single
 *  invitation (one that repeats every minute, say) can fill the listing and push the owner's other events out. */
const MAX_INSTANCES_PER_EVENT = 2_500;

/** What every calendar operation receives from the facade, besides its checked input. */
export interface CalendarOpsEnv {
  /** The parts of today's Config the operations read: the time zone, the owner's addresses, the writable shared calendars
   *  and the mail identity (BuildContext.cfg). */
  readonly cfg: Pick<Config, 'selfAddresses' | 'timeZone' | 'calendarWriteShared' | 'mail'>;
  /** deps.now, read at exactly the points the old service read it. */
  readonly now: () => number;
  /** The gate rules' input, the old gateView(): the facade's memoized write policy and the owner's own addresses. Called
   *  only where the old service called it (never by a read). */
  readonly gate: () => GateView;
  /** The facade's finalBody (the guarded test seam __setIcsMutatorForTest): applied to a built or edited body just before
   *  assertParticipants, as today. */
  readonly finalBody: (ics: string) => string;
}

/** calendar_list_events' input as the facade checked it (the old listEvents before its first CalDAV call). */
export interface CheckedListQuery {
  /** parseTimeIn(q.start, cfg.timeZone, 'start'). */
  readonly start: NormTime;
  /** parseTimeIn(q.end, cfg.timeZone, 'end'): after start, at most LIMITS.eventRangeMaxDays days later. */
  readonly end: NormTime;
  /** An integer 1..LIMITS.eventsMax. */
  readonly limit: number;
  /** q.text without C0 and C1 controls, trimmed; null when absent or empty after cleaning. */
  readonly text: string | null;
  /** The canonical ids of q.calendarIds (encodePathId('k1', decodePathId('k1', id))), at most 20; null when not given. */
  readonly wanted: ReadonlySet<string> | null;
  /** 0, or the cursor's offset (Number(decodeCursor(q.cursor, 'cal', qh).o)). */
  readonly offset: number;
  /** queryHash({ start: q.start, end: q.end, calendarIds: q.calendarIds ?? null, text: q.text ?? null }), for the next
   *  cursor. */
  readonly qh: string;
}

function yearOf(ms: number): number {
  return new Date(ms).getUTCFullYear();
}

/**
 * calendar_list_calendars: the connector's listing (withHome), then toCalendarInfos with the trusted sharing properties
 * (the only path ported, C§23.11): sorted by order, name and path; `shared` from the properties; `writable` and `isDefault` from
 * cfg.calendarWriteShared. Built by the presenter. This operation writes no `href_skipped` line itself: the connector that
 * parsed the listing reported the skipped entries as a `skip_malformed` event (src/categories/calendar/dto.ts), which the
 * core renders as that line.
 */
export function listCalendarsOp(env: CalendarOpsEnv): CalendarOperation<CalendarInfo[]> {
  return async (_ctx, conn) => {
    const entries = await conn.listCalendars();
    return presentCalendars(entries, env.cfg);
  };
}

/**
 * calendar_list_events: the listing (withHome) and its infos; the `calendarIds` filter (not_found when one is unknown,
 * before any query); per calendar in sorted order one query (a not_found skips that calendar); the expansion under one
 * work budget and one zone budget (the D-1 guard), the text filter, MAX_INSTANCES, the sort, the page and the next
 * cursor; the four listing log lines (`ical_skipped`, `expansion_limit`, `series_skipped:<reason>`, the zone reasons),
 * and `instance_limit`, each with `cid`; `skipped` counts the events that are missing, in whole or in part: unreadable ones,
 * ones cut by an instance cap, and series that were not expanded. Instances are built by the presenter. Each calendar's path is
 * decoded (decodePathId 'k1') before queryEvents is called. The `href_skipped` lines of the listing and of every query are
 * the connector's (see listCalendarsOp), written by the core at the point each response was parsed, which is before the
 * four lines above.
 *
 * Kept exactly as today (C§23.10): the infos are computed from the listing before anything else can fail (a path too
 * long for an id is the bare internal error); within one calendar the resources are parsed and expanded in the server's
 * order, one at a time, right after that calendar's query; an event path too long for an id (encodePathId 'e1') aborts
 * the whole listing with the bare internal error (preserved, C§23.10), as does every other typed error but upstream_unavailable and
 * invalid_input, which, like any untyped error, only count the resource as skipped.
 */
export function listEventsOp(env: CalendarOpsEnv, q: CheckedListQuery): CalendarOperation<Page<EventInstance>> {
  return async (ctx, conn) => {
    const { cfg } = env;
    const { log } = ctx;
    const ownerTz = cfg.timeZone;
    const { start, end, limit, text, wanted, offset, qh } = q;

    const infos = presentCalendars(await conn.listCalendars(), cfg);
    const cals = wanted === null ? infos : infos.filter((c) => wanted.has(c.id));
    if (wanted !== null && cals.length !== wanted.size) throw new BridgeError('not_found');

    const window = { fromYear: yearOf(start.ms), toYear: yearOf(end.ms) };
    const all: { inst: EventInstance; startMs: number }[] = [];
    let limitHits = 0;
    let skipped = 0;
    /** Events with instances left out by the two instance caps. */
    let cut = 0;
    // D-1 / P-1: one work budget and one zone budget for the whole listing; series and zones beyond them are
    // skipped (reported in `skipped` and logged by reason), never iterated.
    const budget = newExpansionBudget();
    const zoneBudget = newZoneBudget();
    const seriesSkips = new Map<string, number>();
    const zoneSkips = new Map<string, number>();
    const bump = (m: Map<string, number>, reason: string): void => { m.set(reason, (m.get(reason) ?? 0) + 1); };
    for (const cal of cals) {
      const calPath = decodePathId('k1', cal.id);
      let resources: readonly EventResourceDto[];
      try {
        resources = await conn.queryEvents(calPath, start.ms, end.ms);
      } catch (e) {
        if (e instanceof BridgeError && e.code === 'not_found') continue;   // calendar vanished meanwhile
        throw e;
      }
      for (const r of resources) {
        try {
          const root = parseIcs(r.ics);
          const eventId = encodePathId('e1', r.local);
          const limitsBefore = limitHits;
          withZones(root, window, () => {
            const opts = { ownerTz, onLimit: () => { limitHits++; }, onSkip: (reason: string) => bump(seriesSkips, reason), budget };
            let own = 0;
            for (const occ of expandInWindow(root, start.ms, end.ms, opts)) {
              if (text !== null && !matchesText(occ.item, text)) continue;
              if (all.length >= MAX_INSTANCES || own >= MAX_INSTANCES_PER_EVENT) {
                if (limitHits === limitsBefore) cut++;   // an event already counted as over its budget is counted once
                break;
              }
              own++;
              all.push({ inst: presentInstance(occ, { eventId, calendarId: cal.id, etag: r.etag, writable: cal.writable, cfg }), startMs: occ.startMs });
            }
          }, { zoneBudget, onZoneSkip: (reason) => bump(zoneSkips, reason) });
        } catch (e) {
          if (e instanceof BridgeError && e.code !== 'upstream_unavailable' && e.code !== 'invalid_input') throw e;
          skipped++;
        }
      }
    }
    if (skipped > 0) log.line({ level: 'warn', event: 'upstream', upstream: 'caldav', reason: 'ical_skipped', count: skipped });
    if (limitHits > 0) log.line({ level: 'warn', event: 'upstream', upstream: 'caldav', reason: 'expansion_limit', count: limitHits });
    // The reasons the expansion reports are the closed lists of ToolLogReason (recurrence.ts onSkip / onZoneSkip).
    for (const [reason, count] of seriesSkips) log.line({ level: 'warn', event: 'upstream', upstream: 'caldav', reason: `series_skipped:${reason}` as ToolLogReason, count });
    for (const [reason, count] of zoneSkips) log.line({ level: 'warn', event: 'upstream', upstream: 'caldav', reason: reason as ToolLogReason, count });
    if (cut > 0) log.line({ level: 'warn', event: 'upstream', upstream: 'caldav', reason: 'instance_limit', count: cut });
    // Everything that is missing from the page counts: unreadable events, cut events and series that were not expanded.
    let seriesSkipped = limitHits + skipped + cut;
    for (const count of seriesSkips.values()) seriesSkipped += count;
    all.sort((a, b) => a.startMs - b.startMs
      || (a.inst.eventId < b.inst.eventId ? -1 : a.inst.eventId > b.inst.eventId ? 1 : 0)
      || ((a.inst.recurrenceId ?? '') < (b.inst.recurrenceId ?? '') ? -1 : (a.inst.recurrenceId ?? '') > (b.inst.recurrenceId ?? '') ? 1 : 0));
    const items = all.slice(offset, offset + limit).map((x) => x.inst);
    const nextCursor = offset + limit < all.length ? encodeCursor({ k: 'cal', q: qh, o: offset + limit }) : null;
    return { items, nextCursor, ...(seriesSkipped > 0 ? { skipped: seriesSkipped } : {}) };
  };
}
