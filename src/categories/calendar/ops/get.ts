// calendar_get_event as a category operation (GATEWAY-CONTRACTS C§23.1): the old service's getEvent (src/calendar/service.ts
// at commit e06082c, kept as test/oracle/calendar-service-head.ts) from its first CalDAV call on, over the checked calendar
// connector. CATEGORY code.
//
// What changed in the move, and nothing else: `caldav.getHome()` plus eventLocation (decode, resolveResourcePath 'event',
// parentCollection) is conn.containerOf(path), the probe's info is computed here from the connector's entry as the old
// CalDav.probeCalendar computed it, `caldav.getEvent(home, path)` is conn.snapshot(path) whose body and tag this call's
// context recorded, and toDetail is the presenter's.
import { BridgeError } from '../../../core/errors';
import { decodePathId, encodePathId, type CalendarId, type EventId } from '../../../core/ids';
import type { EventDetail } from '../../../core/services';
import type { CalendarOperation } from '../../../gateway/calendar-call';
import { findInstance, masterOccurrence, parseIcs, withZones } from '../../../protocols/ical/recurrence';
import { presentCalendars, presentDetail } from '../present/icloud';
import type { CalendarOpsEnv } from './list';

function yearOf(ms: number): number {
  return new Date(ms).getUTCFullYear();
}

/** The path a client's `e1.` id names, or '' when it does not decode (decodePathId's invalid_input), so that the
 *  connector raises the invalid-id error after the home acquisition, where the old eventLocation raised it. */
function eventPathOrEmpty(eventId: EventId): string {
  try {
    return decodePathId('e1', eventId);
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'invalid_input') return '';
    throw e;
  }
}

/**
 * The event's parent collection (containerOf, which acquires the home and validates the path; the id is decoded BEFORE the
 * call and '' is passed for an id that does not decode, so the connector raises its invalid_input{eventId} after the home
 * acquisition, as today), a fresh probe of that collection and its info (for `writable`), the snapshot GET, then, from
 * the recorded body and tag (ctx.snapshotText(), snapshotOf()), the master or the occurrence `recurrenceId` names inside
 * withZones over the years around deps.now() and the occurrence's year (not_found when there is none), built by the
 * presenter with the event's calendar id and the recorded tag. A snapshot recorded without a tag (the GET carried none)
 * is not an error for a read: the tag is then null, as the old getEvent returned it. The text is exactly the string the
 * transport returned for the GET (ctx.snapshotText()).
 *
 * The probe's info is the old CalDav.probeCalendar's tail: the entry with the REQUESTED path (`{ ...e, path }`) through
 * toCalendarInfos, the info whose id is the requested path's (not_found otherwise). The clock is read once, after the
 * parse, as today. No snapshot recorded after a successful GET (a core defect) is the bare internal error.
 */
export function getEventOp(env: CalendarOpsEnv, eventId: EventId, recurrenceId?: string): CalendarOperation<EventDetail> {
  return async (ctx, conn) => {
    const { cfg } = env;
    const ownerTz = cfg.timeZone;
    const path = eventPathOrEmpty(eventId);
    const calendarPath = await conn.containerOf(path);
    const entry = await conn.probeCalendar(calendarPath);
    const info = presentCalendars([{ ...entry, local: calendarPath }], cfg).find((c) => c.id === encodePathId('k1', calendarPath));
    if (info === undefined) throw new BridgeError('not_found');
    await conn.snapshot(path);
    const snap = ctx.snapshotOf();
    const ics = ctx.snapshotText();
    if (snap === null || ics === null) throw new BridgeError('internal');
    const root = parseIcs(ics);
    const y = yearOf(env.now());
    const ridYear = recurrenceId === undefined ? y : Number(recurrenceId.slice(0, 4)) || y;
    return withZones(root, { fromYear: Math.min(y, ridYear) - 1, toYear: Math.max(y, ridYear) + 1 }, () => {
      const occ = recurrenceId === undefined ? masterOccurrence(root, ownerTz) : findInstance(root, recurrenceId, ownerTz);
      if (occ === null) throw new BridgeError('not_found');
      return presentDetail(occ, { eventId, calendarId: encodePathId('k1', calendarPath) as CalendarId, etag: snap.etag, writable: info.writable, cfg });
    });
  };
}
