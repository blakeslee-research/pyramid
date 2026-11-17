// The calendar presenter for CalDAV connectors (GATEWAY-CONTRACTS C§23.1; SEC-111). CATEGORY code: the one place a calendar
// result builds untrusted text. It calls the iCalendar mapping (src/protocols/ical/ical-map.ts, unchanged) exactly as the
// old service did (src/calendar/service.ts at commit e06082c, kept as test/oracle/calendar-service-head.ts), and derives
// the calendar infos from the connector's entries as the old toCalendarInfos did (the old CalDAV module,
// src/calendar/caldav.ts at that commit, since deleted; preserved as the frozen copy test/oracle/calendar-caldav-head.ts).
//
// Every object below lists its keys in the old code's order: the rendered JSON follows insertion order. Nothing is
// trimmed, defaulted or normalized on the way: an event without STATUS keeps `status: null` (preserved, C§23.10), because
// toInstance and toDetail are called unchanged. D6b D-FIX-URL: toDetail now gives `url: null` for an empty URL property (it
// gave '' before), so the presenter does too.
import type { Config } from '../../../core/config';
import { encodePathId, type CalendarId } from '../../../core/ids';
import type { CalendarInfo, EventDetail, EventInstance } from '../../../core/services';
import { toDetail, toInstance, type InstanceMeta } from '../../../protocols/ical/ical-map';
import type { Occurrence } from '../../../protocols/ical/recurrence';
import type { CalendarEntryDto } from '../dto';

/** The old byOrderThenName: calendar-order (none sorts last), then the name, then the path, by UTF-16 code units. */
function byOrderThenName(a: CalendarEntryDto, b: CalendarEntryDto): number {
  const oa = a.order ?? Number.MAX_SAFE_INTEGER;
  const ob = b.order ?? Number.MAX_SAFE_INTEGER;
  if (oa !== ob) return oa - ob;
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  return a.local < b.local ? -1 : a.local > b.local ? 1 : 0;
}

/**
 * The old toCalendarInfos with trusted sharing properties (the only path ported, C§23.11): the entries sorted by order (none
 * last), then name, then path; each id encodePathId('k1', local) (the bare internal error for a path too long for an id,
 * as today); `shared` = sharedByProps; `writable` = not read-only and (not shared, or listed in cfg.calendarWriteShared);
 * `isDefault` on the first writable calendar that is not shared.
 */
export function presentCalendars(entries: readonly CalendarEntryDto[], cfg: Pick<Config, 'calendarWriteShared'>): CalendarInfo[] {
  const sorted = [...entries].sort(byOrderThenName);
  const infos = sorted.map((e): CalendarInfo => {
    const id: CalendarId = encodePathId('k1', e.local);
    const shared = e.sharedByProps;
    const writable = !e.readOnly && (!shared || cfg.calendarWriteShared.has(id));
    return { id, name: e.name, color: e.color, readOnly: e.readOnly, shared, writable, isDefault: false };
  });
  const def = infos.find((c) => c.writable && !c.shared);
  if (def !== undefined) def.isDefault = true;
  return infos;
}

/** One occurrence as a listed instance: toInstance(occ, m), as the old listEvents called it. */
export function presentInstance(occ: Occurrence, m: InstanceMeta): EventInstance {
  return toInstance(occ, m);
}

/** The master or one occurrence as an event detail: toDetail(occ, m), as the old getEvent called it. */
export function presentDetail(occ: Occurrence, m: InstanceMeta): EventDetail {
  return toDetail(occ, m);
}
