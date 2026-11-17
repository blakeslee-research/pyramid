// The calendar category's hooks (GATEWAY-CONTRACTS C§2.1 CategoryHooks; C§23). CATEGORY code; pure;
// no value import of the category kit. Everything here is deep-frozen plain data or a function.
import { freeze } from '../../core/intrinsics';
import type { CalendarCapability, CategoryHooks } from '../../gateway/contract';
import { icsParticipantsInspector } from './inspect';

/**
 * outbound: every calendar write tool records an `attendee` decision (iCloud sends the invitations, responses and
 * cancellations when it receives the PUT or DELETE; the inspector re-checks the bytes). backup: `snapshot` for the three
 * tools that overwrite or delete an existing event (the call context stores this call's recorded GET before the write),
 * none for create (it never overwrites: `If-None-Match: *`). A whole-event delete (scope `all`) records the same `attendee`
 * decision shape as the other writes, mode `write` (its DELETE carries no body and no inspector, so nothing reads it, but
 * the decision is recorded as for every write). protectedRoles: none (calendars have no roles). inspectors:
 * `ics-participants`. No `validate` hook: the D-1 recurrence guard already runs inside buildNewEvent and editEvent
 * (src/protocols/ical/ical-map.ts), and a second validateRrule would change nothing but cost.
 */
export const calendarHooks: CategoryHooks<CalendarCapability> = freeze({
  protectedRoles: freeze({}),
  outbound: freeze({
    calendar_create_event: 'attendee' as const,
    calendar_update_event: 'attendee' as const,
    calendar_delete_event: 'attendee' as const,
    calendar_respond: 'attendee' as const,
  }),
  backup: freeze({
    calendar_create_event: 'none' as const,
    calendar_update_event: 'snapshot' as const,
    calendar_delete_event: 'snapshot' as const,
    calendar_respond: 'snapshot' as const,
  }),
  inspectors: freeze({ 'ics-participants': icsParticipantsInspector }),
});
