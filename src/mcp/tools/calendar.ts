// calendar_* tools (DESIGN §7 tools 9–15). Thin adapters over CalendarService: the attendee gates, the shared-calendar
// probe, assertParticipants, quotas and backups all live in the service; this layer validates, calls and explains.
import type { McpServer } from '@modelcontextprotocol/server';
import type { z } from 'zod';
import type { CalendarWriteResult, EventDetail, EventFields, EventInstance, Page } from '../../core/services';
import {
  CreateEventInput, DeleteEventInput, EmptyInput, EventChanges, GetEventInput, ListEventsInput, normEmail, RespondInput, UpdateEventInput,
} from '../schemas';
import { familyAvailable, READ_ONLY, registerBridgeTool, requireService, writeHints, type ToolDeps } from '../server';
import { defined } from './mail';

type Attendees = { email: string; name?: string | undefined }[] | undefined;

function attendees(a: Attendees): EventFields['attendees'] {
  return a?.map((x) => defined({ email: normEmail(x.email), name: x.name }));
}

function changes(c: z.output<typeof EventChanges>): EventFields {
  return defined({ ...c, attendees: attendees(c.attendees) });
}

/** The write result plus a plain statement of the attendee-gate outcome. */
export type CalendarWriteKind = 'created' | 'updated' | 'deleted' | 'responded';

export function explainCalendarWrite(r: CalendarWriteResult, kind: CalendarWriteKind): CalendarWriteResult & { outcome: string } {
  const g = r.gate;
  const done = kind === 'created' ? 'Created.' : kind === 'updated' ? 'Updated.' : kind === 'deleted' ? 'Deleted.' : 'Response saved.';
  let outcome: string;
  switch (g.decision) {
    case 'allow':
      outcome = kind === 'responded'
        ? `${done} iCloud notifies the organizer.`
        : `${done} iCloud will email invitations or updates to ${g.attendees.length} allowlisted attendee(s).`;
      break;
    case 'stripped':
      outcome = `${done} WITHOUT attendees: ${g.removed.length} attendee(s) not on the owner's allowlist were removed and no invitation was sent. `
        + 'The owner can invite them from Apple Calendar.';
      break;
    case 'refused':
      outcome = `Refused by policy (${g.reason}); nothing was changed.`;
      break;
    default:
      outcome = kind === 'responded' ? `${done} iCloud notifies the organizer.` : `${done} No invitations were sent.`;
  }
  return { ...r, outcome };
}

/**
 * D-1: a plain statement when recurring events could not be expanded (their repeat rule is unsafe or too costly for
 * the bridge), so the model and the owner know something is missing and where to look. Data unchanged.
 */
export function noteUnexpandedListing(p: Page<EventInstance>): Page<EventInstance> & { note?: string } {
  const skipped = p.skipped ?? 0;
  if (skipped === 0 && !p.items.some((i) => i.recurrenceUnexpanded === true)) return p;
  const count = skipped > 0 ? `${skipped} recurring event(s) could not be expanded safely, so some or all of their occurrences are missing here. ` : '';
  return {
    ...p,
    note: `${count}Events marked recurrenceUnexpanded are shown once, as stored, without their other occurrences. Check recurring events in Apple Calendar on a device.`,
  };
}

export function noteUnexpandedEvent(e: EventDetail): EventDetail & { note?: string } {
  if (e.recurrenceUnexpanded !== true) return e;
  return { ...e, note: 'This event repeats, but its repeat rule could not be expanded safely here, so individual occurrences are not available. Check it in Apple Calendar on a device.' };
}

function logGate(t: ToolDeps, tool: string, r: CalendarWriteResult): void {
  t.deps.log.info('gate', { cid: t.scope.correlationId, tool, decision: r.gate.decision, ...(r.gate.decision === 'refused' ? { reason: r.gate.reason } : {}) });
}

const SHARED_HINT = 'Events whose participants are not all allowlisted, and events in protected shared calendars,';

export function registerCalendarTools(server: McpServer, t: ToolDeps): void {
  if (familyAvailable(t, 'calendar.read', 'calendar')) {
    registerBridgeTool(server, t, {
      name: 'calendar_list_calendars', title: 'List calendars',
      description: 'List calendars with ids, names, whether each is shared and whether the bridge may write to it.',
      family: 'calendar.read', annotations: READ_ONLY, input: EmptyInput, write: false,
      run: async () => ({ calendars: await requireService(t, 'calendar').listCalendars() }),
    });
    registerBridgeTool(server, t, {
      name: 'calendar_list_events', title: 'List calendar events',
      description: 'List event instances in a time range of up to 93 days. Recurring events are expanded and each instance has a recurrenceId. Times without a zone use the owner\'s time zone.',
      family: 'calendar.read', annotations: READ_ONLY, input: ListEventsInput, write: false,
      run: async (i) => noteUnexpandedListing(await requireService(t, 'calendar').listEvents(defined({ ...i }))),
    });
    registerBridgeTool(server, t, {
      name: 'calendar_get_event', title: 'Get a calendar event',
      description: 'Full details of an event, or of one instance when recurrenceId is given.',
      family: 'calendar.read', annotations: READ_ONLY, input: GetEventInput, write: false,
      run: async (i) => noteUnexpandedEvent(await (i.recurrenceId === undefined
        ? requireService(t, 'calendar').getEvent(i.eventId)
        : requireService(t, 'calendar').getEvent(i.eventId, i.recurrenceId))),
    });
  }

  if (familyAvailable(t, 'calendar.write', 'calendar')) {
    registerBridgeTool(server, t, {
      name: 'calendar_create_event', title: 'Create a calendar event',
      description: 'Create an event in a writable calendar. Invitations are sent only if every attendee is on the allowlist; otherwise the event is created without attendees and the result lists who was removed. Shared calendars are refused unless the owner enabled them.',
      family: 'calendar.write', annotations: writeHints({ destructive: false, openWorld: true }), input: CreateEventInput, write: true,
      run: async (i) => {
        const { idempotencyKey: _k, ...fields } = i;
        const r = explainCalendarWrite(await requireService(t, 'calendar').createEvent(defined({ ...fields, attendees: attendees(fields.attendees) })), 'created');
        logGate(t, 'calendar_create_event', r);
        return r;
      },
    });
    registerBridgeTool(server, t, {
      name: 'calendar_update_event', title: 'Update a calendar event',
      description: `Change an event. For a recurring event use scope 'this' with a recurrenceId for one instance, or 'all'. Requires the etag from the latest read. ${SHARED_HINT} cannot be changed here.`,
      family: 'calendar.write', annotations: writeHints({ destructive: true, openWorld: true }), input: UpdateEventInput, write: true,
      run: async (i) => {
        const r = explainCalendarWrite(await requireService(t, 'calendar').updateEvent(defined({
          eventId: i.eventId, etag: i.etag, recurrenceId: i.recurrenceId, scope: i.scope, changes: changes(i.changes),
        })), 'updated');
        logGate(t, 'calendar_update_event', r);
        return r;
      },
    });
    registerBridgeTool(server, t, {
      name: 'calendar_delete_event', title: 'Delete a calendar event',
      description: `Delete an event (scope 'all') or one occurrence (scope 'this' with recurrenceId). Requires the etag. A backup is kept for the owner for 30 days. ${SHARED_HINT} cannot be deleted here.`,
      family: 'calendar.write', annotations: writeHints({ destructive: true, openWorld: true }), input: DeleteEventInput, write: true,
      run: async (i) => {
        const r = explainCalendarWrite(await requireService(t, 'calendar').deleteEvent(defined({
          eventId: i.eventId, etag: i.etag, recurrenceId: i.recurrenceId, scope: i.scope,
        })), 'deleted');
        logGate(t, 'calendar_delete_event', r);
        return r;
      },
    });
    registerBridgeTool(server, t, {
      name: 'calendar_respond', title: 'Respond to an invitation',
      description: 'Accept, decline or tentatively accept an invitation. Allowed only when the organizer is on the allowlist; iCloud then notifies the organizer.',
      family: 'calendar.write', annotations: writeHints({ destructive: false, openWorld: true }), input: RespondInput, write: true,
      run: async (i) => {
        const r = explainCalendarWrite(await requireService(t, 'calendar').respond(defined({
          eventId: i.eventId, etag: i.etag, recurrenceId: i.recurrenceId, response: i.response,
        })), 'responded');
        logGate(t, 'calendar_respond', r);
        return r;
      },
    });
  }
}
