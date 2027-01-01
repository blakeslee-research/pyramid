// calendar_* tools (DESIGN §7 tools 9–15), D6b stage 2: the tool specs of the calendar category, keyed on {category: 'calendar',
// op} and registered by src/gateway/tools.ts (registerCategoryTools) in the order of CALENDAR_TOOLS. Thin adapters over the
// calendar entry (./entry.ts): the attendee gates, the shared-calendar probe, assertParticipants, quotas and backups all live in
// the entry and the operations; this layer validates, calls and explains.
//
// What the tool layer does for these specs (src/gateway/tools.ts, GATEWAY-DESIGN §9; this file declares, it does not do):
//  - the selectors: `accounts` / `tags` on the two fan-out tools, a required `account` on the four writes; nothing in the
//    descriptions below names an account, a label or a tag (SEC-82): they say "call accounts_list";
//  - ids: the spec's `idFields` are decoded to their legacy form (`k1.`, `e1.`) before `run` / `page` (and an id of another
//    account in a write is refused), and its `outputIds` are encoded to the second format (`k2.<account>.`, `e2.<account>.`)
//    on the way out. The entry and the operations below still receive and return TODAY's first-format ids and today's
//    per-account cursors (D6b plan §1: the id forms and cursors stay inside);
//  - fan-out: `page` serves ONE account (`call.target`) one page from that account's own legacy cursor (`req.position`), the
//    core merges the sources (events by start ascending; calendars are listed per account in target order), shapes
//    `{items, sources, partial, nextCursor}` and sums `skipped`. `calendarIds` limit a listing's targets to their accounts
//    (the core gives each source the ids of its own account);
//  - `account` and `tags` on items and results, and the `p2.` cursor handles.
//
// The account of a call is `call.target` (the binding the core resolved). The icloud account's entry is the request's
// (`call.entry('calendar')`, which the unit tests' entry seam can replace); any other account's entry
// is built here, once per source context.
//
// No value is imported from src/mcp/server.ts: that module imports gateway/tools.ts, which imports this one, so a value read
// at this module's top level would be read before server.ts has evaluated. The annotations are therefore written out here
// (the same four hints, in the same order, as READ_ONLY and writeHints there).
import type { z } from 'zod';
import type { Family } from '../../core/config';
import type { ServiceContext } from '../../core/context';
import type {
  CalendarInfo, CalendarService, CalendarWriteResult, EventDetail, EventFields, EventInstance, Page,
} from '../../core/services';
import type { BridgeAnnotations } from '../../mcp/server';
import {
  CreateEventInput, DeleteEventInput, EmptyInput, EventChanges, GetEventInput, ListEventsInput, normEmail, RespondInput, UpdateEventInput,
} from '../../mcp/schemas';
import { accountDeps, isProviderBinding } from '../../gateway/accounts';
import type { AnyToolSpec, FanoutSpec, SingleSpec, ToolCall } from '../../gateway/tools';
import { createCalendarEntry } from './entry';

/** Drops keys whose value is undefined (keeps service requests minimal). Same as src/mcp/tools/mail.ts `defined`. */
function defined<T extends object>(o: T): T {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;
}

type Attendees = { email: string; name?: string | undefined }[] | undefined;

function attendees(a: Attendees): EventFields['attendees'] {
  return a?.map((x) => defined({ email: normEmail(x.email), name: x.name }));
}

function changes(c: z.output<typeof EventChanges>): EventFields {
  return defined({ ...c, attendees: attendees(c.attendees) });
}

/** The label an outcome sentence names when the call has no target (the synthesized iCloud account's label; owner decision 3). */
const DEFAULT_LABEL = 'iCloud';

/** The calendar program a text names: Apple's for an iCloud account, any other's for the rest (S5a). */
const APPLE_APP = 'Apple Calendar';
const OWN_APP = 'your calendar app';

/** Whether the account of this call is at Apple (iCloud itself, or a further Apple Account): only there do the texts name
 *  Apple Calendar and say what the server emails, which is iCloud's behaviour. */
function isApple(call: ToolCall): boolean {
  return call.target === null || call.target.binding.connector === 'icloud-calendar';
}

/** The label of the account of this call, for outcome sentences (the core sanitized it: SEC-88). */
function labelOf(call: ToolCall): string {
  return call.target?.label ?? DEFAULT_LABEL;
}

/** The write result plus a plain statement of the attendee-gate outcome. */
export type CalendarWriteKind = 'created' | 'updated' | 'deleted' | 'responded';

/**
 * The sentence for a write's outcome. D6b: it names the account's label ("Created in {label}.", "Deleted from {label}.",
 * "{label} will email invitations…"), where it said "iCloud" or nothing before; `label` defaults to the synthesized label.
 * S5a: `apple` false (an account at another provider) promises no email, which only iCloud is known to send, and names no
 * Apple program.
 */
export function explainCalendarWrite(r: CalendarWriteResult, kind: CalendarWriteKind, label: string = DEFAULT_LABEL, apple = true): CalendarWriteResult & { outcome: string } {
  const g = r.gate;
  const done = kind === 'created' ? `Created in ${label}.` : kind === 'updated' ? `Updated in ${label}.`
    : kind === 'deleted' ? `Deleted from ${label}.` : `Response saved in ${label}.`;
  const answered = apple ? `${label} notifies the organizer.` : 'Whether the organizer is notified depends on the calendar server of this account.';
  let outcome: string;
  switch (g.decision) {
    case 'allow':
      outcome = kind === 'responded'
        ? `${done} ${answered}`
        : apple ? `${done} ${label} will email invitations or updates to ${g.attendees.length} allowlisted attendee(s).`
          : `${done} Whether the ${g.attendees.length} allowlisted attendee(s) are emailed invitations or updates depends on the calendar server of this account.`;
      break;
    case 'stripped':
      outcome = `${done} WITHOUT attendees: ${g.removed.length} attendee(s) not on the owner's allowlist were removed and no invitation was sent. `
        + `The owner can invite them from ${apple ? APPLE_APP : OWN_APP}.`;
      break;
    case 'refused':
      outcome = `Refused by policy (${g.reason}); nothing was changed.`;
      break;
    default:
      outcome = kind === 'responded' ? `${done} ${answered}` : `${done} No invitations were sent.`;
  }
  return { ...r, outcome };
}

/**
 * D-1: a plain statement when events are missing from a listing (unreadable, over an instance cap, or with a repeat rule
 * that is unsafe or too costly for the bridge), so the model and the owner know something is missing and where to look. Data unchanged.
 */
export function noteUnexpandedListing(p: Page<EventInstance>): Page<EventInstance> & { note?: string } {
  const skipped = p.skipped ?? 0;
  if (skipped === 0 && !p.items.some((i) => i.recurrenceUnexpanded === true)) return p;
  return { ...p, note: unexpandedNote(skipped) };
}

/** The note text of a listing (the same sentences as noteUnexpandedListing): `skipped` is the sum over the sources. */
export function unexpandedNote(skipped: number, app: string = APPLE_APP): string {
  const count = skipped > 0 ? `${skipped} event(s) could not be read or fully expanded, so they or some of their occurrences are missing here. ` : '';
  return `${count}Events marked recurrenceUnexpanded are shown once, as stored, without their other occurrences. Check ${app} on a device.`;
}

export function noteUnexpandedEvent(e: EventDetail, app: string = APPLE_APP): EventDetail & { note?: string } {
  if (e.recurrenceUnexpanded !== true) return e;
  return { ...e, note: 'This event repeats, but its repeat rule could not be expanded safely here, so individual occurrences are not available. Check it in ' + app + ' on a device.' };
}

function logGate(call: ToolCall, tool: string, r: CalendarWriteResult): void {
  call.deps.log.info('gate', { cid: call.scope.correlationId, tool, decision: r.gate.decision, ...(r.gate.decision === 'refused' ? { reason: r.gate.reason } : {}) });
}

const SHARED_HINT = 'Events whose participants are not all allowlisted, and events in protected shared calendars,';
const ETAG_HINT = 'Requires the etag from the latest read of this event (calendar_get_event or calendar_list_events); if the event changed since, '
  + 'the call fails with a conflict: read it again and retry with the new etag.';

// READ_ONLY and writeHints({ destructive, openWorld }) of src/mcp/server.ts, written out (see the header).
const READ_ONLY: BridgeAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const WRITE_PLAIN: BridgeAnnotations = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true };
const WRITE_DESTRUCTIVE: BridgeAnnotations = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true };

/** The families that list a read or a write tool (some one effective): iCloud's, or (S5a) an account at another provider
 *  with this service; which account may do what is its binding's ops. */
const READ_FAMILIES: readonly Family[] = ['calendar.read', 'other.calendar.read'];
const WRITE_FAMILIES: readonly Family[] = ['calendar.write', 'other.calendar.read'];

/** Entries built here for accounts other than icloud, once per source context (building one does no I/O). */
const OWN_ENTRIES = new WeakMap<ServiceContext, Map<string, CalendarService>>();

/**
 * The calendar entry of this call's account. The icloud account's is today's `requireService(t, 'calendar')`
 * (`call.entry`: built once per request, honouring the entry test seam). Any other account gets its
 * own entry over the call's deps and source context, with that account's circuit and policy.
 */
function entryFor(call: ToolCall): CalendarService {
  const account = call.target?.account ?? 'icloud';
  if (account === 'icloud') return call.entry('calendar');
  let per = OWN_ENTRIES.get(call.sctx);
  if (per === undefined) {
    per = new Map();
    OWN_ENTRIES.set(call.sctx, per);
  }
  let e = per.get(account);
  if (e === undefined) {
    // S5a: an account at another provider runs over its own Config (address, own addresses, shared calendars, switches).
    const deps = call.target !== null && isProviderBinding(call.target) ? accountDeps(call.deps, account) : call.deps;
    e = createCalendarEntry(deps, call.sctx, account);
    per.set(account, e);
  }
  return e;
}

const listCalendars: FanoutSpec<z.output<typeof EmptyInput>, CalendarInfo> = {
  name: 'calendar_list_calendars', title: 'List calendars',
  description: 'List calendars with ids, names, whether each is shared and whether the bridge may write to it. Covers every calendar account you can use '
    + 'unless narrowed with accounts or tags (call accounts_list to see them); each calendar carries its account.',
  category: 'calendar', op: 'read', annotations: READ_ONLY, write: false, input: EmptyInput,
  idFields: [], outputIds: [{ path: 'id', kind: 'calendar' }], legacyFamilies: READ_FAMILIES,
  targeting: 'fanout', merge: { key: 'name', dir: 'asc', compare: 'none' },
  page: async (_i, call) => ({ items: await entryFor(call).listCalendars(), next: null }),
};

const listEvents: FanoutSpec<z.output<typeof ListEventsInput>, EventInstance> = {
  name: 'calendar_list_events', title: 'List calendar events',
  description: 'List event instances in a time range of up to 93 days, across every calendar account you can use unless narrowed with accounts, tags or '
    + 'calendarIds (call accounts_list to see the accounts); events are ordered by start and each carries its account. Recurring events are '
    + 'expanded and each instance has a recurrenceId. Times without a zone use the owner\'s time zone.',
  category: 'calendar', op: 'read', annotations: READ_ONLY, write: false, input: ListEventsInput,
  idFields: [{ path: 'calendarIds[]', kind: 'calendar' }],
  outputIds: [{ path: 'eventId', kind: 'event' }, { path: 'calendarId', kind: 'calendar' }],
  legacyFamilies: READ_FAMILIES,
  // MERGE KEY: `start` is `{date}` or `{dateTime, timeZone}` (EventTimeOut). The 'instant' comparison must read
  // `start.dateTime ?? start.date` (an all-day event compares by its date, at the owner's midnight); ties by account, then id.
  targeting: 'fanout', merge: { key: 'start', dir: 'asc', compare: 'instant' },
  // D-1 note, under today's conditions: some series were not expanded (the summed `skipped`), or an item is shown unexpanded.
  // S5a: an item of another account than iCloud makes the note name no Apple program (`skipped` carries no account, so a
  // source that only skipped events cannot be told apart).
  summarize: (m) => (m.skipped > 0 || m.items.some((i) => i.recurrenceUnexpanded === true)
    ? { note: unexpandedNote(m.skipped, m.items.every((i) => ((i as { readonly account?: string }).account ?? 'icloud') === 'icloud') ? APPLE_APP : OWN_APP) }
    : {}),
  page: async (i, call, req) => {
    // The category's own cursor of THIS account (today's `p1.` form, carrying today's query hash over start, end, calendarIds
    // and text); the page size and position are the core's.
    const { cursor: _cursor, ...rest } = i;
    const p = await entryFor(call).listEvents(defined({ ...rest, limit: req.limit, ...(req.position !== null ? { cursor: req.position } : {}) }));
    return { items: p.items, next: p.nextCursor, ...(p.skipped !== undefined ? { skipped: p.skipped } : {}) };
  },
};

const getEvent: SingleSpec<z.output<typeof GetEventInput>, EventDetail & { note?: string }> = {
  name: 'calendar_get_event', title: 'Get a calendar event',
  description: 'Full details of an event, or of one instance when recurrenceId is given. The account is the one the event id belongs to.',
  category: 'calendar', op: 'read', annotations: READ_ONLY, write: false, input: GetEventInput,
  idFields: [{ path: 'eventId', kind: 'event' }],
  outputIds: [{ path: 'eventId', kind: 'event' }, { path: 'calendarId', kind: 'calendar' }],
  legacyFamilies: READ_FAMILIES, targeting: 'byId',
  run: async (i, call) => noteUnexpandedEvent(await (i.recurrenceId === undefined
    ? entryFor(call).getEvent(i.eventId)
    : entryFor(call).getEvent(i.eventId, i.recurrenceId)), isApple(call) ? APPLE_APP : OWN_APP),
};

const createEvent: SingleSpec<z.output<typeof CreateEventInput>, CalendarWriteResult & { outcome: string }> = {
  name: 'calendar_create_event', title: 'Create a calendar event',
  description: 'Create an event in a writable calendar of the account you name (call accounts_list for the accounts; calendarId, if given, must belong to '
    + 'that account, otherwise its default calendar is used). Invitations are sent only if every attendee is on the allowlist; otherwise the event is '
    + 'created without attendees and the result lists who was removed. Shared calendars are refused unless the owner enabled them.',
  category: 'calendar', op: 'write', annotations: WRITE_PLAIN, write: true, input: CreateEventInput,
  idFields: [{ path: 'calendarId', kind: 'calendar' }], outputIds: [{ path: 'eventId', kind: 'event' }],
  legacyFamilies: WRITE_FAMILIES, targeting: 'account',
  run: async (i, call) => {
    const { idempotencyKey: _k, ...fields } = i;
    const r = explainCalendarWrite(await entryFor(call).createEvent(defined({ ...fields, attendees: attendees(fields.attendees) })), 'created', labelOf(call), isApple(call));
    logGate(call, 'calendar_create_event', r);
    return r;
  },
};

const updateEvent: SingleSpec<z.output<typeof UpdateEventInput>, CalendarWriteResult & { outcome: string }> = {
  name: 'calendar_update_event', title: 'Update a calendar event',
  description: `Change an event in the account you name (the event id must belong to it). For a recurring event use scope 'this' with a recurrenceId for one instance, or 'all'. ${ETAG_HINT} ${SHARED_HINT} cannot be changed here.`,
  category: 'calendar', op: 'write', annotations: WRITE_DESTRUCTIVE, write: true, input: UpdateEventInput,
  idFields: [{ path: 'eventId', kind: 'event' }], outputIds: [{ path: 'eventId', kind: 'event' }],
  legacyFamilies: WRITE_FAMILIES, targeting: 'account',
  run: async (i, call) => {
    const r = explainCalendarWrite(await entryFor(call).updateEvent(defined({
      eventId: i.eventId, etag: i.etag, recurrenceId: i.recurrenceId, scope: i.scope, changes: changes(i.changes),
    })), 'updated', labelOf(call), isApple(call));
    logGate(call, 'calendar_update_event', r);
    return r;
  },
};

const deleteEvent: SingleSpec<z.output<typeof DeleteEventInput>, CalendarWriteResult & { outcome: string }> = {
  name: 'calendar_delete_event', title: 'Delete a calendar event',
  description: `Delete an event (scope 'all') or one occurrence (scope 'this' with recurrenceId) in the account you name (the event id must belong to it). ${ETAG_HINT} A backup is kept for the owner for 30 days. ${SHARED_HINT} cannot be deleted here.`,
  category: 'calendar', op: 'write', annotations: WRITE_DESTRUCTIVE, write: true, input: DeleteEventInput,
  idFields: [{ path: 'eventId', kind: 'event' }], outputIds: [{ path: 'eventId', kind: 'event' }],
  legacyFamilies: WRITE_FAMILIES, targeting: 'account',
  run: async (i, call) => {
    const r = explainCalendarWrite(await entryFor(call).deleteEvent(defined({
      eventId: i.eventId, etag: i.etag, recurrenceId: i.recurrenceId, scope: i.scope,
    })), 'deleted', labelOf(call), isApple(call));
    logGate(call, 'calendar_delete_event', r);
    return r;
  },
};

const respond: SingleSpec<z.output<typeof RespondInput>, CalendarWriteResult & { outcome: string }> = {
  name: 'calendar_respond', title: 'Respond to an invitation',
  description: `Accept, decline or tentatively accept an invitation in the account you name (the event id must belong to it). ${ETAG_HINT} `
    + 'Allowed only when the organizer is on the allowlist; the organizer is then notified.',
  category: 'calendar', op: 'write', annotations: WRITE_PLAIN, write: true, input: RespondInput,
  idFields: [{ path: 'eventId', kind: 'event' }], outputIds: [{ path: 'eventId', kind: 'event' }],
  legacyFamilies: WRITE_FAMILIES, targeting: 'account',
  run: async (i, call) => {
    const r = explainCalendarWrite(await entryFor(call).respond(defined({
      eventId: i.eventId, etag: i.etag, recurrenceId: i.recurrenceId, response: i.response,
    })), 'responded', labelOf(call), isApple(call));
    logGate(call, 'calendar_respond', r);
    return r;
  },
};

/** The calendar tools, in today's registration order (reads, then writes). */
export const CALENDAR_TOOLS: readonly AnyToolSpec[] = [listCalendars, listEvents, getEvent, createEvent, updateEvent, deleteEvent, respond];

/**
 * The calendar module's sentence of the server instructions (composed after the core sentence, D§9.10). It names no account,
 * label or tag.
 */
export const CALENDAR_INSTRUCTIONS: string = 'Calendar: calendar_list_calendars and calendar_list_events cover every calendar account you can use '
  + '(narrow with accounts, tags or calendarIds; see accounts_list); events come ordered by start and carry their account. A calendar write '
  + 'takes the account to act in, and its calendar and event ids must belong to it. To change, delete or answer an event, read it first and '
  + 'pass its latest etag. Shared calendars are protected, and some writes are refused by policy.';
