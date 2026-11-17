// The calendar category module (GATEWAY-CONTRACTS C§2.1, C§23.2). CATEGORY code; it value-imports
// the category kit for defineCategory (whose importers test/security/source-scan.test.ts pins).
//
// defineCategory returns it deep-frozen, except its schemas. It carries no conformance suite (amendment E11, C§20.6): the
// calendar cases (./conformance.ts, test material outside the Worker bundle) are joined to the category by the test kit.
// The tool list stays empty until the new tool surface (contract amendment B5, C§19.1).
import { defineCategory } from '../../gateway/category-kit';
import type { CalendarCapability, CategoryModule, ConnectorMethodTable } from '../../gateway/contract';
import {
  CALENDAR_CAPABILITIES, CALENDAR_DTO, CalCreatedDto, CalendarEntryDto, CalendarEntryListDto, CalNullDto, CalPutDto,
  DavCollectionPathDto, EventResourceListDto, type CalendarConnector,
} from './dto';
import { calendarHooks } from './hooks';

/**
 * One row per method of CalendarConnector (C§23.2, derived from what the old service asked of CalDAV): the op
 * it needs, the schema its result is parsed with before category code sees it (SEC-79), whether the method may be absent,
 * and the capability without which the core never calls it. The three write methods are op `write` (OpClass has no finer
 * kind): createEvent creates (`If-None-Match: *`), putEvent overwrites, deleteEvent deletes, each on its own declared
 * route. putEvent has no `requires`. No capability check runs in this step for an edit of a single occurrence (scope `this`
 * against `cal.scope.instance`) or for a response (against `cal.respond`): the category does NOT enforce them here, and
 * the checked connector enforces only the `requires` of the two listing reads. Both declared connectors have both
 * capabilities, so nothing is observable; a connector without them is not registered until a later step adds the checks.
 */
export const CALENDAR_CONNECTOR_METHODS = {
  listCalendars: { op: 'read', output: CalendarEntryListDto, optional: false, requires: 'cal.list.clientExpand' },
  containerOf: { op: 'read', output: DavCollectionPathDto, optional: false },
  probeCalendar: { op: 'read', output: CalendarEntryDto, optional: false },
  queryEvents: { op: 'read', output: EventResourceListDto, optional: false, requires: 'cal.list.clientExpand' },
  snapshot: { op: 'read', output: CalNullDto, optional: false },
  createEvent: { op: 'write', output: CalCreatedDto, optional: true },
  putEvent: { op: 'write', output: CalPutDto, optional: true },
  deleteEvent: { op: 'write', output: CalNullDto, optional: true },
} as const satisfies ConnectorMethodTable<CalendarConnector, CalendarCapability>;

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
/** Compile time: exactly one row per method. A method without a row fails the `satisfies` above; a row without a method
 *  fails it as an excess property and fails here. */
export type CalendarMethodRowsAreExact = Assert<Equal<keyof typeof CALENDAR_CONNECTOR_METHODS, keyof CalendarConnector>>;

/**
 * The calendar category: ops read and write (calendars have no send op: iCloud sends invitations when it receives a
 * write), the closed capability vocabulary, id kinds `k` (calendars) and `e` (events), today's two calendar quota
 * actions (calendar-writes, and deletes for delete-all) with the largest cap each accepts today (src/core/config.ts
 * DAILY_CAP_SETTINGS), the data model, the method table, no tools yet, the hooks.
 */
export const calendarModule: CategoryModule<'calendar', CalendarConnector, CalendarCapability> = defineCategory<'calendar', CalendarConnector, CalendarCapability>({
  id: 'calendar',
  title: 'Calendar',
  ops: { read: true, write: true, send: false },
  capabilities: CALENDAR_CAPABILITIES,
  idKinds: {
    /** Calendars: `k` (C§1; v2 form k2.<account>.<b64url(path)>). */
    calendar: { letter: 'k' },
    /** Events: `e` (v2 form e2.<account>.<b64url(path)>). */
    event: { letter: 'e' },
  },
  quotaActions: [
    { name: 'calendar-writes', maxDaily: 1000 },
    { name: 'deletes', maxDaily: 100 },
  ],
  dto: CALENDAR_DTO,
  connectorMethods: CALENDAR_CONNECTOR_METHODS,
  tools: [],
  hooks: calendarHooks,
  instructions: 'Calendar: list calendars and events, read an event, and create, change, delete or answer events.',
});
