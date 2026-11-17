// The CalDAV request bodies and the reading of a calendar listing (DESIGN §9.4): the calendar PROPFIND body and the
// calendar-query body (src/protocols/dav/caldav.ts), the calendar entries read from iCloud's listing (toCalendarEntry, same
// module), and the calendar infos the presenter derives from them (presentCalendars, src/categories/calendar/present/icloud.ts).
// The connector's requests, probe, query and writes are tested in test/unit/connectors/caldav-unit.test.ts and through the
// calendar facade in test/unit/calendar/shared.test.ts.
import { describe, expect, it } from 'vitest';
import { presentCalendars } from '../../../src/categories/calendar/present/icloud';
import { encodePathId } from '../../../src/core/ids';
import { CALENDAR_PROPFIND_BODY, calendarQueryBody, toCalendarEntry, type CalendarEntry } from '../../../src/protocols/dav/caldav';
import { type DavHome } from '../../../src/protocols/dav/connector-io';
import { parseMultistatus } from '../../../src/protocols/dav/multistatus';
import { CALENDARS_PROPFIND } from '../../fixtures/dav/calendar/propfind';
import { testConfig } from '../../fakes/test-deps';

const HOME: DavHome = { origin: 'https://p42-caldav.icloud.com', principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null };

/** The fixture listing read entry by entry, as a connector reads a Depth 1 answer (non-calendars and bad hrefs dropped). */
function fixtureEntries(): CalendarEntry[] {
  const log = { info: () => undefined, warn: () => undefined, error: () => undefined };
  return parseMultistatus(CALENDARS_PROPFIND, log).map((r) => toCalendarEntry(HOME, r)).filter((e): e is CalendarEntry => e !== null);
}

/** The presenter's input: the entries with their path as `local`. */
const dtos = (entries: readonly CalendarEntry[]) => entries.map(({ path, ...e }) => ({ ...e, local: path }));

describe('calendar listing (§9.4)', () => {
  it('sends the §9.4 PROPFIND body', () => {
    expect(CALENDAR_PROPFIND_BODY).toBe('<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/" xmlns:ic="http://apple.com/ns/ical/">'
      + '<d:prop><d:resourcetype/><d:displayname/><cs:getctag/><c:supported-calendar-component-set/><d:current-user-privilege-set/>'
      + '<ic:calendar-color/><ic:calendar-order/><cs:invite/><cs:publish-url/><cs:shared-url/><cs:source/></d:prop></d:propfind>');
  });

  it('keeps event calendars only and derives readOnly / shared from the sharing properties', () => {
    const entries = fixtureEntries();
    const byName = Object.fromEntries(entries.map((e) => [e.name, e]));
    // Dropped: the home, inbox, outbox, notification, the VTODO list, a foreign-origin href and a traversal href.
    expect(Object.keys(byName).sort()).toEqual(['Absolute href', 'Family', 'From a friend', 'Holidays', 'Home', 'Pre-published', 'Public', 'Read only', 'Work']);
    expect(byName['Home']).toEqual({ path: '/123/calendars/home/', name: 'Home', color: '#1BADF8FF', order: 2, readOnly: false, sharedByProps: false });
    expect(byName['Work']!.sharedByProps).toBe(false);                 // props returned with 404 count as absent
    expect(byName['Family']!.sharedByProps).toBe(true);                // shared-owner + invite
    expect(byName['From a friend']!.sharedByProps).toBe(true);         // cs:shared
    expect(byName['Public']!.sharedByProps).toBe(true);                // publish-url
    expect(byName['Pre-published']!.sharedByProps).toBe(false);        // iCloud sends a pre-publish-url on EVERY calendar: not a signal
    expect(byName['Holidays']).toMatchObject({ sharedByProps: true, readOnly: true });   // subscribed
    expect(byName['Read only']).toMatchObject({ sharedByProps: false, readOnly: true });
    expect(byName['Absolute href']!.path).toBe('/123/calendars/absolute/');
  });

  it('applies config: writable, isDefault, and the CALENDAR_WRITE_SHARED exception', () => {
    const entries = dtos(fixtureEntries());
    const infos = presentCalendars(entries, testConfig());
    expect(infos.filter((i) => i.writable).map((i) => i.name)).toEqual(['Work', 'Home', 'Pre-published', 'Absolute href']);
    expect(infos.filter((i) => i.isDefault).map((i) => i.name)).toEqual(['Work']);   // lowest order among writable, non-shared
    const famId = encodePathId('k1', '/123/calendars/family/');
    const withException = presentCalendars(entries, testConfig({ CALENDAR_WRITE_SHARED: famId }));
    expect(withException.find((i) => i.id === famId)).toMatchObject({ shared: true, writable: true, isDefault: false });
  });
});

describe('events', () => {
  it('builds the calendar-query with a UTC time-range', () => {
    expect(calendarQueryBody(Date.UTC(2026, 10, 1), Date.UTC(2026, 11, 1))).toBe('<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
      + '<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">'
      + '<c:time-range start="20261101T000000Z" end="20261201T000000Z"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>');
  });
});
