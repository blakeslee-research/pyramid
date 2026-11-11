// A calendars PROPFIND (Depth 1 on the home) as iCloud's CalendarServer reports it (DESIGN §10.1, §9.4): the home,
// an inbox/outbox/notification collection, a plain writable calendar, one shared out by the owner (shared-owner +
// invite), one shared to the owner (cs:shared), a published one (publish-url), one with a 404 publish-url, a
// subscribed one (source), a read-only one, and a reminders (VTODO-only) list.

const ok = (props: string): string => `<d:propstat><d:prop>${props}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>`;
const missing = (props: string): string => `<d:propstat><d:prop>${props}</d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>`;
const rw = '<d:current-user-privilege-set><d:privilege><d:read/></d:privilege><d:privilege><d:write/></d:privilege></d:current-user-privilege-set>';
const ro = '<d:current-user-privilege-set><d:privilege><d:read/></d:privilege></d:current-user-privilege-set>';
const events = '<c:supported-calendar-component-set><c:comp name="VEVENT"/></c:supported-calendar-component-set>';

function cal(path: string, name: string, order: number, extraRt: string, extraOk: string, extraMissing = '', priv = rw, comps = events): string {
  return `<d:response><d:href>${path}</d:href>${ok(
    `<d:resourcetype><d:collection/><c:calendar/>${extraRt}</d:resourcetype><d:displayname>${name}</d:displayname>`
    + `<cs:getctag>"c1"</cs:getctag>${comps}${priv}<ic:calendar-color>#1BADF8FF</ic:calendar-color>`
    + `<ic:calendar-order>${order}</ic:calendar-order>${extraOk}`,
  )}${extraMissing === '' ? '' : missing(extraMissing)}</d:response>`;
}

export const CALENDARS_PROPFIND = '<?xml version="1.0" encoding="UTF-8"?>\n'
  + '<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/" xmlns:ic="http://apple.com/ns/ical/">'
  + `<d:response><d:href>/123/calendars/</d:href>${ok('<d:resourcetype><d:collection/></d:resourcetype>')}</d:response>`
  + `<d:response><d:href>/123/calendars/inbox/</d:href>${ok('<d:resourcetype><d:collection/><c:schedule-inbox/></d:resourcetype>')}</d:response>`
  + `<d:response><d:href>/123/calendars/outbox/</d:href>${ok('<d:resourcetype><d:collection/><c:schedule-outbox/></d:resourcetype>')}</d:response>`
  + `<d:response><d:href>/123/calendars/notification/</d:href>${ok('<d:resourcetype><d:collection/><cs:notification/></d:resourcetype>')}</d:response>`
  + cal('/123/calendars/home/', 'Home', 2, '', '', '<cs:invite/><cs:publish-url/><cs:pre-publish-url/><cs:shared-url/><cs:source/>')
  + cal('/123/calendars/work/', 'Work', 1, '', '', '<cs:invite/><cs:publish-url/><cs:source/>')
  + cal('/123/calendars/family/', 'Family', 0, '<cs:shared-owner/>',
    '<cs:invite><cs:user><d:href>mailto:spouse@example.net</d:href><cs:invite-accepted/><cs:access><cs:read-write/></cs:access></cs:user></cs:invite>')
  + cal('/123/calendars/fromfriend/', 'From a friend', 3, '<cs:shared/>', '')
  + cal('/123/calendars/public/', 'Public', 4, '', '<cs:publish-url><d:href>webcal://p42-caldav.icloud.com/published/2/abc</d:href></cs:publish-url>')
  + cal('/123/calendars/holidays/', 'Holidays', 5, '', '<cs:source><d:href>https://example.net/holidays.ics</d:href></cs:source>', '', ro)
  + cal('/123/calendars/readonly/', 'Read only', 6, '', '', '', ro)
  + cal('/123/calendars/tasks/', 'Reminders', 7, '', '', '', rw, '<c:supported-calendar-component-set><c:comp name="VTODO"/></c:supported-calendar-component-set>')
  + cal('/123/calendars/prepub/', 'Pre-published', 8, '', '<cs:pre-publish-url><d:href>https://p42-caldav.icloud.com/published/2/xyz</d:href></cs:pre-publish-url>')
  + cal('https://p42-caldav.icloud.com:443/123/calendars/absolute/', 'Absolute href', 9, '', '')
  + cal('https://evil.example/123/calendars/foreign/', 'Foreign', 10, '', '')
  + cal('/123/calendars/../escape/', 'Traversal', 11, '', '')
  + '</d:multistatus>';
