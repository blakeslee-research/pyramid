// SEC-42: writes to shared or published calendars are refused unless listed in CALENDAR_WRITE_SHARED; the decision
// uses a fresh Depth-0 probe before every write; a probe failure fails closed. Zero PUT/DELETE requests on refusal.
import { describe, expect, it } from 'vitest';
import { CALENDAR_PROPFIND_BODY, toCalendarEntry, toCalendarInfos } from '../../../src/calendar/caldav';
import { encodePathId } from '../../../src/core/ids';
import type { DavHome } from '../../../src/dav/discovery';
import { parseMultistatus } from '../../../src/dav/multistatus';
import { APPLE_INVITATION, PLAIN, WEEKLY_DST } from '../../fixtures/ical/events';
import { CAL, calendarBed, rejectsWith } from '../../fixtures/dav/calendar/setup';
import { testConfig } from '../../fakes/test-deps';

const when = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };
const SHARED = [['shared by the owner (shared-owner + invite)', CAL.family], ['shared to the owner (cs:shared)', CAL.fromFriend],
  ['published (publish-url)', CAL.published], ['invite list only', CAL.invited]] as const;

describe('listing reports sharing', () => {
  it('marks shared, published and subscribed calendars, and only writable unshared ones as writable', async () => {
    const bed = calendarBed();
    const cals = await bed.svc.listCalendars();
    const by = Object.fromEntries(cals.map((c) => [c.name, c]));
    expect(by['Home']).toMatchObject({ shared: false, readOnly: false, writable: true, isDefault: true, color: '#1BADF8' });
    for (const n of ['Family', 'From a friend', 'Public', 'Invited']) expect(by[n], n).toMatchObject({ shared: true, readOnly: false, writable: false, isDefault: false });
    expect(by['Holidays']).toMatchObject({ shared: true, readOnly: true, writable: false });
    expect(by['Read only']).toMatchObject({ shared: false, readOnly: true, writable: false });
  });
});

describe.each(SHARED)('a calendar %s', (_label, path) => {
  it('refuses create, update, delete and respond with gate_refused{shared_calendar} and zero PUT/DELETE', async () => {
    const bed = calendarBed();
    const plain = bed.seed(path, 'plain.ics', PLAIN);
    const invite = bed.seed(path, 'invite.ics', APPLE_INVITATION);
    const weekly = bed.seed(path, 'weekly.ics', WEEKLY_DST);
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(path), summary: 'x', ...when }), 'gate_refused', 'shared_calendar');
    await rejectsWith(bed.svc.updateEvent({ eventId: plain.eventId, etag: plain.etag, scope: 'all', changes: { summary: 'x' } }), 'gate_refused', 'shared_calendar');
    await rejectsWith(bed.svc.deleteEvent({ eventId: plain.eventId, etag: plain.etag, scope: 'all' }), 'gate_refused', 'shared_calendar');
    await rejectsWith(bed.svc.deleteEvent({ eventId: weekly.eventId, etag: weekly.etag, scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' }), 'gate_refused', 'shared_calendar');
    await rejectsWith(bed.svc.respond({ eventId: invite.eventId, etag: invite.etag, response: 'accepted' }), 'gate_refused', 'shared_calendar');
    expect(bed.writes()).toEqual([]);
    expect(bed.dav.requestsFor('GET')).toEqual([]);           // refused before even reading the event
    expect(bed.t.state.backups).toHaveLength(0);
    expect(bed.t.state.quotaUsed('calendar-writes', 'utc-day')).toBe(0);
    // Each write made its own fresh Depth-0 probe with the §9.4 body.
    const probes = bed.dav.requestsFor('PROPFIND', path);
    expect(probes).toHaveLength(5);
    expect(probes.every((r) => r.depth === '0' && r.body === CALENDAR_PROPFIND_BODY)).toBe(true);
  });

  it('is writable when listed in CALENDAR_WRITE_SHARED', async () => {
    const bed = calendarBed({ env: { CALENDAR_WRITE_SHARED: encodePathId('k1', path) } });
    expect((await bed.svc.listCalendars()).find((c) => c.id === bed.calId(path))).toMatchObject({ shared: true, writable: true });
    const created = await bed.svc.createEvent({ calendarId: bed.calId(path), summary: 'Allowed', ...when });
    const got = await bed.svc.getEvent(created.eventId);
    const upd = await bed.svc.updateEvent({ eventId: created.eventId, etag: got.etag!, scope: 'all', changes: { summary: 'Still allowed' } });
    const del = await bed.svc.deleteEvent({ eventId: created.eventId, etag: upd.etag!, scope: 'all' });
    expect(del.backupId).toBeGreaterThan(0);
    expect(bed.writes().map((w) => w.method)).toEqual(['PUT', 'PUT', 'DELETE']);
  });
});

describe('read-only and subscribed calendars', () => {
  it.each([[CAL.readonly], [CAL.subscribed]])('%s → readonly_calendar, even when listed as an exception', async (path) => {
    const bed = calendarBed({ env: { CALENDAR_WRITE_SHARED: encodePathId('k1', path) } });
    const ev = bed.seed(path, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(path), summary: 'x', ...when }), 'readonly_calendar');
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'x' } }), 'readonly_calendar');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' }), 'readonly_calendar');
    expect(bed.writes()).toEqual([]);
  });
});

describe('the probe is fresh and fails closed', () => {
  it('refuses a calendar that became shared after it was listed as writable', async () => {
    const bed = calendarBed();
    expect((await bed.svc.listCalendars()).find((c) => c.name === 'Home')!.writable).toBe(true);
    bed.dav.addCalendar(CAL.home, { displayname: 'Home', order: 1, sharing: { sharedUrl: 'https://p42-caldav.icloud.com/shared/1' } });
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'gate_refused', 'shared_calendar');
    expect(bed.writes()).toEqual([]);
  });

  it('a failing probe → error, nothing written (create, update, delete)', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    bed.dav.inject({ method: 'PROPFIND', path: CAL.home, status: 500, times: Infinity, headers: { 'Retry-After': '0' } });
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'upstream_unavailable');
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'x' } }), 'upstream_unavailable');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' }), 'upstream_unavailable');
    expect(bed.writes()).toEqual([]);
  });

  it('a probe answer that does not describe the target calendar → not_found, nothing written', async () => {
    const calendarResponse = (href: string): string => `<d:response><d:href>${href}</d:href><d:propstat><d:prop>`
      + '<d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:current-user-privilege-set><d:privilege><d:write/></d:privilege></d:current-user-privilege-set>'
      + '</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>';
    const ms = (inner: string): string => `<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">${inner}</d:multistatus>`;
    // Two responses, neither for the target → not_found.
    const bed = calendarBed();
    bed.dav.fixture('PROPFIND', CAL.home, ms(calendarResponse('/123/calendars/a/') + calendarResponse('/123/calendars/b/')), { depth: '0' });
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'not_found');
    // A lone response that is not a calendar, or whose href is foreign → not_found.
    const bed2 = calendarBed();
    bed2.dav.fixture('PROPFIND', CAL.home, ms('<d:response><d:href>/123/calendars/home/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>'
      + '<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>'), { depth: '0' });
    await rejectsWith(bed2.svc.createEvent({ calendarId: bed2.calId(CAL.home), summary: 'x', ...when }), 'not_found');
    const bed3 = calendarBed();
    bed3.dav.fixture('PROPFIND', CAL.home, ms(calendarResponse('https://evil.example/123/calendars/home/')), { depth: '0' });
    await rejectsWith(bed3.svc.createEvent({ calendarId: bed3.calId(CAL.home), summary: 'x', ...when }), 'not_found');
    // A lone response for the same collection spelled differently ('%40' vs '@' style) is that collection.
    const bed4 = calendarBed();
    bed4.dav.fixture('PROPFIND', CAL.home, ms(calendarResponse('/123/calendars/hom%65/')), { depth: '0' });
    await bed4.svc.createEvent({ calendarId: bed4.calId(CAL.home), summary: 'x', ...when });
    for (const b of [bed, bed2, bed3]) expect(b.writes()).toEqual([]);
    expect(bed4.writes()).toHaveLength(1);
  });

  it('a default-calendar create never picks a shared calendar', async () => {
    const bed = calendarBed();
    const r = await bed.svc.createEvent({ summary: 'Default', ...when });
    expect(bed.writes()[0]!.path.startsWith(CAL.home)).toBe(true);
    expect(r.eventId).toMatch(/^e1\./);
  });
});

describe('empty or whitespace-only hrefs in the sharing props are NOT sharing signals (Radicale answers 200 with <href/>)', () => {
  const CSNS = 'http://calendarserver.org/ns/';
  const WS = `  ${String.fromCharCode(10)}${String.fromCharCode(9)} `;   // spaces, LF, TAB — built at runtime
  const URL_PROPS = ['source', 'publish-url', 'shared-url'] as const;
  const props = (inner: string): Record<string, string> => Object.fromEntries(URL_PROPS.map((p) => [`{${CSNS}}${p}`, inner]));

  it.each([['an empty <href/>', '<d:href/>'], ['an empty <href></href>', '<d:href></d:href>'], ['a whitespace-only href', `<d:href>${WS}</d:href>`],
    ['no href at all', '']])('%s in source/publish-url/shared-url → unshared, writable, writes allowed', async (_l, inner) => {
    const bed = calendarBed();
    bed.dav.addCalendar(CAL.home, { displayname: 'Home', order: 1, props: props(inner) });
    expect((await bed.svc.listCalendars()).find((c) => c.name === 'Home')).toMatchObject({ shared: false, writable: true, isDefault: true });
    const r = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'ok', ...when });
    expect(r.eventId).toMatch(/^e1\./);
    expect(bed.writes()).toHaveLength(1);
  });

  it.each(URL_PROPS)('a NON-empty href in %s alone still marks the calendar shared (refused, zero writes)', async (p) => {
    const bed = calendarBed();
    const others = props('<d:href/>');
    others[`{${CSNS}}${p}`] = `<d:href>${WS}https://example.net/x${WS}</d:href>`;
    bed.dav.addCalendar(CAL.home, { displayname: 'Home', order: 1, props: others });
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'gate_refused', 'shared_calendar');
    expect(bed.writes()).toEqual([]);
  });

  it('empty hrefs do not hide shared / shared-owner resource types or a non-empty invite list', async () => {
    for (const sharing of [{ shared: true }, { sharedOwner: true }, { inviteUsers: ['guest@example.net'] }]) {
      const bed = calendarBed();
      bed.dav.addCalendar(CAL.home, { displayname: 'Home', order: 1, sharing, props: props('<d:href/>') });
      await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'gate_refused', 'shared_calendar');
      expect(bed.writes()).toEqual([]);
    }
  });

  it('parses a verbatim Radicale answer (default DAV namespace, CS prefix, <href />) as unshared, and the untrusted mode still restricts', () => {
    const home: DavHome = { origin: 'https://caldav.icloud.com', principalPath: '/owner%40example.com/', homePath: '/owner%40example.com/', collectionPath: null };
    const cal = (path: string, name: string, order: number): string => `<response><href>${path}</href><propstat><prop>`
      + '<resourcetype><collection/><C:calendar/></resourcetype>'
      + `<displayname>${name}</displayname><ICAL:calendar-order>${order}</ICAL:calendar-order>`
      + '<current-user-privilege-set><privilege><read/></privilege><privilege><write/></privilege></current-user-privilege-set>'
      + '<CS:source><href /></CS:source><CS:publish-url><href /></CS:publish-url>'
      + '<CS:shared-url><href /></CS:shared-url><CS:invite /></prop><status>HTTP/1.1 200 OK</status></propstat></response>';
    const body = '<?xml version="1.0" encoding="utf-8"?><multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" '
      + 'xmlns:CS="http://calendarserver.org/ns/" xmlns:ICAL="http://apple.com/ns/ical/">'
      + cal('/owner%40example.com/calendar/', 'Personal', 1) + cal('/owner%40example.com/scratch/', 'Scratch', 2) + '</multistatus>';
    const log = { info: () => undefined, warn: () => undefined, error: () => undefined };
    const entries = parseMultistatus(body, log).map((r) => toCalendarEntry(home, r));
    expect(entries.map((e) => [e?.name, e?.sharedByProps, e?.readOnly])).toEqual([['Personal', false, false], ['Scratch', false, false]]);
    const trusted = toCalendarInfos(entries.map((e) => e!), testConfig(), true);
    expect(trusted.map((c) => [c.name, c.shared, c.writable])).toEqual([['Personal', false, true], ['Scratch', false, true]]);
    // SHARING_PROPS_TRUSTED = false (U-14 fallback) still treats all but the lowest-order writable calendar as shared.
    const untrusted = toCalendarInfos(entries.map((e) => e!), testConfig(), false);
    expect(untrusted.map((c) => [c.name, c.shared, c.writable])).toEqual([['Personal', false, true], ['Scratch', true, false]]);
  });
});

describe('verbatim iCloud shape: cs:pre-publish-url is non-empty on EVERY collection and is not a sharing signal', () => {
  it('plain calendars are unshared and writable (one is the default); a calendar with <cs:shared/> and an invite list is shared', () => {
    const home: DavHome = { origin: 'https://caldav.icloud.com', principalPath: '/123/', homePath: '/123/calendars/', collectionPath: null };
    const prePub = (t: string): string => `<pre-publish-url xmlns="http://calendarserver.org/ns/"><href xmlns="DAV:">webcal://p1-caldav.icloud.com/published/2/${t}</href></pre-publish-url>`;
    const privs = '<current-user-privilege-set><privilege><read/></privilege><privilege><write/></privilege></current-user-privilege-set>';
    const comps = '<C:supported-calendar-component-set><C:comp name="VEVENT"/></C:supported-calendar-component-set>';
    const cal = (path: string, name: string, rt: string, extra: string): string => `<response><href>${path}</href><propstat><prop>`
      + `<resourcetype><collection/><C:calendar/>${rt}</resourcetype><displayname>${name}</displayname>${comps}${privs}${extra}${prePub(name)}`
      + '</prop><status>HTTP/1.1 200 OK</status></propstat>'
      // iCloud answers the other sharing props with 404 on a plain calendar.
      + '<propstat><prop><CS:publish-url/><CS:shared-url/><CS:source/></prop><status>HTTP/1.1 404 Not Found</status></propstat></response>';
    const invite = '<CS:invite><CS:user><href>mailto:spouse@example.net</href><CS:invite-accepted/><CS:access><CS:read-write/></CS:access></CS:user>'
      + '<CS:organizer><href>organizer@example.net</href></CS:organizer></CS:invite>';
    const body = '<?xml version="1.0" encoding="UTF-8"?><multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CS="http://calendarserver.org/ns/">'
      + cal('/123/calendars/work/', 'Work', '', '') + cal('/123/calendars/home/', 'Home', '', '')
      + cal('/123/calendars/ab12/', 'Family', '<CS:shared/>', invite) + '</multistatus>';
    const log = { info: () => undefined, warn: () => undefined, error: () => undefined };
    const entries = parseMultistatus(body, log).map((r) => toCalendarEntry(home, r)!);
    const infos = toCalendarInfos(entries, testConfig(), true);
    expect(infos.map((c) => [c.name, c.shared, c.writable])).toEqual([['Family', true, false], ['Home', false, true], ['Work', false, true]]);   // no calendar-order: sorted by name
    expect(infos.filter((c) => c.isDefault).map((c) => c.name)).toEqual(['Home']);
  });
});
