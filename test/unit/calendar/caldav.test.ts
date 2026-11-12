// caldav.ts: calendar listing with the sharing/publishing properties, the fresh pre-write probe, calendar-query,
// conditional writes with the ETag fallback, and sync-token invalidation (DESIGN §9.4, U-14).
import { describe, expect, it } from 'vitest';
import {
  CALENDAR_PROPFIND_BODY, CalDav, calendarQueryBody, SHARING_PROPS_TRUSTED, toCalendarInfos,
} from '../../../src/calendar/caldav';
import { secretFingerprint } from '../../../src/core/secrets';
import { encodePathId } from '../../../src/core/ids';
import { DavClient } from '../../../src/dav/client';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { discoverHome, type DavHome } from '../../../src/dav/discovery';
import { CALENDARS_PROPFIND } from '../../fixtures/dav/calendar/propfind';
import { CAL, rejectsWith } from '../../fixtures/dav/calendar/setup';
import { PLAIN } from '../../fixtures/ical/events';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, testConfig, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';

const HOME: DavHome = { origin: 'https://p42-caldav.icloud.com', principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null };

function setup(dav: FakeDav): { t: TestDeps; c: CalDav } {
  const t = createTestDeps({ dav });
  const client = new DavClient({ egress: t.egress, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
  return { t, c: new CalDav(client, () => discoverHome(client, 'caldav', t.deps.state)) };
}

function fixtureDav(): FakeDav {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.fixture('PROPFIND', '/123/calendars/', CALENDARS_PROPFIND, { depth: '1' });
  return dav;
}

describe('calendar listing (§9.4)', () => {
  it('sends the §9.4 PROPFIND body', () => {
    expect(CALENDAR_PROPFIND_BODY).toBe('<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/" xmlns:ic="http://apple.com/ns/ical/">'
      + '<d:prop><d:resourcetype/><d:displayname/><cs:getctag/><c:supported-calendar-component-set/><d:current-user-privilege-set/>'
      + '<ic:calendar-color/><ic:calendar-order/><cs:invite/><cs:publish-url/><cs:shared-url/><cs:source/></d:prop></d:propfind>');
  });

  it('keeps event calendars only and derives readOnly / shared from the sharing properties', async () => {
    const { c } = setup(fixtureDav());
    const entries = await c.listCalendarsAt(HOME);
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

  it('applies config: writable, isDefault, and the CALENDAR_WRITE_SHARED exception', async () => {
    const { c } = setup(fixtureDav());
    const entries = await c.listCalendarsAt(HOME);
    const infos = toCalendarInfos(entries, testConfig());
    expect(SHARING_PROPS_TRUSTED).toBe(true);
    expect(infos.filter((i) => i.writable).map((i) => i.name)).toEqual(['Work', 'Home', 'Pre-published', 'Absolute href']);
    expect(infos.filter((i) => i.isDefault).map((i) => i.name)).toEqual(['Work']);   // lowest order among writable, non-shared
    const famId = encodePathId('k1', '/123/calendars/family/');
    const withException = toCalendarInfos(entries, testConfig({ CALENDAR_WRITE_SHARED: famId }));
    expect(withException.find((i) => i.id === famId)).toMatchObject({ shared: true, writable: true, isDefault: false });
  });

  it('with untrusted sharing props, every calendar but the lowest-order writable one counts as shared', async () => {
    const { c } = setup(fixtureDav());
    const infos = toCalendarInfos(await c.listCalendarsAt(HOME), testConfig(), false);
    expect(infos.filter((i) => !i.shared).map((i) => i.name)).toEqual(['Work']);
    expect(infos.filter((i) => i.writable).map((i) => i.name)).toEqual(['Work']);
  });
});

describe('pre-write probe', () => {
  it('is a fresh Depth 0 PROPFIND every time (never cached)', async () => {
    const dav = FakeDav.icloud();
    dav.addCalendar(CAL.home, { displayname: 'Home', order: 1 });
    const { c } = setup(dav);
    for (let i = 0; i < 3; i++) expect(await c.probeCalendar(HOME, CAL.home, testConfig())).toMatchObject({ readOnly: false, shared: false, writable: true });
    const probes = dav.requestsFor('PROPFIND', CAL.home);
    expect(probes).toHaveLength(3);
    expect(probes.every((r) => r.depth === '0' && r.body === CALENDAR_PROPFIND_BODY)).toBe(true);
  });

  it('sees a calendar that became shared since the last listing', async () => {
    const dav = FakeDav.icloud();
    dav.addCalendar(CAL.home, { displayname: 'Home' });
    const { c } = setup(dav);
    expect((await c.probeCalendar(HOME, CAL.home, testConfig())).shared).toBe(false);
    dav.addCalendar(CAL.home, { displayname: 'Home', sharing: { publishUrl: 'webcal://x/published/1' } });
    expect((await c.probeCalendar(HOME, CAL.home, testConfig())).shared).toBe(true);
  });

  it('fails closed: a non-calendar collection → not_found; a probe error propagates', async () => {
    const dav = FakeDav.icloud();
    dav.addCollection('/123/calendars/plain/', { displayname: 'Not a calendar' });
    dav.addCalendar(CAL.home, {});
    dav.inject({ method: 'PROPFIND', path: CAL.home, status: 500, times: 10, headers: { 'Retry-After': '0' } });
    const { c } = setup(dav);
    await rejectsWith(c.probeCalendar(HOME, '/123/calendars/plain/', testConfig()), 'not_found');
    await rejectsWith(c.probeCalendar(HOME, CAL.home, testConfig()), 'upstream_unavailable');
    await rejectsWith(c.probeCalendar(HOME, '/123/calendars/../x/', testConfig()), 'invalid_input');
  });

  it('with untrusted props, probes with a fresh Depth 1 listing of the home', async () => {
    const dav = FakeDav.icloud();
    dav.addCalendar(CAL.home, { displayname: 'Home', order: 1 });
    dav.addCalendar('/123/calendars/second/', { displayname: 'Second', order: 2 });
    const { c } = setup(dav);
    expect(await c.probeCalendar(HOME, '/123/calendars/second/', testConfig(), false)).toMatchObject({ shared: true, writable: false });
    expect(await c.probeCalendar(HOME, CAL.home, testConfig(), false)).toMatchObject({ shared: false, writable: true });
    expect(dav.requestsFor('PROPFIND', '/123/calendars/').every((r) => r.depth === '1')).toBe(true);
  });
});

describe('events', () => {
  it('builds the calendar-query with a UTC time-range', () => {
    expect(calendarQueryBody(Date.UTC(2026, 10, 1), Date.UTC(2026, 11, 1))).toBe('<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
      + '<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">'
      + '<c:time-range start="20261101T000000Z" end="20261201T000000Z"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>');
  });

  it('keeps only resources inside the queried calendar', async () => {
    const dav = FakeDav.icloud();
    dav.addCalendar(CAL.home, {});
    dav.putResource(`${CAL.home}a.ics`, PLAIN);
    dav.route('REPORT', CAL.home, (_req) => new Response('<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
      + `<d:response><d:href>${CAL.home}a.ics</d:href><d:propstat><d:prop><d:getetag>"e1"</d:getetag><c:calendar-data>${PLAIN}</c:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`
      + `<d:response><d:href>/123/calendars/other/b.ics</d:href><d:propstat><d:prop><d:getetag>"e2"</d:getetag><c:calendar-data>${PLAIN}</c:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`
      + `<d:response><d:href>https://evil.example${CAL.home}c.ics</d:href><d:propstat><d:prop><c:calendar-data>${PLAIN}</c:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`
      + '</d:multistatus>', { status: 207 }));
    const { c } = setup(dav);
    const rs = await c.queryEvents(HOME, CAL.home, 0, 1);
    expect(rs.map((r) => [r.path, r.etag])).toEqual([[`${CAL.home}a.ics`, '"e1"']]);
    expect(rs[0]!.ics).toBe(PLAIN.replace(/\r\n/g, '\n'));   // XML parsing normalizes line endings
  });

  it('creates with If-None-Match: * and falls back to a Depth 0 PROPFIND when the PUT has no ETag', async () => {
    const dav = FakeDav.icloud({ omitPutEtag: true });
    dav.addCalendar(CAL.home, {});
    const { c } = setup(dav);
    const uid = '0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0';
    const r = await c.createEvent(HOME, CAL.home, uid, PLAIN);
    expect(r).toEqual({ path: `${CAL.home}${uid}.ics`, etag: dav.getResource(`${CAL.home}${uid}.ics`)!.etag });
    const put = dav.requestsFor('PUT')[0]!;
    expect(put.headers.get('if-none-match')).toBe('*');
    expect(put.headers.get('content-type')).toBe('text/calendar; charset=utf-8');
    expect(dav.requestsFor('PROPFIND', r.path)).toHaveLength(1);
    await rejectsWith(c.createEvent(HOME, CAL.home, '../evil', PLAIN), 'internal');
  });
});

describe('sync-collection', () => {
  it('reports changes since a token, and resyncs fully when the token is invalid', async () => {
    const dav = FakeDav.icloud();
    dav.addCalendar(CAL.home, {});
    dav.putResource(`${CAL.home}a.ics`, PLAIN);
    const { c } = setup(dav);
    const first = await c.syncCollection(HOME, CAL.home, null);
    expect(first).toMatchObject({ reset: true, removed: [] });
    expect(first.changed.map((x) => x.path)).toEqual([`${CAL.home}a.ics`]);
    expect(first.token).toBe(dav.syncToken(CAL.home));

    dav.putResource(`${CAL.home}b.ics`, PLAIN);
    dav.deleteResource(`${CAL.home}a.ics`);
    const second = await c.syncCollection(HOME, CAL.home, first.token);
    expect(second).toMatchObject({ reset: false, removed: [`${CAL.home}a.ics`] });
    expect(second.changed.map((x) => x.path)).toEqual([`${CAL.home}b.ics`]);

    // An invalid token: 403 valid-sync-token → one full resync without a token.
    const invalid = await c.syncCollection(HOME, CAL.home, 'https://fake.icloud.test/sync/999999');
    expect(invalid.reset).toBe(true);
    expect(invalid.changed.map((x) => x.path)).toEqual([`${CAL.home}b.ics`]);
    const reports = dav.requestsFor('REPORT', CAL.home);
    expect(reports.at(-2)!.body).toContain('<d:sync-token>https://fake.icloud.test/sync/999999</d:sync-token>');
    expect(reports.at(-1)!.body).toContain('<d:sync-token/>');
  });

  it('propagates not_found when the collection itself is gone', async () => {
    const dav = FakeDav.icloud();
    const { c } = setup(dav);
    await rejectsWith(c.syncCollection(HOME, CAL.home, 'https://fake.icloud.test/sync/1'), 'not_found');
  });
});
