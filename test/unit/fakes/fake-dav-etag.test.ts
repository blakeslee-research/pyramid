// D4c-0a: FakeDav's opt-in `etagStyle`. The default must stay byte-identical to today's fake (the e2e suite and the
// equivalence golden depend on it); each style shows `W/` exactly where it says, and 'weak-only' has no strong
// validator, so only `If-Match: *` can succeed.
import { describe, expect, it } from 'vitest';
import { FakeDav, type FakeDavOptions, type FakeEtagStyle } from '../../fakes/fake-dav';

const CAL = '/123/calendars/home/';
const EVENT = `${CAL}a.ics`;
const ICS = 'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n';
const ORIGIN = 'https://p42-caldav.icloud.com';
const GETETAG = '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>';
const QUERY = '<?xml version="1.0"?><c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
  + '<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"/></c:filter></c:calendar-query>';
const MULTIGET = '<?xml version="1.0"?><c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
  + `<d:prop><d:getetag/></d:prop><d:href>${EVENT}</d:href></c:calendar-multiget>`;
const SYNC = '<?xml version="1.0"?><d:sync-collection xmlns:d="DAV:"><d:sync-token/><d:sync-level>1</d:sync-level>'
  + '<d:prop><d:getetag/></d:prop></d:sync-collection>';

function bed(opts: FakeDavOptions = {}): FakeDav {
  const dav = FakeDav.icloud(opts);
  dav.addCalendar(CAL, { displayname: 'Home' });
  return dav;
}

interface Seen { status: number; headers: [string, string][]; body: string }
async function call(dav: FakeDav, method: string, path: string, headers: Record<string, string> = {}, body?: string): Promise<Seen> {
  const res = await dav.fetch(`${ORIGIN}${path}`, { method, headers, ...(body !== undefined ? { body } : {}) });
  return { status: res.status, headers: [...res.headers.entries()].sort(), body: await res.text() };
}
const etagHeader = (s: Seen): string | null => s.headers.find(([k]) => k === 'etag')?.[1] ?? null;

/** A fixed script touching every place a tag is shown or checked; returns everything the fake answered. */
async function script(dav: FakeDav): Promise<Seen[]> {
  const out: Seen[] = [];
  out.push(await call(dav, 'PUT', EVENT, { 'If-None-Match': '*', 'Content-Type': 'text/calendar' }, ICS));
  out.push(await call(dav, 'GET', EVENT));
  out.push(await call(dav, 'PROPFIND', EVENT, { Depth: '0' }, GETETAG));
  out.push(await call(dav, 'PROPFIND', CAL, { Depth: '1' }, GETETAG));
  out.push(await call(dav, 'REPORT', CAL, { Depth: '1' }, QUERY));
  out.push(await call(dav, 'REPORT', CAL, { Depth: '1' }, MULTIGET));
  out.push(await call(dav, 'REPORT', CAL, { Depth: '1' }, SYNC));
  out.push(await call(dav, 'PUT', EVENT, { 'If-Match': '"e1"' }, ICS));
  out.push(await call(dav, 'PUT', EVENT, { 'If-Match': '"e1"' }, ICS));          // stale → 412
  out.push(await call(dav, 'PUT', EVENT, { 'If-Match': 'W/"e2"' }, ICS));        // weak never matches → 412
  out.push(await call(dav, 'PUT', EVENT, { 'If-Match': '*' }, ICS));
  out.push(await call(dav, 'DELETE', EVENT, { 'If-Match': 'W/"e3"' }));
  out.push(await call(dav, 'DELETE', EVENT, { 'If-Match': '"e3"' }));
  return out;
}

describe('FakeDav etagStyle (D4c-0a)', () => {
  it('defaults to today\'s behaviour: byte-identical to an explicit etagStyle "strong"', async () => {
    const a = await script(bed());
    const b = await script(bed({ etagStyle: 'strong' }));
    expect(a).toEqual(b);
    expect(bed().etagStyle).toBe('strong');
    // And it is today's behaviour: strong everywhere, weak If-Match refused, strong accepted.
    expect(a.map((s) => s.status)).toEqual([201, 200, 207, 207, 207, 207, 207, 204, 412, 412, 204, 412, 204]);
    expect(JSON.stringify(a)).not.toContain('W/');
    expect(etagHeader(a[0]!)).toBe('"e1"');
    expect(etagHeader(a[1]!)).toBe('"e1"');
  });

  it('the public field switches the style after construction (no fixture edit needed)', async () => {
    const dav = bed();
    dav.putResource(EVENT, ICS);
    dav.etagStyle = 'weak-get';
    expect(etagHeader(await call(dav, 'GET', EVENT))).toBe('W/"e1"');
    dav.etagStyle = 'strong';
    expect(etagHeader(await call(dav, 'GET', EVENT))).toBe('"e1"');
  });

  const SHOWN: Record<FakeEtagStyle, { get: boolean; put: boolean; prop: boolean }> = {
    strong: { get: false, put: false, prop: false },
    'weak-get': { get: true, put: false, prop: false },
    'weak-all': { get: true, put: true, prop: true },
    'weak-only': { get: true, put: true, prop: true },
  };

  it.each(Object.keys(SHOWN) as FakeEtagStyle[])('style %s shows W/ exactly where specified, never in storage', async (style) => {
    const want = SHOWN[style];
    const form = (weak: boolean, tag: string): string => (weak ? `W/${tag}` : tag);
    const dav = bed({ etagStyle: style });
    const created = await call(dav, 'PUT', EVENT, { 'If-None-Match': '*' }, ICS);
    expect(created.status).toBe(201);
    expect(etagHeader(created)).toBe(form(want.put, '"e1"'));
    expect(dav.getResource(EVENT)?.etag).toBe('"e1"');           // stored tag is always strong
    expect(etagHeader(await call(dav, 'GET', EVENT))).toBe(form(want.get, '"e1"'));
    const prop = `<d:getetag>${form(want.prop, '&quot;e1&quot;')}</d:getetag>`;
    expect((await call(dav, 'PROPFIND', EVENT, { Depth: '0' }, GETETAG)).body).toContain(prop);
    expect((await call(dav, 'REPORT', CAL, { Depth: '1' }, QUERY)).body).toContain(prop);
    expect((await call(dav, 'REPORT', CAL, { Depth: '1' }, MULTIGET)).body).toContain(prop);
    expect((await call(dav, 'REPORT', CAL, { Depth: '1' }, SYNC)).body).toContain(prop);
    // putResource's return value is unchanged (strong).
    expect(dav.putResource(EVENT, ICS)).toBe('"e2"');
  });

  it.each(['strong', 'weak-get', 'weak-all'] as FakeEtagStyle[])('style %s: a strong If-Match succeeds, a weak one is 412 (strong comparison)', async (style) => {
    const dav = bed({ etagStyle: style });
    dav.putResource(EVENT, ICS);
    expect((await call(dav, 'PUT', EVENT, { 'If-Match': 'W/"e1"' }, ICS)).status).toBe(412);
    expect((await call(dav, 'DELETE', EVENT, { 'If-Match': 'W/"e1"' })).status).toBe(412);
    expect((await call(dav, 'PUT', EVENT, { 'If-Match': '"e1"' }, ICS)).status).toBe(204);
    expect((await call(dav, 'DELETE', EVENT, { 'If-Match': '"e2"' })).status).toBe(204);
    expect(dav.getResource(EVENT)).toBeUndefined();
  });

  it('weak-only: any If-Match except * is 412, for PUT and DELETE; * succeeds', async () => {
    const dav = bed({ etagStyle: 'weak-only' });
    dav.putResource(EVENT, ICS);
    for (const im of ['"e1"', 'W/"e1"', ' "e1" ', '"e9"']) {
      expect((await call(dav, 'PUT', EVENT, { 'If-Match': im }, 'changed')).status).toBe(412);
      expect((await call(dav, 'DELETE', EVENT, { 'If-Match': im })).status).toBe(412);
    }
    expect(dav.getResource(EVENT)?.body).toBe(ICS);
    const put = await call(dav, 'PUT', EVENT, { 'If-Match': '*' }, 'changed');
    expect(put.status).toBe(204);
    expect(etagHeader(put)).toBe('W/"e2"');
    expect((await call(dav, 'DELETE', EVENT, { 'If-Match': ' * ' })).status).toBe(204);
    expect(dav.getResource(EVENT)).toBeUndefined();
    // Create (If-None-Match: *) is unaffected.
    expect((await call(dav, 'PUT', EVENT, { 'If-None-Match': '*' }, ICS)).status).toBe(201);
  });

  it('omitPutEtag still omits the header under a weak style', async () => {
    const dav = bed({ etagStyle: 'weak-all', omitPutEtag: true });
    expect(etagHeader(await call(dav, 'PUT', EVENT, { 'If-None-Match': '*' }, ICS))).toBeNull();
  });
});
