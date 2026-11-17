// D4c-0a: weak and strong entity tags through the real CalendarService, FakeDav and the egress pin.
//
// Live failure (HEAD 89bb7f9): iCloud answered a GET of an event with `ETag: W/"x"` while listings and the create
// reported `"x"`. The bridge compared the GET's tag with the client's by exact string and then sent the CLIENT's value
// in If-Match, so no etag the client could hold worked. The first describe block replays the owner's four live
// attempts against FakeDav's 'weak-get' style (only the GET header is weak) and must fail on that code.
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CalendarWriteResult } from '../../../src/core/services';
import { DavClient } from '../../../src/protocols/dav/client';
import { APPLE_INVITATION, PLAIN, WEEKLY_DST } from '../../fixtures/ical/events';
import { CAL, calendarBed, rejectsWith, type CalendarBed } from '../../fixtures/dav/calendar/setup';
import type { FakeEtagStyle } from '../../fakes/fake-dav';

const BERLIN = { OWNER_TIMEZONE: 'Europe/Berlin' };
const when = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };
const RANGE = { start: { date: '2026-11-19' }, end: { date: '2026-11-22' }, limit: 50 };
const STRONG_RE = /^"[^"]*"$/;
const STYLES: FakeEtagStyle[] = ['strong', 'weak-get', 'weak-all', 'weak-only'];
const WORKING: FakeEtagStyle[] = ['strong', 'weak-get', 'weak-all'];

function bedWith(style: FakeEtagStyle, o: Parameters<typeof calendarBed>[0] = {}): CalendarBed {
  const bed = calendarBed(o);
  bed.dav.etagStyle = style;
  return bed;
}

const lastIfMatch = (bed: CalendarBed, method: 'PUT' | 'DELETE'): string | null => bed.dav.requestsFor(method).at(-1)?.headers.get('if-match') ?? null;
const quota = (bed: CalendarBed, key: 'calendar-writes' | 'deletes'): number => bed.t.state.quotaUsed(key, 'utc-day');

/** Records, for every PUT/DELETE of `path`, the If-Match sent and the tag the server held at that moment. */
function watchWrites(bed: CalendarBed, path: string): { method: string; ifMatch: string | null; held: string | null }[] {
  const seen: { method: string; ifMatch: string | null; held: string | null }[] = [];
  for (const m of ['PUT', 'DELETE']) {
    bed.dav.route(m, path, (r, d) => {
      seen.push({ method: m, ifMatch: r.headers.get('if-match'), held: d.getResource(path)?.etag ?? null });
      return null;
    });
  }
  return seen;
}

function noWriteSideEffects(bed: CalendarBed, before: { puts: number; deletes: number; writes: number }): void {
  expect(bed.dav.requestsFor('PUT')).toHaveLength(before.puts);
  expect(bed.dav.requestsFor('DELETE')).toHaveLength(before.deletes);
  expect(bed.t.state.backups).toHaveLength(0);
  expect(quota(bed, 'calendar-writes')).toBe(before.writes);
  expect(quota(bed, 'deletes')).toBe(0);
}

// ------------------------------------------------------------------------------------------------------------------

describe('REGRESSION: the live weak-GET failure (iCloud shows W/"x" on a GET, "x" everywhere else)', () => {
  /** Create, get and list in a fresh 'weak-get' bed; all three must show the identical strong tag. */
  async function created(): Promise<{ bed: CalendarBed; eventId: string; path: string; tag: string; got: string | null; listed: string | null }> {
    const bed = bedWith('weak-get');
    const c = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'Leftover', ...when });
    const path = bed.dav.requestsFor('PUT')[0]!.path;
    const tag = bed.dav.getResource(path)!.etag;                  // the server's (strong) tag, '"e1"'
    expect(tag).toMatch(STRONG_RE);
    expect(c.etag).toBe(tag);
    const got = (await bed.svc.getEvent(c.eventId)).etag;
    const listed = (await bed.svc.listEvents(RANGE)).items.find((i) => i.eventId === c.eventId)?.etag ?? null;
    // Soft, so that on the old code the write below still runs and shows the second half of the failure.
    expect.soft(got, 'calendar_get_event must show the same (strong) etag as create').toBe(tag);
    expect.soft(listed, 'calendar_list_events must show the same (strong) etag as create').toBe(tag);
    return { bed, eventId: c.eventId, path, tag, got, listed };
  }

  it.each([
    ['(a) update with the strong tag "x"', 'update', (t: string) => t],
    ['(b) update with the weak form W/"x"', 'update', (t: string) => `W/${t}`],
    ['(d) delete with the weak form W/"x"', 'delete', (t: string) => `W/${t}`],
  ] as const)('%s succeeds and the wire If-Match is the strong tag', async (_n, op, form) => {
    const s = await created();
    const etag = form(s.tag);
    if (op === 'update') {
      const r = await s.bed.svc.updateEvent({ eventId: s.eventId, etag, scope: 'all', changes: { summary: 'Renamed' } });
      expect(lastIfMatch(s.bed, 'PUT')).toBe(s.tag);
      expect(s.bed.dav.getResource(s.path)!.body).toContain('SUMMARY:Renamed');
      expect(r.etag).toBe(s.bed.dav.getResource(s.path)!.etag);
      expect(r.etag).toMatch(STRONG_RE);
    } else {
      const r = await s.bed.svc.deleteEvent({ eventId: s.eventId, etag, scope: 'all' });
      expect(lastIfMatch(s.bed, 'DELETE')).toBe(s.tag);
      expect(s.bed.dav.getResource(s.path)).toBeUndefined();
      expect(r.etag).toBeNull();
    }
    expect(s.bed.t.state.backups).toHaveLength(1);
  });

  it('(c) update with the bare unquoted value x is a conflict: no PUT, no backup, no quota used', async () => {
    const s = await created();
    await rejectsWith(s.bed.svc.updateEvent({ eventId: s.eventId, etag: s.tag.slice(1, -1), scope: 'all', changes: { summary: 'Renamed' } }), 'conflict');
    noWriteSideEffects(s.bed, { puts: 1, deletes: 0, writes: 1 });            // only the create's PUT and quota
    expect(s.bed.dav.getResource(s.path)!.body).toContain('SUMMARY:Leftover');
  });
});

// ------------------------------------------------------------------------------------------------------------------

describe('the service hands the READ\'s tag to the DAV client, not the client\'s (as contacts does)', () => {
  afterEach(() => { vi.restoreAllMocks(); });

  // The service's writes reach the DAV client through its one transport method, send (the connector handles' DAV
  // transport); this pins the If-Match each PUT and DELETE hands it. (The old service handed the tag to the client's put
  // and delete; that hand-over is pinned against the frozen client in test/unit/oracle/calendar-heads.test.ts.)
  it.each(WORKING)('style %s: update, delete-this, delete-all and respond pass the GET\'s strong tag', async (style) => {
    const puts: string[] = [];
    const deletes: string[] = [];
    const send = DavClient.prototype.send;
    vi.spyOn(DavClient.prototype, 'send').mockImplementation(function (this: DavClient, ...a: Parameters<DavClient['send']>) {
      const ifMatch = a[2]['If-Match'];
      if (a[0] === 'PUT' && ifMatch !== undefined) puts.push(ifMatch);
      if (a[0] === 'DELETE' && ifMatch !== undefined) deletes.push(ifMatch);
      return send.apply(this, a);
    });
    const bed = bedWith(style, { env: BERLIN });
    const plain = bed.seed(CAL.home, 'plain.ics', PLAIN);
    const weekly = bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    const inv = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    const u = await bed.svc.updateEvent({ eventId: plain.eventId, etag: `W/${plain.etag}`, scope: 'all', changes: { summary: 'x' } });
    await bed.svc.deleteEvent({ eventId: weekly.eventId, etag: `W/${weekly.etag}`, scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' });
    await bed.svc.respond({ eventId: inv.eventId, etag: `W/${inv.etag}`, response: 'accepted' });
    await bed.svc.deleteEvent({ eventId: plain.eventId, etag: `W/${u.etag!}`, scope: 'all' });
    expect(puts).toEqual([plain.etag, weekly.etag, inv.etag]);
    expect(deletes).toEqual([u.etag]);
  });
});

// ------------------------------------------------------------------------------------------------------------------

describe('create → get → update → update → delete chains, each call using the etag the previous one returned', () => {
  it.each(WORKING)('style %s', async (style) => {
    const bed = bedWith(style);
    const returned: (string | null)[] = [];
    const c = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'Chain', ...when });
    const path = bed.dav.requestsFor('PUT')[0]!.path;
    const seen = watchWrites(bed, path);
    returned.push(c.etag);
    const g = await bed.svc.getEvent(c.eventId);
    returned.push(g.etag);
    const listed = (await bed.svc.listEvents(RANGE)).items.find((i) => i.eventId === c.eventId)!;
    returned.push(listed.etag);
    const u1 = await bed.svc.updateEvent({ eventId: c.eventId, etag: g.etag!, scope: 'all', changes: { summary: 'Chain 2' } });
    returned.push(u1.etag);
    const u2 = await bed.svc.updateEvent({ eventId: c.eventId, etag: u1.etag!, scope: 'all', changes: { summary: 'Chain 3' } });
    returned.push(u2.etag);
    const g2 = await bed.svc.getEvent(c.eventId);
    returned.push(g2.etag);
    expect(g2.summary.text).toBe('Chain 3');
    const d = await bed.svc.deleteEvent({ eventId: c.eventId, etag: g2.etag!, scope: 'all' });
    expect(d.etag).toBeNull();
    for (const e of returned) {
      expect(e).toMatch(STRONG_RE);
      expect(e).not.toContain('W/');
    }
    expect(c.etag).toBe(g.etag);
    expect(g.etag).toBe(listed.etag);
    expect(u2.etag).toBe(g2.etag);
    // Every If-Match is the strong form of the tag the bridge just read (= the tag the server holds).
    expect(seen.map((x) => x.method)).toEqual(['PUT', 'PUT', 'DELETE']);
    for (const x of seen) {
      expect(x.ifMatch).toBe(x.held);
      expect(x.ifMatch).toMatch(STRONG_RE);
    }
    expect(bed.dav.getResource(path)).toBeUndefined();
    expect(bed.t.state.backups.map((b) => b.meta.op)).toEqual(['update', 'update', 'delete']);
  });
});

describe('respond and delete-one-occurrence with the tag from a weak GET', () => {
  it('respond with the etag from calendar_get_event (weak-get): succeeds, wire strong', async () => {
    const bed = bedWith('weak-get');
    const ev = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    const g = await bed.svc.getEvent(ev.eventId);
    const r = await bed.svc.respond({ eventId: ev.eventId, etag: g.etag!, response: 'accepted' });
    expect(lastIfMatch(bed, 'PUT')).toBe(ev.etag);
    expect(r.etag).toBe(bed.dav.getResource(ev.path)!.etag);
    expect(bed.dav.getResource(ev.path)!.body.replace(/\r\n /g, '')).toContain('PARTSTAT=ACCEPTED');
    expect(r.backupId).toBe(1);
  });

  it.each(['strong', 'weak'] as const)('respond with the %s form of the tag (weak-get): succeeds, wire strong', async (form) => {
    const bed = bedWith('weak-get');
    const ev = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    await bed.svc.respond({ eventId: ev.eventId, etag: form === 'weak' ? `W/${ev.etag}` : ev.etag, response: 'declined' });
    expect(lastIfMatch(bed, 'PUT')).toBe(ev.etag);
  });

  it.each(WORKING)('delete scope this with a weak client tag (style %s): PUT with the strong tag', async (style) => {
    const bed = bedWith(style, { env: BERLIN });
    const w = bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    const r = await bed.svc.deleteEvent({ eventId: w.eventId, etag: `W/${w.etag}`, scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' });
    expect(lastIfMatch(bed, 'PUT')).toBe(w.etag);
    expect(bed.dav.requestsFor('DELETE')).toHaveLength(0);
    expect(r.recurrenceId).toBe('2026-10-21T07:00:00Z');
    expect(r.etag).toMatch(STRONG_RE);
    expect(bed.dav.getResource(w.path)!.body).toContain('EXDATE;TZID=Europe/Berlin:20261021T090000');
  });
});

// ------------------------------------------------------------------------------------------------------------------

describe('a genuinely changed item is refused before any write, backup or quota', () => {
  const OPS = ['update', 'delete all', 'delete this', 'respond'] as const;
  const cases = STYLES.flatMap((style) => OPS.flatMap((op) => (['strong', 'weak'] as const).map((form) => [style, op, form] as const)));

  it.each(cases)('style %s, %s, old tag in %s form → conflict', async (style, op, form) => {
    const bed = bedWith(style, { env: BERLIN });
    const ics = op === 'respond' ? APPLE_INVITATION : op === 'delete this' ? WEEKLY_DST : PLAIN;
    const ev = bed.seed(CAL.home, 'ev.ics', ics);
    // Someone else changes the item: a new body and a new tag (the old one is now stale in every form).
    const newTag = bed.dav.putResource(ev.path, ics.replace('END:VEVENT', 'DESCRIPTION:changed elsewhere\r\nEND:VEVENT'));
    expect(newTag).not.toBe(ev.etag);
    const etag = form === 'weak' ? `W/${ev.etag}` : ev.etag;
    let p: Promise<CalendarWriteResult>;
    if (op === 'update') p = bed.svc.updateEvent({ eventId: ev.eventId, etag, scope: 'all', changes: { summary: 'x' } });
    else if (op === 'delete all') p = bed.svc.deleteEvent({ eventId: ev.eventId, etag, scope: 'all' });
    else if (op === 'delete this') p = bed.svc.deleteEvent({ eventId: ev.eventId, etag, scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' });
    else p = bed.svc.respond({ eventId: ev.eventId, etag, response: 'accepted' });
    await rejectsWith(p, 'conflict');
    noWriteSideEffects(bed, { puts: 0, deletes: 0, writes: 0 });
    expect(bed.dav.getResource(ev.path)!.etag).toBe(newTag);
  });

  it.each(STYLES)('style %s: a client * is a conflict with no write', async (style) => {
    const bed = bedWith(style);
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: '*', scope: 'all', changes: { summary: 'x' } }), 'conflict');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: '*', scope: 'all' }), 'conflict');
    noWriteSideEffects(bed, { puts: 0, deletes: 0, writes: 0 });
  });

  it.each(STYLES)('style %s: another opaque value in either form is a conflict', async (style) => {
    const bed = bedWith(style);
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    for (const etag of ['"e2"', 'W/"e2"', '"E1"', 'W/"e1x"', '"e1" ', 'w/"e1"']) {
      await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag, scope: 'all', changes: { summary: 'x' } }), 'conflict');
    }
    noWriteSideEffects(bed, { puts: 0, deletes: 0, writes: 0 });
  });
});

describe('server-side refusals still fail closed', () => {
  it('a change racing our GET and PUT (weak-get): 412 → conflict; the If-Match sent was strong', async () => {
    const bed = bedWith('weak-get');
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    bed.dav.route('PUT', ev.path, (_r, d) => { d.putResource(ev.path, PLAIN.replace('Gym', 'Other')); return null; });
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: `W/${ev.etag}`, scope: 'all', changes: { summary: 'x' } }), 'conflict');
    expect(lastIfMatch(bed, 'PUT')).toBe(ev.etag);
    expect(bed.dav.getResource(ev.path)!.body).toContain('SUMMARY:Other');
  });

  it.each(['strong', 'weak'] as const)('weak-only (no strong validator), %s client form: conflict from the 412; one PUT, item unchanged, backup recorded', async (form) => {
    const bed = bedWith('weak-only');
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: form === 'weak' ? `W/${ev.etag}` : ev.etag, scope: 'all', changes: { summary: 'x' } }), 'conflict');
    expect(bed.dav.requestsFor('PUT')).toHaveLength(1);
    expect(lastIfMatch(bed, 'PUT')).toBe(ev.etag);
    expect(bed.dav.getResource(ev.path)!.body).toBe(PLAIN);
    expect(bed.dav.getResource(ev.path)!.etag).toBe(ev.etag);
    expect(bed.t.state.backups).toHaveLength(1);                 // SEC-47 order: the backup precedes the PUT
    expect(bed.t.records().some((r) => r.event === 'upstream' && r.status === 412)).toBe(true);
  });

  it('weak-only: delete is a conflict from the 412 and the item stays', async () => {
    const bed = bedWith('weak-only');
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: `W/${ev.etag}`, scope: 'all' }), 'conflict');
    expect(bed.dav.requestsFor('DELETE')).toHaveLength(1);
    expect(lastIfMatch(bed, 'DELETE')).toBe(ev.etag);
    expect(bed.dav.getResource(ev.path)).toBeDefined();
  });

  it('a GET without an ETag header is still upstream_unavailable{etag_missing}, with no write', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    bed.dav.route('GET', ev.path, (_r, d) => new Response(d.getResource(ev.path)!.body, { status: 200, headers: { 'Content-Type': 'text/calendar' } }));
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'x' } }), 'upstream_unavailable', 'etag_missing');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' }), 'upstream_unavailable', 'etag_missing');
    noWriteSideEffects(bed, { puts: 0, deletes: 0, writes: 0 });
  });
});

describe('post-write etag', () => {
  it('omitPutEtag + weak-all: the PROPFIND fallback value is returned in strong form (create and update)', async () => {
    const bed = bedWith('weak-all', { omitPutEtag: true });
    const c = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when });
    const path = bed.dav.requestsFor('PUT')[0]!.path;
    expect(bed.dav.requestsFor('PROPFIND', path)).toHaveLength(1);
    expect(c.etag).toBe(bed.dav.getResource(path)!.etag);
    expect(c.etag).toMatch(STRONG_RE);
    const u = await bed.svc.updateEvent({ eventId: c.eventId, etag: c.etag!, scope: 'all', changes: { summary: 'y' } });
    expect(u.etag).toBe(bed.dav.getResource(path)!.etag);
    expect(u.etag).toMatch(STRONG_RE);
  });

  it('weak-all: the PUT response header is returned in strong form', async () => {
    const bed = bedWith('weak-all');
    const c = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when });
    expect(bed.dav.requestsFor('PROPFIND', bed.dav.requestsFor('PUT')[0]!.path)).toHaveLength(0);
    expect(c.etag).toMatch(STRONG_RE);
  });
});
