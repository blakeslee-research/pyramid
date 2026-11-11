// CalendarService end to end over FakeDav + FakeState + the real egress pin (DESIGN §6.7, §9.4, §9.5, §9.7).
// Covers listing and expansion, get, create/update/delete flows, 412 conflicts, lost PUT responses
// ('outcome unknown') with idempotency, 503 retries, backups before overwrite/delete (SEC-47), quotas (SEC-22),
// family switches, and the TEST_PASSWORD canary.
import ICAL from 'ical.js';
import { describe, expect, it } from 'vitest';
import { createCalendarService } from '../../../src/calendar/service';
import { withIdempotency } from '../../../src/core/idempotency';
import { encodePathId } from '../../../src/core/ids';
import type { EventInstance } from '../../../src/core/services';
import {
  ALL_DAY_MULTI, APPLE_INVITATION, DAILY_TEN_YEARS, FLOATING_AND_UTC, PLAIN, WEEKLY_DST,
} from '../../fixtures/ical/events';
import { CAL, calendarBed, rejectsWith } from '../../fixtures/dav/calendar/setup';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { FakeDav } from '../../fakes/fake-dav';

const BERLIN = { OWNER_TIMEZONE: 'Europe/Berlin' };
const when = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };

function startOf(i: EventInstance): string {
  return 'date' in i.start ? i.start.date : i.start.dateTime;
}

describe('listing', () => {
  it('lists calendars with ids, names, colors and the default', async () => {
    const bed = calendarBed();
    const cals = await bed.svc.listCalendars();
    expect(cals.map((c) => c.name)).toEqual(['Family', 'Home', 'From a friend', 'Public', 'Invited', 'Holidays', 'Read only']);
    expect(cals.find((c) => c.isDefault)!.id).toBe(encodePathId('k1', CAL.home));
  });

  it('expands recurring, all-day, floating and UTC events across calendars, sorted by start', async () => {
    const bed = calendarBed({ env: BERLIN });
    bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    bed.seed(CAL.home, 'trip.ics', ALL_DAY_MULTI);
    bed.seed(CAL.family, 'mixed.ics', FLOATING_AND_UTC);
    bed.seed(CAL.home, 'daily.ics', DAILY_TEN_YEARS);
    const page = await bed.svc.listEvents({ start: { date: '2026-11-01' }, end: { date: '2026-12-01' }, limit: 200 });
    const items = page.items;
    expect(page.nextCursor).toBeNull();
    expect(items.filter((i) => i.summary.text === 'Standup')).toHaveLength(30);
    expect(items.filter((i) => i.summary.text.startsWith('Team sync')).map(startOf)).toEqual([
      '2026-11-05T10:00:00+01:00', '2026-11-18T09:00:00+01:00', '2026-11-25T09:00:00+01:00',
    ]);
    const trip = items.find((i) => i.summary.text === 'Weekend trip')!;
    expect(trip).toMatchObject({ allDay: true, start: { date: '2026-11-20' }, end: { date: '2026-11-23' }, recurrenceId: null, isRecurring: false, readOnly: false });
    const floating = items.find((i) => i.summary.text === 'Floating')!;
    expect(floating.start).toEqual({ dateTime: '2026-11-12T08:00:00+01:00', timeZone: null });
    expect(floating.readOnly).toBe(true);                       // in a shared calendar
    expect(items.find((i) => i.summary.text === 'UTC')!.end).toEqual({ dateTime: '2026-11-12T08:45:00Z', timeZone: 'UTC' });
    // Sorted by start instant.
    const keys = items.map((i) => Date.parse('date' in i.start ? `${i.start.date}T00:00:00+01:00` : i.start.dateTime));
    expect([...keys].sort((a, b) => a - b)).toEqual(keys);
  });

  it('pages with a cursor bound to the query, filters by text and calendar', async () => {
    const bed = calendarBed({ env: BERLIN });
    bed.seed(CAL.home, 'daily.ics', DAILY_TEN_YEARS);
    bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    const q = { start: { date: '2026-11-01' }, end: { date: '2026-11-11' }, calendarIds: [bed.calId(CAL.home)] };
    const p1 = await bed.svc.listEvents({ ...q, limit: 4 });
    expect(p1.items).toHaveLength(4);
    expect(p1.nextCursor).toMatch(/^p1\./);
    const p2 = await bed.svc.listEvents({ ...q, limit: 4, cursor: p1.nextCursor! });
    expect(p2.items[0]!.recurrenceId).not.toBe(p1.items[3]!.recurrenceId);
    const all = await bed.svc.listEvents({ ...q, limit: 50 });
    expect([...p1.items, ...p2.items].map((i) => i.recurrenceId)).toEqual(all.items.slice(0, 8).map((i) => i.recurrenceId));
    // A cursor from another query is rejected.
    await rejectsWith(bed.svc.listEvents({ ...q, text: 'x', limit: 4, cursor: p1.nextCursor! }), 'invalid_input');
    const sync = await bed.svc.listEvents({ ...q, text: 'SYNC', limit: 50 });
    expect(sync.items.map((i) => i.summary.text)).toEqual(['Team sync (moved)']);
    expect((await bed.svc.listEvents({ ...q, calendarIds: [bed.calId(CAL.family)], limit: 50 })).items).toEqual([]);
  });

  it('validates the range (≤ 93 days, end after start) and unknown calendars', async () => {
    const bed = calendarBed();
    await rejectsWith(bed.svc.listEvents({ start: { date: '2026-01-01' }, end: { date: '2026-06-01' }, limit: 10 }), 'invalid_input');
    await rejectsWith(bed.svc.listEvents({ start: { date: '2026-01-02' }, end: { date: '2026-01-01' }, limit: 10 }), 'invalid_input');
    await rejectsWith(bed.svc.listEvents({ start: { date: '2026-01-01' }, end: { date: '2026-01-02' }, limit: 0 }), 'invalid_input');
    await rejectsWith(bed.svc.listEvents({ start: { date: '2026-01-01' }, end: { date: '2026-01-02' }, calendarIds: [encodePathId('k1', '/123/calendars/nope/')], limit: 5 }), 'not_found');
    expect(bed.writes()).toEqual([]);
  });

  it('skips a resource whose calendar-data is not valid iCalendar and logs it', async () => {
    const bed = calendarBed();
    bed.seed(CAL.home, 'broken.ics', 'BEGIN:VCALENDAR\r\nthis is not ical');
    bed.seed(CAL.home, 'plain.ics', PLAIN);
    const page = await bed.svc.listEvents({ start: { date: '2026-11-17' }, end: { date: '2026-11-18' }, limit: 10 });
    expect(page.items.map((i) => i.summary.text)).toEqual(['Gym']);
    expect(bed.t.records().some((r) => r.event === 'upstream' && r.reason === 'ical_skipped')).toBe(true);
  });
});

describe('getEvent', () => {
  it('returns the series or one instance; an excluded or unknown instance is not_found', async () => {
    const bed = calendarBed({ env: BERLIN });
    const ev = bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    const series = await bed.svc.getEvent(ev.eventId);
    expect(series).toMatchObject({ isRecurring: true, recurrenceId: null, rrule: 'FREQ=WEEKLY;BYDAY=WE', etag: ev.etag, calendarId: bed.calId(CAL.home) });
    const one = await bed.svc.getEvent(ev.eventId, '2026-11-04T08:00:00Z');
    expect(one.summary.text).toBe('Team sync (moved)');
    expect(one.start).toEqual({ dateTime: '2026-11-05T10:00:00+01:00', timeZone: 'Europe/Berlin' });
    await rejectsWith(bed.svc.getEvent(ev.eventId, '2026-10-14T07:00:00Z'), 'not_found');
    await rejectsWith(bed.svc.getEvent(encodePathId('e1', `${CAL.home}missing.ics`)), 'not_found');
    await rejectsWith(bed.svc.getEvent(encodePathId('e1', '/999/calendars/home/x.ics')), 'invalid_input');
    await rejectsWith(bed.svc.getEvent('e1.not*valid'), 'invalid_input');
  });
});

describe('create', () => {
  it('PUTs with If-None-Match: * into the default calendar and returns the new id and etag', async () => {
    const bed = calendarBed();
    const r = await bed.svc.createEvent({ summary: 'Lunch', ...when });
    const put = bed.dav.requestsFor('PUT')[0]!;
    expect(put.headers.get('if-none-match')).toBe('*');
    expect(put.headers.get('if-match')).toBeNull();
    expect(r).toEqual({ eventId: encodePathId('e1', put.path), etag: bed.dav.getResource(put.path)!.etag, recurrenceId: null, gate: { decision: 'none' }, backupId: null });
    expect(bed.t.state.quotaUsed('calendar-writes', 'utc-day')).toBe(1);
    const got = await bed.svc.getEvent(r.eventId);
    expect(got.summary.text).toBe('Lunch');
  });

  it('falls back to a PROPFIND for the etag when the PUT response has none', async () => {
    const bed = calendarBed({ omitPutEtag: true });
    const r = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when });
    expect(r.etag).toMatch(/^"e\d+"$/);
  });

  it('a lost PUT response → outcome_unknown (never retried); with an idempotency key the retry is refused too', async () => {
    const bed = calendarBed();
    bed.dav.inject({ method: 'PUT', network: 'after' });
    const input = { calendarId: bed.calId(CAL.home), summary: 'Maybe', ...when };
    const run = () => withIdempotency(bed.t.state, 'key-0001-abcd', 'calendar_create_event', input, () => bed.svc.createEvent(input));
    const e = await rejectsWith(run(), 'outcome_unknown');
    expect(e.detail.hint).toBeDefined();
    expect(bed.dav.requestsFor('PUT')).toHaveLength(1);          // not retried
    expect(bed.dav.resources.size).toBe(1);                       // …although the server did apply it
    await rejectsWith(run(), 'outcome_unknown');                  // the replay does not create a duplicate
    expect(bed.dav.requestsFor('PUT')).toHaveLength(1);
  });

  it('a create that 503s and then 412s on the retry → outcome_unknown', async () => {
    const bed = calendarBed();
    bed.dav.inject({ method: 'PUT', status: 503, headers: { 'Retry-After': '0' } });
    bed.dav.inject({ method: 'PUT', status: 412 });
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'outcome_unknown');
  });

  it('retries 503s on reads and on the PUT', async () => {
    const bed = calendarBed();
    bed.dav.inject({ method: 'PROPFIND', path: CAL.home, status: 503, headers: { 'Retry-After': '0' }, times: 2 });
    bed.dav.inject({ method: 'PUT', status: 503, headers: { 'Retry-After': '0' }, times: 2 });
    const r = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when });
    expect(r.etag).not.toBeNull();
    expect(bed.dav.requestsFor('PROPFIND', CAL.home)).toHaveLength(3);
    expect(bed.dav.requestsFor('PUT')).toHaveLength(3);
  });

  it('gives up after the PUT retry budget with upstream_unavailable', async () => {
    const bed = calendarBed();
    bed.dav.inject({ method: 'PUT', status: 503, headers: { 'Retry-After': '0' }, times: Infinity });
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'upstream_unavailable');
    expect(bed.dav.requestsFor('PUT')).toHaveLength(3);
  });
});

describe('update', () => {
  it('stale etag → conflict before anything is written', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: '"stale"', scope: 'all', changes: { summary: 'x' } }), 'conflict');
    expect(bed.writes()).toEqual([]);
    expect(bed.t.state.backups).toHaveLength(0);
  });

  it('a 412 on the PUT itself (concurrent change) → conflict', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    bed.dav.route('PUT', ev.path, (_req, dav) => { dav.putResource(ev.path, PLAIN); return null; });   // someone else wrote first
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'x' } }), 'conflict');
    expect(bed.dav.requestsFor('PUT')[0]!.headers.get('if-match')).toBe(ev.etag);
  });

  it('a lost PUT response on update → outcome_unknown', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    bed.dav.inject({ method: 'PUT', network: 'before' });
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'x' } }), 'outcome_unknown');
    expect(bed.dav.requestsFor('PUT')).toHaveLength(1);
  });

  it('backs up the previous ICS BEFORE the overwrite, and returns the backup id', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    let backupsAtPut = -1;
    bed.dav.route('PUT', ev.path, () => { backupsAtPut = bed.t.state.backups.length; return null; });
    const r = await bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'Gym (late)', end: { dateTime: '2026-11-17T19:00Z' } } });
    expect(backupsAtPut).toBe(1);
    expect(bed.t.state.backups[0]).toMatchObject({ body: PLAIN, meta: { kind: 'event', op: 'update', target: ev.eventId, cid: 'cid-test-0001' } });
    expect(r).toMatchObject({ eventId: ev.eventId, backupId: bed.t.state.backups[0]!.meta.id, recurrenceId: null, gate: { decision: 'none' } });
    expect(r.etag).toBe(bed.dav.getResource(ev.path)!.etag);
    const body = bed.dav.getResource(ev.path)!.body;
    expect(body).toContain('SUMMARY:Gym (late)');
    expect(body).toContain('DTEND:20261117T190000Z');
  });

  it('a failing backup blocks the write (fail closed)', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    bed.t.state.failNext('putBackup');
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'x' } }), 'internal', 'backup_failed');
    expect(bed.writes()).toEqual([]);
    expect(bed.dav.getResource(ev.path)!.body).toBe(PLAIN);
  });

  it('an original over 1,000,000 chars → too_large{backup_too_large}, nothing written', async () => {
    const bed = calendarBed();
    const huge = PLAIN.replace('SUMMARY:Gym', `SUMMARY:Gym\r\nDESCRIPTION:${'x'.repeat(1_000_001)}`);
    const ev = bed.seed(CAL.home, 'huge.ics', huge);
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'x' } }), 'too_large', 'backup_too_large');
    expect(bed.writes()).toEqual([]);
  });

  it('scope this edits one instance of a recurring event (override in the master form)', async () => {
    const bed = calendarBed({ env: BERLIN });
    const ev = bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    const r = await bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'this', recurrenceId: '2026-10-21T07:00:00Z', changes: { start: { dateTime: '2026-10-21T11:00', timeZone: 'Europe/Berlin' } } });
    expect(r.recurrenceId).toBe('2026-10-21T07:00:00Z');
    const one = await bed.svc.getEvent(ev.eventId, '2026-10-21T07:00:00Z');
    expect(one.start).toEqual({ dateTime: '2026-10-21T11:00:00+02:00', timeZone: 'Europe/Berlin' });
    expect(one.end).toEqual({ dateTime: '2026-10-21T11:30:00+02:00', timeZone: 'Europe/Berlin' });   // duration kept
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: r.etag!, scope: 'this', changes: { summary: 'x' } }), 'invalid_input');
  });
});

describe('delete', () => {
  it('scope all: deletes quota, backup (op delete) BEFORE the DELETE with If-Match', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    let backupsAtDelete = -1;
    bed.dav.route('DELETE', ev.path, () => { backupsAtDelete = bed.t.state.backups.length; return null; });
    const r = await bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' });
    expect(backupsAtDelete).toBe(1);
    expect(bed.t.state.backups[0]).toMatchObject({ body: PLAIN, meta: { op: 'delete', kind: 'event' } });
    expect(r).toEqual({ eventId: ev.eventId, etag: null, recurrenceId: null, gate: { decision: 'none' }, backupId: 1 });
    expect(bed.dav.requestsFor('DELETE')[0]!.headers.get('if-match')).toBe(ev.etag);
    expect(bed.dav.getResource(ev.path)).toBeUndefined();
    expect(bed.t.state.quotaUsed('deletes', 'utc-day')).toBe(1);
    expect(bed.t.state.quotaUsed('calendar-writes', 'utc-day')).toBe(1);
  });

  it('a failing backup blocks the DELETE', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    bed.t.state.failNext('putBackup');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' }), 'internal');
    expect(bed.writes()).toEqual([]);
    expect(bed.dav.getResource(ev.path)).toBeDefined();
  });

  it('the deletes quota caps scope-all deletes (daily_cap_reached, no DELETE); instance deletes do not use it', async () => {
    const bed = calendarBed({ env: { LIMIT_DELETES_PER_DAY: '1', OWNER_TIMEZONE: 'Europe/Berlin' } });
    const a = bed.seed(CAL.home, 'a.ics', PLAIN);
    const b = bed.seed(CAL.home, 'b.ics', PLAIN.replace('PLAIN-2', 'PLAIN-3'));
    const w = bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    await bed.svc.deleteEvent({ eventId: a.eventId, etag: a.etag, scope: 'all' });
    const e = await rejectsWith(bed.svc.deleteEvent({ eventId: b.eventId, etag: b.etag, scope: 'all' }), 'daily_cap_reached');
    expect(e.detail.limit).toBe(1);
    expect(bed.dav.requestsFor('DELETE')).toHaveLength(1);
    expect(bed.t.state.backups).toHaveLength(1);
    expect(bed.t.records().some((r) => r.event === 'quota' && r.reason === 'deletes')).toBe(true);
    // An instance delete is an update (EXDATE): allowed, backed up with op 'update'.
    const r = await bed.svc.deleteEvent({ eventId: w.eventId, etag: w.etag, scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' });
    expect(r.recurrenceId).toBe('2026-10-21T07:00:00Z');
    expect(bed.t.state.backups.at(-1)!.meta.op).toBe('update');
    expect(bed.dav.getResource(w.path)!.body).toContain('EXDATE;TZID=Europe/Berlin:20261021T090000');
    await rejectsWith(bed.svc.getEvent(w.eventId, '2026-10-21T07:00:00Z'), 'not_found');
  });

  it('the calendar-writes quota caps all writes', async () => {
    const bed = calendarBed({ env: { LIMIT_CALENDAR_WRITES_PER_DAY: '1' } });
    await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'one', ...when });
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'two', ...when }), 'daily_cap_reached');
    expect(bed.dav.requestsFor('PUT')).toHaveLength(1);
  });

  it('no cap configured (absent or empty): far past the old defaults, writes and deletes proceed and are still counted', async () => {
    for (const env of [{}, { LIMIT_CALENDAR_WRITES_PER_DAY: '', LIMIT_DELETES_PER_DAY: '' }]) {
      const bed = calendarBed({ env });
      await bed.t.state.countQuota('calendar-writes', 5000);
      await bed.t.state.countQuota('deletes', 500);
      const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
      await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'past the old cap', ...when });
      const r = await bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' });
      expect(r.backupId).toBe(1);   // the backup before a delete is unchanged
      expect(bed.dav.getResource(ev.path)).toBeUndefined();
      expect(bed.t.state.quotaUsed('calendar-writes', 'utc-day')).toBe(5002);
      expect(bed.t.state.quotaUsed('deletes', 'utc-day')).toBe(501);
      expect(bed.t.state.calls.some((c) => c.method === 'consumeQuota' && c.args[3] === 'utc-day')).toBe(false);
    }
  });

  it('no cap configured: a failure to COUNT is logged and does not block the write', async () => {
    const bed = calendarBed();
    bed.t.state.failNext('countQuota');
    await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'counted or not', ...when });
    expect(bed.dav.requestsFor('PUT')).toHaveLength(1);
    expect(bed.t.records().some((r) => r.event === 'quota' && r.reason === 'calendar-writes' && r.decision === 'count_failed')).toBe(true);
  });

  it('a configured cap still fails closed when the state object fails: internal, no write', async () => {
    const bed = calendarBed({ env: { LIMIT_CALENDAR_WRITES_PER_DAY: '100' } });
    bed.t.state.failNext('consumeQuota');
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'internal');
    expect(bed.dav.requestsFor('PUT')).toHaveLength(0);
  });

  it('an INVALID LIMIT_CALENDAR_WRITES_PER_DAY fails closed: treated as 0 (every write refused) and reported', async () => {
    const bed = calendarBed({ env: { LIMIT_CALENDAR_WRITES_PER_DAY: 'lots' } });
    expect(bed.t.cfg.problems).toContain('limit_calendar_writes_per_day_invalid');
    const e = await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when }), 'daily_cap_reached');
    expect(e.detail.limit).toBe(0);
    expect(bed.dav.requestsFor('PUT')).toHaveLength(0);
  });

  it('scope this on a non-recurring event and invalid scopes are rejected', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'this', recurrenceId: '2026-11-17T17:00:00Z' }), 'invalid_input');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'this' }), 'invalid_input');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'some' as 'all' }), 'invalid_input');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: 'bad\r\netag', scope: 'all' }), 'invalid_input');
    expect(bed.writes()).toEqual([]);
  });
});

describe('family switches and auth', () => {
  it('write methods are disabled when calendar.write is off (no I/O); reads still work', async () => {
    const bed = calendarBed({ env: { CAP_CALENDAR_WRITE: 'false' } });
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.createEvent({ summary: 'x', ...when }), 'disabled');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' }), 'disabled');
    expect(bed.t.egressCalls).toEqual([]);
    expect((await bed.svc.listCalendars()).length).toBeGreaterThan(0);
  });

  it('read methods are disabled when calendar.read is off', async () => {
    const bed = calendarBed({ env: { CAP_CALENDAR_READ: 'false' } });
    await rejectsWith(bed.svc.listCalendars(), 'disabled');
    await rejectsWith(bed.svc.listEvents({ start: { date: '2026-11-01' }, end: { date: '2026-11-02' }, limit: 5 }), 'disabled');
    expect(bed.t.egressCalls).toEqual([]);
  });

  it('a wrong password surfaces as upstream_auth_failed', async () => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: 'something-else' });
    const t = createTestDeps({ dav });
    await rejectsWith(createCalendarService(t.deps, t.sctx).listCalendars(), 'upstream_auth_failed');
  });
});

describe('canary: the app-specific password never appears in results or logs', () => {
  it('runs every operation (including failures) and scans all outputs', async () => {
    const bed = calendarBed({ env: BERLIN });
    const outputs: unknown[] = [];
    const keep = async (p: Promise<unknown>): Promise<void> => {
      try { outputs.push(await p); } catch (e) { outputs.push(e, (e as Error).message, (e as { detail?: unknown }).detail); }
    };
    const inv = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    const w = bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    await keep(bed.svc.listCalendars());
    await keep(bed.svc.listEvents({ start: { date: '2026-10-01' }, end: { date: '2026-12-01' }, limit: 200 }));
    await keep(bed.svc.getEvent(w.eventId));
    await keep(bed.svc.createEvent({ summary: 'c', ...when, attendees: [{ email: 'friend@example.org' }, { email: 'x@evil.example' }] }));
    await keep(bed.svc.respond({ eventId: inv.eventId, etag: inv.etag, response: 'accepted' }));
    await keep(bed.svc.updateEvent({ eventId: w.eventId, etag: '"stale"', scope: 'all', changes: { summary: 'x' } }));
    bed.dav.authFailure = true;
    await keep(bed.svc.listCalendars());
    const all = JSON.stringify(outputs) + bed.t.logs.join('\n') + JSON.stringify(bed.t.state.calls) + JSON.stringify(bed.t.state.backups);
    expect(all).not.toContain(TEST_PASSWORD);
    expect(bed.t.logs.join('\n')).not.toMatch(/@|BEGIN:V/);   // no addresses or iCalendar content in logs
    // The password did reach the (fake) server, only as Basic auth.
    expect(bed.dav.requests[0]!.headers.get('authorization')).toMatch(/^Basic /);
    expect(ICAL.TimezoneService.count).toBeLessThanOrEqual(3);
  });
});
