// CalendarService end to end over FakeDav + FakeState + the real egress pin (DESIGN §6.7, §9.4, §9.5, §9.7).
// Covers listing and expansion, get, create/update/delete flows, 412 conflicts, lost PUT responses
// ('outcome unknown') with idempotency, 503 retries, backups before overwrite/delete (SEC-47), quotas (SEC-22),
// family switches, and the TEST_PASSWORD canary. The last blocks pin, beside the frozen old service, the ORDER OF THE INPUT
// CHECKS of every tool and the policy lookup.
import ICAL from 'ical.js';
import { describe, expect, it, vi } from 'vitest';
import { createCalendarEntry as createCalendarService } from '../../../src/categories/calendar/entry';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import type { Config } from '../../../src/core/config';
import { b64urlEncode } from '../../../src/core/crypto';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { withIdempotency } from '../../../src/core/idempotency';
import { encodeCursor, encodePathId } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import type { CalendarService, EventInstance } from '../../../src/core/services';
import { createCalendarService as oldService } from '../../oracle/calendar-service-head';
import {
  ALL_DAY_MULTI, APPLE_INVITATION, DAILY_TEN_YEARS, FLOATING_AND_UTC, PLAIN, WEEKLY_DST,
} from '../../fixtures/ical/events';
import { CAL, calendarBed, rejectsWith } from '../../fixtures/dav/calendar/setup';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { FakeDav } from '../../fakes/fake-dav';

// Every call of the policy lookup is reported to this hook (the mock is the real function, plus the report).
const hooks = vi.hoisted(() => ({ onPolicy: null as null | (() => void) }));
vi.mock('../../../src/config/binding-policy', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../src/config/binding-policy')>();
  return {
    ...real,
    requireBindingPolicy: vi.fn((...a: Parameters<typeof real.requireBindingPolicy>) => {
      hooks.onPolicy?.();
      return real.requireBindingPolicy(...a);
    }),
  };
});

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

// =====================================================================================================================
// The ORDER OF THE INPUT CHECKS of every calendar tool and the POLICY LOOKUP, beside the frozen old service
// (test/oracle/calendar-service-head.ts). Rescued from the deleted facade test: the entry must do, before its first CalDAV or
// storage call, what the old service did and in the same order (the family check, the input checks, the write policy), so the
// caller gets the same error as before. Each run builds a fresh bed for each side; the error (class, code, detail with its key
// order, message) and what was sent or stored must be equal.

const WEEKLY_RID = '2026-10-21T07:00:00Z';
const eid = (path: string): string => encodePathId('e1', path);
const kid = (path: string): string => encodePathId('k1', path);
const e2 = (path: string): string => `e2.icloud.${b64urlEncode(path)}`;
const k2 = (path: string): string => `k2.icloud.${b64urlEncode(path)}`;
const E2 = `${CAL.home}plain.ics`;
const WEEKLY = `${CAL.home}weekly.ics`;
const INVITE = `${CAL.home}invite.ics`;
/** A declared gateway config whose calendar binding is read-only (writes: disabled{read_only}). */
const READ_ONLY_DECLARED = { version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] };

interface SideOpts {
  readonly env?: Partial<Env>;
  /** Changes the parsed configuration (e.g. no DAV identity). */
  readonly cfg?: (c: Config) => Config;
  /** A declared gateway config literal (absent: the shipped one). */
  readonly declared?: unknown;
  /** The gateway config cannot be built (the policy lookup fails). */
  readonly policyFails?: boolean;
}
type Call = (svc: CalendarService) => Promise<unknown>;
interface Run {
  readonly ok: boolean;
  readonly error: unknown;
  /** Every request the server received and every storage method called, in order (what was sent or stored). */
  readonly trace: string[];
  /** For each lookup of the write policy: the requests and storage calls made before it, as `requests/storage calls`. */
  readonly lookups: string[];
}

async function runSide(side: 'old' | 'new', o: SideOpts, call: Call): Promise<Run> {
  const bed = calendarBed({ env: { OWNER_TIMEZONE: 'Europe/Berlin', ...(o.env ?? {}) } });
  bed.seed(CAL.home, 'plain.ics', PLAIN);
  bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
  bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
  const deps = o.cfg === undefined ? bed.t.deps : { ...bed.t.deps, cfg: o.cfg(bed.t.deps.cfg) };
  const lookups: string[] = [];
  hooks.onPolicy = (): void => { lookups.push(`${bed.dav.requests.length}/${bed.t.state.calls.length}`); };
  __setGatewayConfigForTest(o.declared === undefined ? null : o.declared, o.policyFails === true ? new Error('gateway config unavailable (test)') : undefined);
  // (the UID a create draws differs between two runs, so it is replaced)
  const trace = (): string[] => [...bed.dav.requests.map((r) => `${r.method} ${r.path}`), ...bed.t.state.calls.map((c) => `S ${c.method}`)]
    .map((l) => l.replace(/[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}/gi, '<uuid>'));
  try {
    const svc = side === 'old' ? oldService(deps, bed.t.sctx) : createCalendarService(deps, bed.t.sctx);
    await call(svc);
    return { ok: true, error: undefined, trace: trace(), lookups };
  } catch (error) {
    return { ok: false, error, trace: trace(), lookups };
  } finally {
    hooks.onPolicy = null;
    __setGatewayConfigForTest(null);
  }
}

/** The error as the client could tell it apart: class, code, detail with its key order, message. */
function errorOf(e: unknown): unknown {
  return e instanceof BridgeError
    ? { bridge: true, name: e.name, code: e.code, detail: JSON.stringify(e.detail), message: e.message }
    : { bridge: false, text: String(e) };
}

/** Runs the old service and the entry over identical beds; both must end the same way. */
async function compare(o: SideOpts, call: Call, label: string): Promise<{ old: Run; neu: Run }> {
  vi.mocked(requireBindingPolicy).mockClear();
  const old = await runSide('old', o, call);
  const neu = await runSide('new', o, call);
  expect(neu.ok, `${label}: outcome kind`).toBe(old.ok);
  if (!old.ok) expect(errorOf(neu.error), `${label}: error`).toEqual(errorOf(old.error));
  expect(neu.trace, `${label}: what was sent or stored`).toEqual(old.trace);
  expect(neu.lookups, `${label}: policy lookups`).toEqual(old.lookups);
  return { old, neu };
}

interface Violation {
  readonly name: string;
  /** The position of the check this violation fails, in the old method's order (lower runs first). */
  readonly at: number;
  /** What the old method raises for this violation alone. */
  readonly expect: { readonly code: string; readonly detail?: Readonly<Record<string, unknown>> };
  readonly env?: Partial<Env>;
  readonly cfg?: (c: Config) => Config;
  readonly declared?: unknown;
  readonly policyFails?: boolean;
  /** Keys of the input replaced (undefined: removed). */
  readonly input?: Readonly<Record<string, unknown>>;
  /** The whole input replaced by `whole.value`. */
  readonly whole?: { readonly value: unknown };
  /** The old method raises it only after its first storage call or request (so the entry must not raise it earlier). */
  readonly afterIo?: boolean;
}

/** The parts of the world or the input two violations would both change (such a pair is not composed). */
function partsOf(v: Violation): string[] {
  return [
    ...Object.keys(v.input ?? {}).map((k) => `input.${k}`), ...(v.whole !== undefined ? ['input.*'] : []),
    ...Object.keys(v.env ?? {}).map((k) => `env.${k}`), ...(v.cfg !== undefined ? ['cfg'] : []),
    ...(v.declared !== undefined || v.policyFails === true ? ['policy'] : []),
  ];
}
function conflicts(a: Violation, b: Violation): boolean {
  const pa = partsOf(a);
  const pb = partsOf(b);
  if (pa.includes('input.*') && pb.some((p) => p.startsWith('input.'))) return true;
  if (pb.includes('input.*') && pa.some((p) => p.startsWith('input.'))) return true;
  return pa.some((p) => pb.includes(p));
}
function inputOf(base: Readonly<Record<string, unknown>>, vs: readonly Violation[]): unknown {
  const whole = vs.find((v) => v.whole !== undefined);
  if (whole !== undefined) return whole.whole!.value;
  const out: Record<string, unknown> = { ...base };
  for (const v of vs) {
    for (const [k, x] of Object.entries(v.input ?? {})) {
      if (x === undefined) delete out[k];
      else out[k] = x;
    }
  }
  return out;
}
function optsOf(vs: readonly Violation[]): SideOpts {
  let env: Partial<Env> = {};
  let cfg: ((c: Config) => Config) | undefined;
  let declared: unknown;
  let policyFails = false;
  for (const v of vs) {
    env = { ...env, ...(v.env ?? {}) };
    if (v.cfg !== undefined) cfg = v.cfg;
    if (v.declared !== undefined) declared = v.declared;
    if (v.policyFails === true) policyFails = true;
  }
  return { env, ...(cfg !== undefined ? { cfg } : {}), ...(declared !== undefined ? { declared } : {}), ...(policyFails ? { policyFails } : {}) };
}
const expectedError = (v: Violation): Record<string, unknown> => ({ bridge: true, code: v.expect.code, detail: JSON.stringify(v.expect.detail ?? {}) });
/** True when nothing was sent and nothing stored. */
const quiet = (r: Run): boolean => r.trace.length === 0;

/**
 * For one tool: every violation alone (the old error; nothing sent or stored unless the old method raised it after its first
 * I/O), then every composable pair of the representatives: both raise the error of the check that runs first.
 */
function validationMatrix(tool: string, base: Readonly<Record<string, unknown>>, singles: readonly Violation[], reps: readonly string[],
  invoke: (svc: CalendarService, input: unknown) => Promise<unknown>): void {
  describe(`${tool}: each violation alone, against the old service`, () => {
    it.each(singles.map((v) => [v.name, v] as const))('%s', async (_n, v) => {
      const { old, neu } = await compare(optsOf([v]), (svc) => invoke(svc, inputOf(base, [v])), `${tool} ${v.name}`);
      expect(old.ok).toBe(false);
      expect(errorOf(old.error)).toMatchObject(expectedError(v));
      expect(quiet(old)).toBe(v.afterIo !== true);
      expect(quiet(neu)).toBe(v.afterIo !== true);
    });
  });
  const chosen = singles.filter((v) => reps.includes(v.name));
  if (chosen.length !== reps.length) throw new Error(`${tool}: a representative names no violation`);
  const pairs = chosen.flatMap((a, i) => chosen.slice(i + 1).filter((b) => !conflicts(a, b)).map((b) => [`${a.name} + ${b.name}`, a, b] as const));
  describe(`${tool}: each pair of violations, against the old service (the check that runs first wins)`, () => {
    it.each(pairs)('%s', async (label, a, b) => {
      const first = b.at < a.at ? b : a;
      const { old, neu } = await compare(optsOf([a, b]), (svc) => invoke(svc, inputOf(base, [a, b])), `${tool} ${label}`);
      expect(errorOf(old.error)).toMatchObject(expectedError(first));
      expect(errorOf(neu.error)).toMatchObject(expectedError(first));
      if (first.afterIo !== true) expect(quiet(neu)).toBe(true);
    });
  });
}

const disabled = { code: 'disabled' } as const;
const invalid = (field: string): Violation['expect'] => ({ code: 'invalid_input', detail: { field } });
const FAMILY_READ_OFF: Violation = { name: 'family calendar.read off', at: 0, expect: disabled, env: { CAP_CALENDAR_READ: 'false' } };
const FAMILY_WRITE_OFF: Violation = { name: 'family calendar.write off', at: 0, expect: disabled, env: { CAP_CALENDAR_WRITE: 'false' } };
const NO_DAV: Violation = { name: 'no DAV identity', at: 0, expect: disabled, cfg: (c) => ({ ...c, dav: null }) };
const POLICY_READ_ONLY: Violation = { name: 'policy read-only', at: 20, expect: { code: 'disabled', detail: { reason: 'read_only' } }, declared: READ_ONLY_DECLARED };
const POLICY_UNAVAILABLE: Violation = { name: 'policy unavailable', at: 20, expect: { code: 'internal', detail: { reason: 'policy_unavailable' } }, policyFails: true };
const ETAG_VIOLATIONS: readonly Violation[] = [
  { name: 'etag absent', at: 10, expect: invalid('etag'), input: { etag: undefined } },
  { name: 'etag empty', at: 10, expect: invalid('etag'), input: { etag: '' } },
  { name: 'etag over 512', at: 10, expect: invalid('etag'), input: { etag: `"${'x'.repeat(511)}"` } },
  { name: 'etag with a control character', at: 10, expect: invalid('etag'), input: { etag: `"a${String.fromCharCode(1)}"` } },
  { name: 'etag with DEL', at: 10, expect: invalid('etag'), input: { etag: `"a${String.fromCharCode(0x7f)}"` } },
  { name: 'etag a number', at: 10, expect: invalid('etag'), input: { etag: 5 } },
  { name: 'input null', at: 10, expect: invalid('etag'), whole: { value: null } },
];
const BAD_EVENT_ID: Violation = { name: 'event id malformed', at: 90, expect: invalid('eventId'), input: { eventId: 'e1.!!!!' }, afterIo: true };
const EVENT_ID_VIOLATIONS: readonly Violation[] = [
  BAD_EVENT_ID,
  { name: 'event id null', at: 90, expect: invalid('eventId'), input: { eventId: null }, afterIo: true },
  { name: 'event id outside the home', at: 90, expect: invalid('eventId'), input: { eventId: eid('/999/calendars/home/x.ics') }, afterIo: true },
  { name: 'event id not .ics', at: 90, expect: invalid('eventId'), input: { eventId: eid(`${CAL.home}x.txt`) }, afterIo: true },
  { name: 'event id of a second-format id (the service accepts first-format ids only)', at: 90, expect: invalid('eventId'), input: { eventId: e2(E2) }, afterIo: true },
];

describe('input checks: calendar_list_calendars', () => {
  validationMatrix('listCalendars', {}, [FAMILY_READ_OFF, NO_DAV], [FAMILY_READ_OFF.name, NO_DAV.name], (svc) => svc.listCalendars());
});

describe('input checks: calendar_list_events', () => {
  const OTHER_QUERY_CURSOR = encodeCursor({ k: 'cal', q: '0123456789abcdef', o: 5 });
  validationMatrix('listEvents', { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 50 }, [
    FAMILY_READ_OFF, NO_DAV,
    { name: 'start not a real date', at: 1, expect: invalid('start'), input: { start: { date: '2026-02-30' } } },
    { name: 'start a string', at: 1, expect: invalid('start'), input: { start: 'tomorrow' } },
    { name: 'start time zone unknown', at: 1, expect: invalid('timeZone'), input: { start: { dateTime: '2026-11-16T10:00', timeZone: 'Mars/Base' } } },
    { name: 'end hour 25', at: 2, expect: invalid('end'), input: { end: { dateTime: '2026-11-23T25:00Z' } } },
    { name: 'end absent', at: 2, expect: invalid('end'), input: { end: undefined } },
    { name: 'end before start', at: 3, expect: invalid('end'), input: { end: { date: '2026-11-15' } } },
    { name: 'range over 93 days', at: 3, expect: invalid('end'), input: { start: { date: '2026-08-01' } } },
    { name: 'limit 0', at: 4, expect: invalid('limit'), input: { limit: 0 } },
    { name: 'limit 2.5', at: 4, expect: invalid('limit'), input: { limit: 2.5 } },
    { name: 'limit over the maximum', at: 4, expect: invalid('limit'), input: { limit: LIMITS.eventsMax + 1 } },
    { name: 'limit a string', at: 4, expect: invalid('limit'), input: { limit: '5' } },
    { name: 'limit absent', at: 4, expect: invalid('limit'), input: { limit: undefined } },
    { name: 'text over 200', at: 5, expect: invalid('text'), input: { text: 'x'.repeat(201) } },
    { name: 'text a number', at: 5, expect: invalid('text'), input: { text: 5 } },
    { name: 'calendarIds over 20', at: 6, expect: invalid('calendarIds'), input: { calendarIds: Array.from({ length: 21 }, () => kid(CAL.home)) } },
    { name: 'calendarIds not an array', at: 6, expect: invalid('calendarIds'), input: { calendarIds: kid(CAL.home) } },
    { name: 'calendarIds with a malformed id', at: 7, expect: invalid('calendarId'), input: { calendarIds: [kid(CAL.home), 'k1.!!!!'] } },
    { name: 'calendarIds with null', at: 7, expect: invalid('calendarId'), input: { calendarIds: [null] } },
    { name: 'calendarIds with a second-format id (the service accepts first-format ids only)', at: 7, expect: invalid('calendarId'), input: { calendarIds: [k2(CAL.home)] } },
    { name: 'cursor malformed', at: 8, expect: invalid('cursor'), input: { cursor: 'p1.!!!!' } },
    { name: 'cursor of another query', at: 8, expect: invalid('cursor'), input: { cursor: OTHER_QUERY_CURSOR } },
  ], [FAMILY_READ_OFF.name, NO_DAV.name, 'start not a real date', 'end hour 25', 'end before start', 'limit 0', 'text over 200', 'calendarIds over 20',
    'calendarIds with a malformed id', 'cursor malformed'], (svc, q) => svc.listEvents(q as never));
});

describe('input checks: calendar_get_event', () => {
  validationMatrix('getEvent', { eventId: eid(E2) }, [FAMILY_READ_OFF, NO_DAV, ...EVENT_ID_VIOLATIONS], [FAMILY_READ_OFF.name, NO_DAV.name, BAD_EVENT_ID.name],
    (svc, i) => svc.getEvent((i as { eventId: string }).eventId));
});

describe('input checks: calendar_create_event', () => {
  validationMatrix('createEvent', { summary: 'Lunch', ...when, calendarId: kid(CAL.home) }, [
    FAMILY_WRITE_OFF, NO_DAV,
    { name: 'input null', at: 10, expect: invalid('summary'), whole: { value: null } },
    { name: 'input a string', at: 10, expect: invalid('summary'), whole: { value: 'Lunch' } },
    { name: 'input a number', at: 10, expect: invalid('summary'), whole: { value: 7 } },
    POLICY_READ_ONLY, POLICY_UNAVAILABLE,
    { name: 'summary empty', at: 30, expect: invalid('summary'), input: { summary: '' } },
    { name: 'summary blank', at: 30, expect: invalid('summary'), input: { summary: '   ' } },
    { name: 'start not a time', at: 31, expect: invalid('start'), input: { start: { date: 'x' } } },
    { name: 'end before start', at: 32, expect: invalid('end'), input: { end: { dateTime: '2026-11-20T11:00Z' } } },
    { name: 'rrule refused', at: 33, expect: invalid('rrule'), input: { rrule: 'FREQ=SECONDLY' } },
    { name: 'transparency unknown', at: 34, expect: invalid('transparency'), input: { transparency: 'see-through' } },
    { name: 'attendee not an address', at: 35, expect: invalid('attendees'), input: { attendees: [{ email: 'not-an-address' }] } },
    { name: 'calendar id malformed', at: 90, expect: invalid('calendarId'), input: { calendarId: 'k1.!!!!' }, afterIo: true },
    { name: 'calendar id null', at: 90, expect: invalid('calendarId'), input: { calendarId: null }, afterIo: true },
    { name: 'calendar id outside the home', at: 90, expect: invalid('calendarId'), input: { calendarId: kid('/999/calendars/home/') }, afterIo: true },
  ], [FAMILY_WRITE_OFF.name, NO_DAV.name, 'input null', POLICY_READ_ONLY.name, POLICY_UNAVAILABLE.name, 'summary empty', 'start not a time', 'calendar id malformed'],
  (svc, i) => svc.createEvent(i as never));
});

describe('input checks: calendar_update_event', () => {
  validationMatrix('updateEvent', { eventId: eid(E2), etag: '"e2"', scope: 'all', changes: { summary: 'Renamed' } }, [
    FAMILY_WRITE_OFF, NO_DAV, ...ETAG_VIOLATIONS,
    { name: 'scope unknown', at: 11, expect: invalid('scope'), input: { scope: 'some' } },
    { name: 'scope absent', at: 11, expect: invalid('scope'), input: { scope: undefined } },
    { name: 'changes null', at: 12, expect: invalid('changes'), input: { changes: null } },
    { name: 'changes a string', at: 12, expect: invalid('changes'), input: { changes: 'summary' } },
    { name: 'changes absent', at: 12, expect: invalid('changes'), input: { changes: undefined } },
    POLICY_READ_ONLY, POLICY_UNAVAILABLE, ...EVENT_ID_VIOLATIONS,
  ], [FAMILY_WRITE_OFF.name, NO_DAV.name, 'etag empty', 'input null', 'scope unknown', 'changes null', POLICY_READ_ONLY.name, POLICY_UNAVAILABLE.name, BAD_EVENT_ID.name],
  (svc, i) => svc.updateEvent(i as never));
});

describe('input checks: calendar_delete_event', () => {
  validationMatrix('deleteEvent', { eventId: eid(E2), etag: '"e2"', scope: 'all' }, [
    FAMILY_WRITE_OFF, NO_DAV, ...ETAG_VIOLATIONS,
    { name: 'scope unknown', at: 11, expect: invalid('scope'), input: { scope: 'every' } },
    { name: 'scope absent', at: 11, expect: invalid('scope'), input: { scope: undefined } },
    { name: 'scope this without a recurrence id', at: 12, expect: invalid('recurrenceId'), input: { scope: 'this', recurrenceId: undefined } },
    POLICY_READ_ONLY, POLICY_UNAVAILABLE, ...EVENT_ID_VIOLATIONS,
  ], [FAMILY_WRITE_OFF.name, NO_DAV.name, 'etag empty', 'input null', 'scope unknown', POLICY_READ_ONLY.name, POLICY_UNAVAILABLE.name, BAD_EVENT_ID.name],
  (svc, i) => svc.deleteEvent(i as never));

  // The pairs above cannot compose these (they change the same key), so the order is pinned here.
  it('scope this without a recurrence id is checked after the etag and the scope and before the policy', async () => {
    const cases = [
      [{ policyFails: true }, { eventId: eid(E2), etag: '"e2"', scope: 'this' }, 'recurrenceId'],
      [{ policyFails: true }, { eventId: eid(E2), etag: '', scope: 'this' }, 'etag'],
      [{ policyFails: true }, { eventId: eid(E2), etag: '"e2"', scope: 'some' }, 'scope'],
    ] as const;
    for (const [o, input, field] of cases) {
      const { neu } = await compare(o, (svc) => svc.deleteEvent(input as never), JSON.stringify(input));
      expect(errorOf(neu.error)).toMatchObject({ code: 'invalid_input', detail: JSON.stringify({ field }) });
      expect(quiet(neu)).toBe(true);
      expect(neu.lookups).toEqual([]);   // the policy was not even looked up
    }
    // With a recurrence id the check passes and the policy is the next thing that fails.
    const { neu } = await compare({ policyFails: true }, (svc) => svc.deleteEvent({ eventId: eid(E2), etag: '"e2"', scope: 'this', recurrenceId: WEEKLY_RID }),
      'scope this with a recurrence id');
    expect(errorOf(neu.error)).toMatchObject({ code: 'internal', detail: JSON.stringify({ reason: 'policy_unavailable' }) });
    expect(neu.lookups).toEqual(['0/0']);
  });
});

describe('input checks: calendar_respond', () => {
  validationMatrix('respond', { eventId: eid(INVITE), etag: '"e2"', response: 'accepted' }, [
    FAMILY_WRITE_OFF, NO_DAV, ...ETAG_VIOLATIONS,
    { name: 'response unknown', at: 11, expect: invalid('response'), input: { response: 'maybe' } },
    { name: 'response absent', at: 11, expect: invalid('response'), input: { response: undefined } },
    POLICY_READ_ONLY, POLICY_UNAVAILABLE, ...EVENT_ID_VIOLATIONS,
  ], [FAMILY_WRITE_OFF.name, NO_DAV.name, 'etag empty', 'input null', 'response unknown', POLICY_READ_ONLY.name, POLICY_UNAVAILABLE.name, BAD_EVENT_ID.name],
  (svc, i) => svc.respond(i as never));
});

describe('the policy lookup: never made by a read; made once by a write, after its input checks and before any I/O', () => {
  const RANGE = { start: { date: '2026-11-16' }, end: { date: '2026-11-23' }, limit: 50 };
  const reads: [string, Call][] = [
    ['listCalendars', (svc) => svc.listCalendars()],
    ['listEvents', (svc) => svc.listEvents(RANGE as never)],
    ['getEvent', (svc) => svc.getEvent(eid(E2))],
    ['getEvent of an occurrence', (svc) => svc.getEvent(eid(WEEKLY), WEEKLY_RID)],
  ];
  it.each(reads)('%s: no lookup, even when the policy cannot be built (old and new)', async (n, call) => {
    const { old, neu } = await compare({ policyFails: true }, call, n);
    expect(old.ok && neu.ok).toBe(true);
    expect(vi.mocked(requireBindingPolicy)).not.toHaveBeenCalled();
    expect(neu.lookups).toEqual([]);
  });

  const writes: [string, Call][] = [
    ['createEvent', (svc) => svc.createEvent({ summary: 'Lunch', ...when, calendarId: kid(CAL.home) } as never)],
    ['updateEvent', (svc) => svc.updateEvent({ eventId: eid(E2), etag: '"stale"', scope: 'all', changes: { summary: 'Renamed' } })],
    ['deleteEvent', (svc) => svc.deleteEvent({ eventId: eid(E2), etag: '"stale"', scope: 'all' })],
    ['deleteEvent of an occurrence', (svc) => svc.deleteEvent({ eventId: eid(WEEKLY), etag: '"stale"', scope: 'this', recurrenceId: WEEKLY_RID })],
    ['respond', (svc) => svc.respond({ eventId: eid(INVITE), etag: '"stale"', response: 'accepted' })],
  ];
  it.each(writes)('%s: one lookup per side, before the first storage call or request', async (n, call) => {
    const { neu } = await compare({}, call, n);
    expect(vi.mocked(requireBindingPolicy)).toHaveBeenCalledTimes(2);
    expect(neu.lookups).toEqual(['0/0']);
    expect(neu.trace.length).toBeGreaterThan(0);   // and then the call did go on to its I/O
  });

  it.each(writes)('%s: a policy that cannot be built ends the call with internal{policy_unavailable} before any I/O (old and new)', async (n, call) => {
    const { neu } = await compare({ policyFails: true }, call, n);
    expect(errorOf(neu.error)).toMatchObject({ code: 'internal', detail: JSON.stringify({ reason: 'policy_unavailable' }) });
    expect(quiet(neu)).toBe(true);
    expect(neu.lookups).toEqual(['0/0']);
  });

  it('two writes of one instance look the policy up once; a read between them does not (old and new)', async () => {
    const { neu } = await compare({}, async (svc) => {
      await svc.createEvent({ summary: 'One', ...when, calendarId: kid(CAL.home) } as never);
      await svc.listEvents(RANGE as never);
      await svc.createEvent({ summary: 'Two', ...when, calendarId: kid(CAL.home) } as never);
    }, 'two writes');
    expect(neu.lookups).toEqual(['0/0']);
    expect(vi.mocked(requireBindingPolicy)).toHaveBeenCalledTimes(2);
  });
});
