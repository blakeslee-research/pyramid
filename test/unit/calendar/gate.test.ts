// SEC-20: calendar gates (§6.9 rules 2–6) through the real CalendarService, FakeDav and the egress pin.
// No PUT body ever carries ATTENDEE/ORGANIZER for a non-allowlisted participant; a refused update/delete/respond
// issues no PUT or DELETE; ACTION:EMAIL is never generated (and existing EMAIL alarms are stripped on write);
// rule 3 inspects every VEVENT including overrides.
import ICAL from 'ical.js';
import { describe, expect, it } from 'vitest';
import {
  APPLE_INVITATION, FOREIGN_ATTENDEE, FOREIGN_INVITATION, OVERRIDE_EXTRA_ATTENDEE, PLAIN, PLAIN_WITH_EMAIL_ALARM,
} from '../../fixtures/ical/events';
import { CAL, calendarBed, rejectsWith, type CalendarBed } from '../../fixtures/dav/calendar/setup';

const when = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };

function participants(ics: string): string[] {
  const root = new ICAL.Component(ICAL.parse(ics) as unknown[]);
  const out: string[] = [];
  const walk = (c: ICAL.Component): void => {
    for (const n of ['organizer', 'attendee']) for (const p of c.getAllProperties(n)) out.push(`${n}:${String(p.getFirstValue()).replace(/^mailto:/i, '').toLowerCase()}`);
    c.getAllSubcomponents().forEach(walk);
  };
  walk(root);
  return out.sort();
}

function noSideEffects(bed: CalendarBed): void {
  expect(bed.writes()).toEqual([]);
  expect(bed.t.state.backups).toHaveLength(0);
  expect(bed.t.state.quotaUsed('calendar-writes', 'utc-day')).toBe(0);
  expect(bed.t.state.quotaUsed('deletes', 'utc-day')).toBe(0);
}

describe('rule 2: new attendees on create', () => {
  it('all allowlisted → allow: ORGANIZER (owner, no CN) and the attendees are written', async () => {
    const bed = calendarBed();
    const r = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'Lunch', ...when, attendees: [{ email: 'friend@example.org', name: 'Friend' }] });
    expect(r.gate).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    const body = bed.writes()[0]!.body;
    expect(participants(body)).toEqual(['attendee:friend@example.org', 'organizer:owner@icloud.com']);
    expect(body).toContain('ORGANIZER:mailto:owner@icloud.com\r\n');
  });

  it('any non-allowlisted → stripped: event created with NO participants, removed addresses listed in the result', async () => {
    const bed = calendarBed();
    const r = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'Party', ...when,
      attendees: [{ email: 'friend@example.org' }, { email: 'Stranger@Evil.example' }, { email: 'owner@me.com' }] });
    expect(r.gate).toEqual({ decision: 'stripped', removed: ['stranger@evil.example'] });
    expect(r.backupId).toBeNull();
    const puts = bed.writes();
    expect(puts).toHaveLength(1);
    expect(participants(puts[0]!.body)).toEqual([]);
    expect(puts[0]!.body).not.toMatch(/evil|friend@example/i);
    expect(bed.t.records().some((x) => x.event === 'gate' && x.decision === 'stripped')).toBe(true);
    // Nothing in the logs names the removed address.
    expect(bed.t.logs.join('\n')).not.toContain('evil.example');
  });

  it('only self addresses → none', async () => {
    const bed = calendarBed();
    const r = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'Me', ...when, attendees: [{ email: 'owner@icloud.com' }, { email: 'owner@example.com' }] });
    expect(r.gate).toEqual({ decision: 'none' });
    expect(participants(bed.writes()[0]!.body)).toEqual([]);
  });

  it('an update setting attendees follows the same rule (stripped → all participants removed)', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    const r = await bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { attendees: [{ email: 'stranger@evil.example' }] } });
    expect(r.gate).toEqual({ decision: 'stripped', removed: ['stranger@evil.example'] });
    expect(participants(bed.writes()[0]!.body)).toEqual([]);
  });
});

describe('rule 3: existing participants (every VEVENT, including overrides)', () => {
  it('update of an event that already has a non-allowlisted attendee → refused, no PUT', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'foreign.ics', FOREIGN_ATTENDEE);
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'Hijacked' } }), 'gate_refused', 'participants_not_allowlisted');
    noSideEffects(bed);
    expect(bed.t.records().some((x) => x.event === 'gate' && x.decision === 'refused:participants_not_allowlisted')).toBe(true);
  });

  it('delete (scope all) of that event → refused, no DELETE, no deletes quota', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'foreign.ics', FOREIGN_ATTENDEE);
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' }), 'gate_refused', 'participants_not_allowlisted');
    noSideEffects(bed);
    expect(bed.dav.getResource(ev.path)).toBeDefined();
  });

  it('a non-allowlisted attendee only in an OVERRIDE also blocks update, instance delete and series delete', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'ovr.ics', OVERRIDE_EXTRA_ATTENDEE);
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'x' } }), 'gate_refused', 'participants_not_allowlisted');
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'this', recurrenceId: '2026-11-16T10:00:00Z', changes: { summary: 'x' } }), 'gate_refused');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'this', recurrenceId: '2026-11-16T10:00:00Z' }), 'gate_refused');
    await rejectsWith(bed.svc.deleteEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all' }), 'gate_refused');
    noSideEffects(bed);
  });

  it('an event whose participants are all allowlisted can be updated and keeps exactly its participants', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    const r = await bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { location: 'Bistro' } });
    expect(r.gate.decision).toBe('allow');
    expect(participants(bed.writes()[0]!.body)).toEqual(['attendee:friend@example.org', 'attendee:owner@me.com', 'organizer:friend@example.org']);
  });
});

describe('rule 4: respond', () => {
  it('accepts an invitation from an allowlisted organizer (PARTSTAT set on the owner alias, RSVP removed)', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    const r = await bed.svc.respond({ eventId: ev.eventId, etag: ev.etag, response: 'accepted' });
    expect(r.gate).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    const body = bed.writes()[0]!.body.replace(/\r\n /g, '');
    expect(body).toContain('PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT:mailto:owner@me.com');
    expect(body).not.toContain('RSVP=TRUE');
    expect(r.backupId).toBe(1);
  });

  it('refuses to respond to a non-allowlisted organizer, with no PUT', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'foreign-invite.ics', FOREIGN_INVITATION);
    await rejectsWith(bed.svc.respond({ eventId: ev.eventId, etag: ev.etag, response: 'declined' }), 'gate_refused');
    noSideEffects(bed);
  });

  it('not invited → not_found{reason:not_invited}', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await rejectsWith(bed.svc.respond({ eventId: ev.eventId, etag: ev.etag, response: 'tentative' }), 'not_found', 'not_invited');
    noSideEffects(bed);
  });
});

describe('rule 6: alarms', () => {
  it('generated alarms are DISPLAY only; existing EMAIL alarms are stripped on every write', async () => {
    const bed = calendarBed();
    await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when, alarmsMinutesBefore: [10, 60] });
    expect(bed.writes()[0]!.body).not.toContain('ACTION:EMAIL');
    expect(bed.writes()[0]!.body.match(/ACTION:DISPLAY/g)).toHaveLength(2);

    const ev = bed.seed(CAL.home, 'alarm.ics', PLAIN_WITH_EMAIL_ALARM);
    await bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'Dentist!' } });
    const body = bed.writes()[1]!.body;
    expect(body).not.toContain('ACTION:EMAIL');
    expect(body).not.toContain('stranger@evil.example');
    expect(body).toContain('ACTION:DISPLAY');      // the existing DISPLAY alarm is preserved
    expect(participants(body)).toEqual([]);
  });
});
