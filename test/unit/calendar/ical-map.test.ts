// ical-map.ts: building new events, read-modify-write edits, time and RRULE input, DTO mapping (DESIGN §9.7).
import ICAL from 'ical.js';
import { describe, expect, it } from 'vitest';
import {
  buildNewEvent, editEvent, parseTimeIn, sanitizeParam, toDetail, toInstance, validateRrule, type BuildContext, type EditRequest,
} from '../../../src/protocols/ical/ical-map';
import { findInstance, masterOccurrence, parseIcs, withZones } from '../../../src/protocols/ical/recurrence';
import { BridgeError } from '../../../src/core/errors';
import { policyOfConfig } from '../../../src/core/gate';
import { APPLE_INVITATION, PLAIN, PLAIN_WITH_EMAIL_ALARM, WEEKLY_DST } from '../../fixtures/ical/events';
import { testConfig } from '../../fakes/test-deps';

const cfg = testConfig({ OWNER_TIMEZONE: 'Europe/Berlin' });
const NOW = Date.UTC(2026, 10, 11, 12, 0, 0);
const ctx: BuildContext = { cfg, nowMs: NOW, gate: { policy: policyOfConfig(cfg), selfAddresses: cfg.selfAddresses } };

function lines(ics: string): string[] {
  return ics.replace(/\r\n[ \t]/g, '').split(/\r\n/).filter((l) => l.length > 0);
}

function edit(ics: string, req: EditRequest) {
  const root = parseIcs(ics);
  return withZones(root, { fromYear: 2026, toYear: 2027 }, () => editEvent(root, req, ctx));
}

function code(f: () => unknown): string | undefined {
  try {
    f();
  } catch (e) {
    return e instanceof BridgeError ? `${e.code}${e.detail.field !== undefined ? `:${e.detail.field}` : ''}${e.detail.reason !== undefined ? `:${e.detail.reason}` : ''}` : 'other';
  }
  return undefined;
}

describe('sanitizeParam and the ical.js 2.2.1 parameter serializer (SEC-43)', () => {
  it('removes quotes and C0/C1 controls, trims, caps at 200 and omits empty values', () => {
    expect(sanitizeParam(' Ann "The" Boss\r\n\u0000\u0085 ')).toBe('Ann The Boss');
    expect(sanitizeParam('a'.repeat(300))).toHaveLength(200);
    expect(sanitizeParam('"\r\n"')).toBeNull();
    expect(sanitizeParam(42)).toBeNull();
  });

  it('DQUOTE-wraps parameter values containing , ; or : and leaves others bare', () => {
    const ev = new ICAL.Component('vevent');
    for (const [cn, addr] of [['a,b', 'a'], ['a;b', 'b'], ['a:b', 'c'], ['plain name', 'd']] as const) {
      ev.addPropertyWithValue('attendee', `mailto:${addr}@example.org`).setParameter('cn', cn);
    }
    expect(lines(ev.toString())).toEqual([
      'BEGIN:VEVENT',
      'ATTENDEE;CN="a,b":mailto:a@example.org',
      'ATTENDEE;CN="a;b":mailto:b@example.org',
      'ATTENDEE;CN="a:b":mailto:c@example.org',
      'ATTENDEE;CN=plain name:mailto:d@example.org',
      'END:VEVENT',
    ]);
  });
});

describe('buildNewEvent', () => {
  const base = { summary: 'Lunch; with, friends\nand more', start: { dateTime: '2026-11-20T12:00', timeZone: 'Europe/Berlin' }, end: { dateTime: '2026-11-20T13:00', timeZone: 'Europe/Berlin' } };

  it('writes the §9.7 skeleton with a generated VTIMEZONE and escaped text', () => {
    const b = buildNewEvent({ ...base, location: 'Café', description: 'line1\r\nline2', alarmsMinutesBefore: [15, 0], transparency: 'transparent', rrule: 'FREQ=WEEKLY;COUNT=3' }, ctx);
    const l = lines(b.ics);
    expect(b.uid).toMatch(/^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/);
    expect(l.slice(0, 4)).toEqual(['BEGIN:VCALENDAR', 'PRODID:-//icloud-mcp-bridge//EN', 'VERSION:2.0', 'CALSCALE:GREGORIAN']);
    expect(l).toContain('BEGIN:VTIMEZONE');
    expect(l).toContain('TZID:Europe/Berlin');
    for (const x of [`UID:${b.uid}`, 'DTSTAMP:20261111T120000Z', 'CREATED:20261111T120000Z', 'LAST-MODIFIED:20261111T120000Z', 'SEQUENCE:0',
      'SUMMARY:Lunch\\; with\\, friendsand more', 'DTSTART;TZID=Europe/Berlin:20261120T120000', 'DTEND;TZID=Europe/Berlin:20261120T130000',
      'LOCATION:Café', 'DESCRIPTION:line1\\nline2', 'RRULE:FREQ=WEEKLY;COUNT=3', 'TRANSP:TRANSPARENT',
      'ACTION:DISPLAY', 'TRIGGER:-PT15M', 'TRIGGER:PT0M', 'DESCRIPTION:Reminder']) {
      expect(l).toContain(x);
    }
    expect(b.ics).not.toMatch(/ACTION:EMAIL|ORGANIZER|ATTENDEE/);
    expect(b.gate).toEqual({ decision: 'none' });
    expect(b.expected.size).toBe(0);
  });

  it('allow: ORGANIZER without CN plus one ATTENDEE per allowlisted address', () => {
    const b = buildNewEvent({ ...base, attendees: [{ email: 'Friend@Example.org', name: 'Friend "F" One' }, { email: 'owner@icloud.com' }] }, ctx);
    expect(b.gate).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    const l = lines(b.ics);
    expect(l).toContain('ORGANIZER:mailto:owner@icloud.com');
    expect(l).toContain('ATTENDEE;CN=Friend F One;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:friend@example.org');
    expect(l.filter((x) => x.startsWith('ATTENDEE'))).toHaveLength(1);   // self removed
    expect([...b.expected].sort()).toEqual(['friend@example.org', 'owner@icloud.com']);
  });

  it('stripped: no attendees, no organizer, and the removed addresses reported', () => {
    const b = buildNewEvent({ ...base, attendees: [{ email: 'friend@example.org' }, { email: 'stranger@evil.example' }] }, ctx);
    expect(b.gate).toEqual({ decision: 'stripped', removed: ['stranger@evil.example'] });
    expect(b.ics).not.toMatch(/ORGANIZER|ATTENDEE/);
    expect(b.expected.size).toBe(0);
  });

  it('writes UTC for Z/offset input without a zone, Z for a UTC zone, dates as VALUE=DATE', () => {
    expect(lines(buildNewEvent({ summary: 'x', start: { dateTime: '2026-11-20T12:00:00+01:00' }, end: { dateTime: '2026-11-20T13:00Z' } }, ctx).ics))
      .toEqual(expect.arrayContaining(['DTSTART:20261120T110000Z', 'DTEND:20261120T130000Z']));
    expect(lines(buildNewEvent({ summary: 'x', start: { dateTime: '2026-11-20T12:00', timeZone: 'UTC' }, end: { dateTime: '2026-11-20T13:00', timeZone: 'Etc/UTC' } }, ctx).ics))
      .toEqual(expect.arrayContaining(['DTSTART:20261120T120000Z', 'DTEND:20261120T130000Z']));
    const allDay = buildNewEvent({ summary: 'x', start: { date: '2026-11-20' }, end: { date: '2026-11-23' } }, ctx).ics;
    expect(lines(allDay)).toEqual(expect.arrayContaining(['DTSTART;VALUE=DATE:20261120', 'DTEND;VALUE=DATE:20261123']));
    expect(allDay).not.toContain('VTIMEZONE');
    // A local time without a zone uses OWNER_TIMEZONE; an offset plus a zone is converted to that zone's wall time.
    expect(lines(buildNewEvent({ summary: 'x', start: { dateTime: '2026-11-20T12:00' }, end: { dateTime: '2026-11-20T13:00' } }, ctx).ics))
      .toContain('DTSTART;TZID=Europe/Berlin:20261120T120000');
    expect(lines(buildNewEvent({ summary: 'x', start: { dateTime: '2026-11-20T12:00Z', timeZone: 'America/New_York' }, end: { dateTime: '2026-11-20T13:00Z', timeZone: 'America/New_York' } }, ctx).ics))
      .toContain('DTSTART;TZID=America/New_York:20261120T070000');
  });

  it('rejects bad input before building anything', () => {
    expect(code(() => buildNewEvent({ ...base, end: base.start }, ctx))).toBe('invalid_input:end');
    expect(code(() => buildNewEvent({ ...base, end: { date: '2026-11-21' } }, ctx))).toBe('invalid_input:end');
    expect(code(() => buildNewEvent({ ...base, summary: '   ' }, ctx))).toBe('invalid_input:summary');
    expect(code(() => buildNewEvent({ ...base, summary: 'x'.repeat(501) }, ctx))).toBe('invalid_input:summary');
    expect(code(() => buildNewEvent({ ...base, attendees: [{ email: 'not an address' }] }, ctx))).toBe('invalid_input:attendees');
    expect(code(() => buildNewEvent({ ...base, alarmsMinutesBefore: [1, 2, 3, 4] }, ctx))).toBe('invalid_input:alarmsMinutesBefore');
    expect(code(() => buildNewEvent({ ...base, alarmsMinutesBefore: [-5] }, ctx))).toBe('invalid_input:alarmsMinutesBefore');
    expect(code(() => buildNewEvent({ ...base, rrule: 'FREQ=SECONDLY' }, ctx))).toBe('invalid_input:rrule');
    expect(code(() => buildNewEvent({ ...base, start: { dateTime: '2026-11-20T12:00', timeZone: 'Mars/Base' } }, ctx))).toBe('invalid_input:timeZone');
  });

  it('refuses attendee invitations when no MAIL_ADDRESS is configured (no organizer to write)', () => {
    const noMail = testConfig({ MAIL_ADDRESS: '' });
    expect(code(() => buildNewEvent({ ...base, attendees: [{ email: 'friend@example.org' }] }, { cfg: noMail, nowMs: NOW, gate: { policy: policyOfConfig(noMail), selfAddresses: noMail.selfAddresses } }))).toBe('unsupported:attendees:organizer_unavailable');
  });
});

describe('time and RRULE input', () => {
  it('parses dates, zoned, offset and owner-zone local times', () => {
    expect(parseTimeIn({ date: '2026-11-20' }, 'Europe/Berlin', 'start')).toMatchObject({ kind: 'date', ms: Date.UTC(2026, 10, 19, 23) });
    expect(parseTimeIn({ dateTime: '2026-11-20T12:00' }, 'Europe/Berlin', 'start')).toMatchObject({ kind: 'zoned', tz: 'Europe/Berlin', ms: Date.UTC(2026, 10, 20, 11) });
    expect(parseTimeIn({ dateTime: '2026-11-20T12:00:30-05:00' }, 'Europe/Berlin', 'start')).toEqual({ kind: 'utc', ms: Date.UTC(2026, 10, 20, 17, 0, 30) });
    for (const bad of [{ date: '2026-02-30' }, { dateTime: '2026-11-20T24:00' }, { dateTime: '2026-11-20 12:00' }, { date: '2026-11-20', dateTime: '2026-11-20T12:00' }, { dateTime: '1960-01-01T00:00' }]) {
      expect(code(() => parseTimeIn(bad as never, 'Europe/Berlin', 'start'))).toBe('invalid_input:start');
    }
    expect(code(() => parseTimeIn({ dateTime: '2026-11-20T12:00', timeZone: 'x:mailto:evil@x.com;X=' }, 'UTC', 'start'))).toBe('invalid_input:timeZone');
  });

  it('accepts only the §9.7 RRULE subset and coerces UNTIL to the DTSTART kind', () => {
    expect(validateRrule('FREQ=MONTHLY;BYDAY=-1FR;INTERVAL=2;UNTIL=20271231', false).toString()).toContain('UNTIL=20271231T235959Z');
    expect(validateRrule('RRULE:freq=yearly;bymonth=3;bymonthday=1', true).toString()).toBe('FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=1');
    expect(validateRrule('FREQ=DAILY;UNTIL=20261231T120000Z', true).toString()).toContain('UNTIL=20261231');
    for (const bad of ['FREQ=HOURLY', 'FREQ=DAILY;BYHOUR=3', 'FREQ=DAILY;COUNT=1001', 'FREQ=DAILY;INTERVAL=366', 'FREQ=DAILY;COUNT=2;UNTIL=20261231',
      'FREQ=DAILY;X-EVIL=1', 'FREQ=DAILY\r\nATTENDEE:mailto:evil@x.com', 'FREQ=WEEKLY;BYDAY=XX', 'FREQ=DAILY;FREQ=WEEKLY', 'COUNT=3', '']) {
      expect(code(() => validateRrule(bad, false)), bad).toBe('invalid_input:rrule');
    }
  });
});

describe('editEvent (read-modify-write)', () => {
  it('update scope all: changes only touched properties, bumps SEQUENCE/DTSTAMP/LAST-MODIFIED, keeps X- props, strips EMAIL alarms', () => {
    const out = edit(PLAIN_WITH_EMAIL_ALARM, { kind: 'update', scope: 'all', changes: { summary: 'Dentist (moved)', start: { dateTime: '2026-11-16T11:00Z' } } });
    const l = lines(out.ics);
    expect(l).toEqual(expect.arrayContaining(['SUMMARY:Dentist (moved)', 'SEQUENCE:5', 'DTSTAMP:20261111T120000Z', 'LAST-MODIFIED:20261111T120000Z',
      'DTSTART:20261116T110000Z', 'DTEND:20261116T120000Z', 'X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC', 'X-WR-CUSTOM:keep me',
      'PRODID:-//Apple Inc.//macOS 15.0//EN', 'ACTION:DISPLAY', 'TRIGGER:-PT10M']));
    expect(out.ics).not.toContain('ACTION:EMAIL');
    expect(out.ics).not.toContain('stranger@evil.example');
    expect(out.expected.size).toBe(0);
    expect(out.recurrenceId).toBeNull();
  });

  it('update scope this: creates an override with RECURRENCE-ID in the master DTSTART form', () => {
    const out = edit(WEEKLY_DST, { kind: 'update', scope: 'this', recurrenceId: '2026-10-28T08:00:00Z', changes: { summary: 'Special', location: null } });
    const root = parseIcs(out.ics);
    const ov = root.getAllSubcomponents('vevent').find((v) => v.getFirstPropertyValue('summary') === 'Special')!;
    expect(lines(ov.toString())).toEqual(expect.arrayContaining([
      'RECURRENCE-ID;TZID=Europe/Berlin:20261028T090000', 'DTSTART;TZID=Europe/Berlin:20261028T090000', 'DTEND;TZID=Europe/Berlin:20261028T093000', 'SEQUENCE:3',
    ]));
    expect(ov.hasProperty('rrule') || ov.hasProperty('exdate') || ov.hasProperty('location')).toBe(false);
    expect(out.recurrenceId).toBe('2026-10-28T08:00:00Z');
    // The series still expands with the new override in place.
    withZones(root, { fromYear: 2026, toYear: 2026 }, () => {
      expect(findInstance(root, '2026-10-28T08:00:00Z', 'Europe/Berlin')?.item.getFirstPropertyValue('summary')).toBe('Special');
    });
    // An RRULE change on one instance is refused.
    expect(code(() => edit(WEEKLY_DST, { kind: 'update', scope: 'this', recurrenceId: '2026-10-28T08:00:00Z', changes: { rrule: 'FREQ=DAILY' } }))).toBe('invalid_input:rrule');
    expect(code(() => edit(WEEKLY_DST, { kind: 'update', scope: 'this', changes: { summary: 'x' } }))).toBe('invalid_input:recurrenceId');
    expect(code(() => edit(WEEKLY_DST, { kind: 'update', scope: 'this', recurrenceId: '2026-10-29T08:00:00Z', changes: { summary: 'x' } }))).toBe('not_found');
  });

  it('delete-instance: adds an EXDATE in the master form and removes the matching override', () => {
    const out = edit(WEEKLY_DST, { kind: 'delete-instance', recurrenceId: '2026-11-04T08:00:00Z' });
    const l = lines(out.ics);
    expect(l).toContain('EXDATE;TZID=Europe/Berlin:20261104T090000');
    expect(out.ics).not.toContain('Team sync (moved)');
    expect(code(() => edit(PLAIN, { kind: 'delete-instance', recurrenceId: '2026-11-17T17:00:00Z' }))).toBe('invalid_input:scope');
  });

  it('respond: sets the owner alias PARTSTAT, removes RSVP, keeps the participant set, no SEQUENCE bump', () => {
    const out = edit(APPLE_INVITATION, { kind: 'respond', response: 'accepted' });
    const l = lines(out.ics);
    expect(l).toContain('ATTENDEE;CN=Owner;CUTYPE=INDIVIDUAL;PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT:mailto:owner@me.com');
    expect(l).toContain('SEQUENCE:0');
    expect(l).toEqual(expect.arrayContaining(['X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC', 'X-WR-ALARMUID:1234']));
    expect([...out.expected].sort()).toEqual(['friend@example.org', 'owner@me.com']);
    expect(out.gate).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    expect(code(() => edit(PLAIN, { kind: 'respond', response: 'accepted' }))).toBe('not_found:not_invited');
  });
});

describe('DTO mapping', () => {
  it('maps an Apple invitation (organizer, attendees, my PARTSTAT via an alias)', () => {
    const root = parseIcs(APPLE_INVITATION);
    const inst = withZones(root, { fromYear: 2026, toYear: 2026 }, () =>
      toInstance(masterOccurrence(root, 'Europe/Berlin'), { eventId: 'e1.AAAA', calendarId: 'k1.AAAA', etag: '"e1"', writable: true, cfg }));
    expect(inst.organizer).toEqual({ email: 'friend@example.org', name: 'Friend', partStat: null, role: null });
    expect(inst.attendees).toEqual([
      { email: 'friend@example.org', name: 'Friend', partStat: 'accepted', role: 'chair' },
      { email: 'owner@me.com', name: 'Owner', partStat: 'needs-action', role: 'req-participant' },
    ]);
    expect(inst.myPartStat).toBe('needs-action');
    expect(inst.start).toEqual({ dateTime: '2026-11-18T19:00:00+01:00', timeZone: 'Europe/Berlin' });
    expect(inst.summary).toMatchObject({ kind: 'untrusted', text: 'Dinner' });
    expect(inst.readOnly).toBe(false);
  });

  it('maps details of a recurring series and of one instance', () => {
    const root = parseIcs(WEEKLY_DST);
    withZones(root, { fromYear: 2026, toYear: 2026 }, () => {
      const meta = { eventId: 'e1.AAAA', calendarId: 'k1.AAAA', etag: null, writable: false, cfg };
      const d = toDetail(masterOccurrence(root, 'Europe/Berlin'), meta);
      expect(d.rrule).toBe('FREQ=WEEKLY;BYDAY=WE');
      expect(d.exdates).toEqual(['2026-10-14T07:00:00Z', '2026-11-11T08:00:00Z']);
      expect(d.alarmsMinutesBefore).toEqual([15]);
      expect(d.isRecurring).toBe(true);
      expect(d.recurrenceId).toBeNull();
      expect(d.readOnly).toBe(true);
      const one = toDetail(findInstance(root, '2026-11-04T08:00:00Z', 'Europe/Berlin')!, meta);
      expect(one.summary.text).toBe('Team sync (moved)');
      expect(one.recurrenceId).toBe('2026-11-04T08:00:00Z');
      expect(one.rrule).toBe('FREQ=WEEKLY;BYDAY=WE');
    });
  });
});
