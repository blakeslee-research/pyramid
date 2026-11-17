// iCalendar injection defenses (SEC-28, SEC-43): parameter-value sanitizing and quoting, TZID validation, escaped
// text values, server-generated UIDs, and the post-build participant assertion — including a deliberately broken
// builder, which must be caught before any PUT.
import ICAL from 'ical.js';
import { afterEach, describe, expect, it } from 'vitest';
import { assertParticipants, buildNewEvent, type BuildContext } from '../../../src/protocols/ical/ical-map';
import { __setIcsMutatorForTest } from '../../../src/categories/calendar/entry';
import { BridgeError } from '../../../src/core/errors';
import { policyOfConfig } from '../../../src/core/gate';
import { PLAIN } from '../../fixtures/ical/events';
import { CAL, calendarBed, rejectsWith } from '../../fixtures/dav/calendar/setup';
import { testConfig, TEST_PASSWORD } from '../../fakes/test-deps';

const cfg = testConfig({ OWNER_TIMEZONE: 'Europe/Berlin' });
const ctx: BuildContext = { cfg, nowMs: Date.UTC(2026, 10, 11, 12), gate: { policy: policyOfConfig(cfg), selfAddresses: cfg.selfAddresses } };
const ATTACK = { email: 'friend@example.org', name: 'x:mailto:evil@x.com;X=' };
const when = { start: { dateTime: '2026-11-20T12:00', timeZone: 'Europe/Berlin' }, end: { dateTime: '2026-11-20T13:00', timeZone: 'Europe/Berlin' } };

/** Every ORGANIZER/ATTENDEE value (the address part) in an ICS, as ical.js parses it. */
function participantValues(ics: string): string[] {
  const root = new ICAL.Component(ICAL.parse(ics) as unknown[]);
  const out: string[] = [];
  const walk = (c: ICAL.Component): void => {
    for (const n of ['organizer', 'attendee']) for (const p of c.getAllProperties(n)) out.push(String(p.getFirstValue()).toLowerCase());
    c.getAllSubcomponents().forEach(walk);
  };
  walk(root);
  return out.sort();
}

function unfolded(ics: string): string[] {
  return ics.replace(/\r\n[ \t]/g, '').split('\r\n');
}

afterEach(() => __setIcsMutatorForTest(null));

describe('parameter injection through an attendee name (SEC-43 test input)', () => {
  it('quotes the CN and never yields the attacker address as a participant (builder level)', () => {
    const b = buildNewEvent({ summary: 'Lunch', ...when, attendees: [ATTACK] }, ctx);
    expect(unfolded(b.ics)).toContain('ATTENDEE;CN="x:mailto:evil@x.com;X=";ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:friend@example.org');
    expect(participantValues(b.ics)).toEqual(['mailto:friend@example.org', 'mailto:owner@icloud.com']);
    expect(() => assertParticipants(b.ics, b.expected)).not.toThrow();
  });

  it('strips quotes and CR/LF that would break out of the parameter or the line', () => {
    const b = buildNewEvent({ summary: 'Lunch', ...when, attendees: [{ email: 'friend@example.org', name: 'a"\r\nATTENDEE:mailto:evil@x.com\r\n"' }] }, ctx);
    expect(b.ics).not.toMatch(/\r\nATTENDEE:mailto:evil/);
    expect(participantValues(b.ics)).toEqual(['mailto:friend@example.org', 'mailto:owner@icloud.com']);
    expect(unfolded(b.ics).find((l) => l.startsWith('ATTENDEE'))).toBe('ATTENDEE;CN="aATTENDEE:mailto:evil@x.com";ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:friend@example.org');
  });

  it('end to end: the PUT body carries only the allowlisted attendee and the owner as organizer', async () => {
    const bed = calendarBed();
    const r = await bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'Lunch', ...when, attendees: [ATTACK] });
    expect(r.gate).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    const puts = bed.writes();
    expect(puts).toHaveLength(1);
    expect(participantValues(puts[0]!.body)).toEqual(['mailto:friend@example.org', 'mailto:owner@icloud.com']);
    expect(unfolded(puts[0]!.body).filter((l) => /^(ATTENDEE|ORGANIZER)/.test(l) && /:mailto:evil@x\.com$/i.test(l))).toEqual([]);
    expect(bed.t.logs.join('\n')).not.toContain(TEST_PASSWORD);
  });
});

describe('hostile time zones', () => {
  const hostile = ['Europe/Berlin\r\nATTENDEE:mailto:evil@x.com', 'x:mailto:evil@x.com;X=', 'Europe/Berlin";X="1', 'Europe/Berlin;X=1', 'A'.repeat(65), 'Mars/Olympus_Mons'];

  it.each(hostile)('rejects timeZone %j with invalid_input{field:timeZone} and sends nothing', async (tz) => {
    const bed = calendarBed();
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', start: { dateTime: '2026-11-20T12:00', timeZone: tz }, end: when.end }), 'invalid_input');
    expect(bed.writes()).toEqual([]);
    expect(bed.t.egressCalls).toEqual([]);   // validation happens before any network I/O
  });

  it('rejects a hostile timeZone on update with no PUT', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    const e = await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { start: { dateTime: '2026-11-17T18:00', timeZone: hostile[0]! } } }), 'invalid_input');
    expect(e.detail.field).toBe('timeZone');
    expect(bed.writes()).toEqual([]);
  });
});

describe('value escaping and server-generated UIDs (SEC-28)', () => {
  it('escapes CR/LF, ; and , in text values so no new property line can appear', () => {
    const b = buildNewEvent({ summary: 'a\r\nATTENDEE:mailto:evil@x.com', description: 'b\r\nATTENDEE:mailto:evil@x.com;\\,', location: 'c\nORGANIZER:mailto:evil@x.com', ...when }, ctx);
    expect(participantValues(b.ics)).toEqual([]);
    const l = unfolded(b.ics);
    expect(l).toContain('SUMMARY:aATTENDEE:mailto:evil@x.com');
    expect(l).toContain('DESCRIPTION:b\\nATTENDEE:mailto:evil@x.com\\;\\\\\\,');
    expect(l).toContain('LOCATION:cORGANIZER:mailto:evil@x.com');
  });

  it('ignores any raw ICS or UID the caller tries to smuggle in, and generates an uppercase UUID', async () => {
    const bed = calendarBed();
    const input = { calendarId: bed.calId(CAL.home), summary: 'x', ...when, ics: 'BEGIN:VCALENDAR\r\nATTENDEE:mailto:evil@x.com', uid: '../../evil' } as unknown as Parameters<typeof bed.svc.createEvent>[0];
    const r = await bed.svc.createEvent(input);
    const put = bed.writes()[0]!;
    expect(put.path).toMatch(/^\/123\/calendars\/home\/[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\.ics$/);
    expect(put.body).not.toContain('evil');
    expect(unfolded(put.body)).toContain(`UID:${put.path.slice(-40, -4)}`);
    expect(r.eventId).toMatch(/^e1\./);
  });
});

describe('assertParticipants', () => {
  const wrap = (body: string[]): string => ['BEGIN:VCALENDAR', 'VERSION:2.0', ...body, 'END:VCALENDAR', ''].join('\r\n');
  const ev = (extra: string[]): string[] => ['BEGIN:VEVENT', 'UID:1', 'DTSTART:20261120T120000Z', ...extra, 'END:VEVENT'];
  const refused = (f: () => void): void => {
    let err: unknown;
    try { f(); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(BridgeError);
    expect((err as BridgeError).code).toBe('gate_refused');
    expect((err as BridgeError).detail.reason).toBe('participant_mismatch');
  };

  it('accepts exactly the expected set across all VEVENTs, case-insensitively', () => {
    const ics = wrap([...ev(['ORGANIZER:mailto:Owner@iCloud.com', 'ATTENDEE:mailto:friend@example.org']), ...ev(['RECURRENCE-ID:20261127T120000Z', 'ATTENDEE:MAILTO:friend@example.org'])]);
    expect(() => assertParticipants(ics, new Set(['owner@icloud.com', 'friend@example.org']))).not.toThrow();
    expect(() => assertParticipants(wrap(ev([])), new Set())).not.toThrow();
  });

  it('refuses an extra, a missing, or an unparseable participant', () => {
    const exp = new Set(['owner@icloud.com', 'friend@example.org']);
    refused(() => assertParticipants(wrap(ev(['ORGANIZER:mailto:owner@icloud.com', 'ATTENDEE:mailto:friend@example.org', 'ATTENDEE:mailto:evil@x.com'])), exp));
    refused(() => assertParticipants(wrap(ev(['ORGANIZER:mailto:owner@icloud.com'])), exp));
    refused(() => assertParticipants(wrap(ev(['ORGANIZER:mailto:owner@icloud.com', 'ATTENDEE:mailto:evil@x.com;X=:mailto:friend@example.org'])), exp));
    refused(() => assertParticipants('not an icalendar body', exp));
  });

  it('refuses participants outside a VEVENT (in a VALARM, or at the VCALENDAR level)', () => {
    refused(() => assertParticipants(wrap(ev(['BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'ATTENDEE:mailto:evil@x.com', 'END:VALARM'])), new Set()));
    refused(() => assertParticipants(wrap(['ATTENDEE:mailto:evil@x.com', ...ev([])]), new Set()));
  });

  it('catches a deliberately broken builder that concatenates the name unquoted', () => {
    // What a naive string builder would emit for the SEC-43 test input:
    const broken = (name: string, email: string): string => wrap(ev(['ORGANIZER:mailto:owner@icloud.com', `ATTENDEE;CN=${name}:mailto:${email}`]));
    refused(() => assertParticipants(broken(ATTACK.name, ATTACK.email), new Set(['owner@icloud.com', 'friend@example.org'])));
    // …or one that lets a CRLF through:
    refused(() => assertParticipants(broken('x\r\nATTENDEE:mailto:evil@x.com', 'friend@example.org'), new Set(['owner@icloud.com', 'friend@example.org'])));
  });
});

describe('the service runs assertParticipants on the exact body before any PUT', () => {
  it('a broken builder on create → gate_refused{participant_mismatch}, zero PUTs, no quota used', async () => {
    const bed = calendarBed();
    // Simulates a builder that forgot to quote the CN of the SEC-43 test input.
    __setIcsMutatorForTest((ics) => ics.replace(/\r\n /g, '').replace('CN="x:mailto:evil@x.com;X="', 'CN=x:mailto:evil@x.com;X='));
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'Lunch', ...when, attendees: [ATTACK] }), 'gate_refused', 'participant_mismatch');
    expect(bed.writes()).toEqual([]);
    expect(bed.t.state.quotaUsed('calendar-writes', 'utc-day')).toBe(0);
    expect(bed.t.records().some((r) => r.event === 'gate' && r.decision === 'refused:participant_mismatch')).toBe(true);
  });

  it('a builder that appends an ATTENDEE to a stripped event → refused', async () => {
    const bed = calendarBed();
    __setIcsMutatorForTest((ics) => ics.replace('END:VEVENT', 'ATTENDEE:mailto:evil@x.com\r\nEND:VEVENT'));
    await rejectsWith(bed.svc.createEvent({ calendarId: bed.calId(CAL.home), summary: 'x', ...when, attendees: [{ email: 'evil@x.com' }] }), 'gate_refused', 'participant_mismatch');
    expect(bed.writes()).toEqual([]);
  });

  it('a broken edit on update → refused, no backup, no PUT', async () => {
    const bed = calendarBed();
    const ev = bed.seed(CAL.home, 'plain.ics', PLAIN);
    __setIcsMutatorForTest((ics) => ics.replace('END:VEVENT', 'ORGANIZER:mailto:evil@x.com\r\nEND:VEVENT'));
    await rejectsWith(bed.svc.updateEvent({ eventId: ev.eventId, etag: ev.etag, scope: 'all', changes: { summary: 'y' } }), 'gate_refused', 'participant_mismatch');
    expect(bed.writes()).toEqual([]);
    expect(bed.t.state.backups).toHaveLength(0);
  });
});
