// Moving a whole series (scope `all` with new times) and the day a repeat ends on (ical-map.ts moveSeries, validateRrule).
import { describe, expect, it } from 'vitest';
import { buildNewEvent, editEvent, type BuildContext, type EditRequest } from '../../../src/protocols/ical/ical-map';
import { expandInWindow, parseIcs, timeOut, withZones } from '../../../src/protocols/ical/recurrence';
import { BridgeError } from '../../../src/core/errors';
import { policyOfConfig } from '../../../src/core/gate';
import { testConfig } from '../../fakes/test-deps';

const TZ = 'America/Los_Angeles';
const cfg = testConfig({ OWNER_TIMEZONE: TZ });
const ctx: BuildContext = { cfg, nowMs: Date.UTC(2026, 10, 1), gate: { policy: policyOfConfig(cfg), selfAddresses: cfg.selfAddresses } };

const vcal = (...lines: string[]): string => `${['BEGIN:VCALENDAR', 'VERSION:2.0', ...lines, 'END:VCALENDAR'].join('\r\n')}\r\n`;
const event = (...lines: string[]): string[] => ['BEGIN:VEVENT', 'UID:S-1', 'DTSTAMP:20261001T000000Z', ...lines, 'END:VEVENT'];

/** Weekly on Wednesday 10:00 from Nov 4 2026: Nov 11 cancelled, Nov 18 moved to 14:00, Nov 25 only renamed. */
const WEEKLY = vcal(
  ...event('SUMMARY:Sync', `DTSTART;TZID=${TZ}:20261104T100000`, `DTEND;TZID=${TZ}:20261104T103000`, 'RRULE:FREQ=WEEKLY;BYDAY=WE;UNTIL=20261209T180000Z',
    `EXDATE;TZID=${TZ}:20261111T100000`),
  ...event('SUMMARY:Moved', `RECURRENCE-ID;TZID=${TZ}:20261118T100000`, `DTSTART;TZID=${TZ}:20261118T140000`, `DTEND;TZID=${TZ}:20261118T143000`),
  ...event('SUMMARY:Renamed', `RECURRENCE-ID;TZID=${TZ}:20261125T100000`, `DTSTART;TZID=${TZ}:20261125T100000`, `DTEND;TZID=${TZ}:20261125T103000`),
);

function edit(ics: string, req: EditRequest): string {
  const root = parseIcs(ics);
  return withZones(root, { fromYear: 2025, toYear: 2028 }, () => editEvent(root, req, ctx)).ics;
}

const all = (changes: object, recurrenceId?: string): EditRequest =>
  ({ kind: 'update', scope: 'all', changes, ...(recurrenceId !== undefined ? { recurrenceId } : {}) }) as EditRequest;

/** "start summary" of every occurrence from Oct 2026 to Mar 2027. */
function shown(ics: string): string[] {
  const root = parseIcs(ics);
  return withZones(root, { fromYear: 2026, toYear: 2027 }, () =>
    expandInWindow(root, Date.UTC(2026, 9, 1), Date.UTC(2027, 2, 1), { ownerTz: TZ }).map((o) => {
      const t = timeOut(o.start, TZ);
      return `${'date' in t ? t.date : t.dateTime.slice(0, 16)} ${String(o.item.getFirstPropertyValue('summary'))}`;
    }).sort());
}

function failure(f: () => unknown): BridgeError {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected an error');
}

describe('moving a whole series', () => {
  const MOVED = ['2026-11-04T11:00 Sync', '2026-11-18T14:00 Moved', '2026-11-25T11:00 Renamed', '2026-12-02T11:00 Sync', '2026-12-09T11:00 Sync'];

  it('the fixture, before', () => {
    expect(shown(WEEKLY)).toEqual(['2026-11-04T10:00 Sync', '2026-11-18T14:00 Moved', '2026-11-25T10:00 Renamed', '2026-12-02T10:00 Sync', '2026-12-09T10:00 Sync']);
  });

  it('a new time keeps the cancelled occurrence cancelled, the changed ones changed, and the last one', () => {
    const out = edit(WEEKLY, all({ start: { dateTime: '2026-11-04T11:00', timeZone: TZ } }));
    expect(shown(out)).toEqual(MOVED);
  });

  it('with recurrenceId the times describe that occurrence: nothing earlier is lost', () => {
    const out = edit(WEEKLY, all({ start: { dateTime: '2026-12-02T11:00', timeZone: TZ }, end: { dateTime: '2026-12-02T11:30', timeZone: TZ } }, '2026-12-02T18:00:00Z'));
    expect(shown(out)).toEqual(MOVED);
    expect(out).toContain(`DTEND;TZID=${TZ}:20261104T113000`);
  });

  it('a start given with an offset and no zone keeps the zone of the series', () => {
    const out = edit(WEEKLY, all({ start: { dateTime: '2026-11-04T11:00:00-08:00' } }));
    expect(out).toContain(`DTSTART;TZID=${TZ}:20261104T110000`);
    expect(shown(out)).toEqual(MOVED);
  });

  it('another start date without recurrenceId is refused, with a hint', () => {
    const e = failure(() => edit(WEEKLY, all({ start: { dateTime: '2026-12-02T11:00', timeZone: TZ } })));
    expect(e.code).toBe('invalid_input');
    expect(e.detail).toMatchObject({ field: 'recurrenceId' });
    expect(e.detail.hint).toMatch(/recurrenceId/);
  });

  it('an unknown or cancelled occurrence is not_found', () => {
    expect(failure(() => edit(WEEKLY, all({ start: { dateTime: '2026-11-11T11:00', timeZone: TZ } }, '2026-11-11T18:00:00Z'))).code).toBe('not_found');
  });

  it('another weekday needs the new rule; with it the exceptions move along', () => {
    const start = { dateTime: '2026-12-03T10:00', timeZone: TZ };
    expect(failure(() => edit(WEEKLY, all({ start }, '2026-12-02T18:00:00Z'))).detail).toMatchObject({ field: 'rrule' });
    const out = edit(WEEKLY, all({ start, rrule: 'FREQ=WEEKLY;BYDAY=TH;UNTIL=20261210' }, '2026-12-02T18:00:00Z'));
    expect(shown(out)).toEqual(['2026-11-05T10:00 Sync', '2026-11-18T14:00 Moved', '2026-11-26T10:00 Renamed', '2026-12-03T10:00 Sync', '2026-12-10T10:00 Sync']);
  });

  it('another zone keeps the exceptions too', () => {
    const out = edit(WEEKLY, all({ start: { dateTime: '2026-11-04T13:00', timeZone: 'America/New_York' } }));
    const s = shown(out);
    expect(s).toHaveLength(5);
    expect(s).toContain('2026-11-25T13:00 Renamed');
    expect(s.some((x) => x.startsWith('2026-11-11'))).toBe(false);
  });

  it('an all-day series moves by whole days, with its cancelled date', () => {
    const days = vcal(...event('SUMMARY:Off', 'DTSTART;VALUE=DATE:20261102', 'DTEND;VALUE=DATE:20261103', 'RRULE:FREQ=WEEKLY;COUNT=3', 'EXDATE;VALUE=DATE:20261109'));
    const out = edit(days, all({ start: { date: '2026-11-17' } }, '2026-11-16'));
    expect(shown(out)).toEqual(['2026-11-03 Off', '2026-11-17 Off']);
  });

  it('all-day to timed is refused while there are exceptions, and keeps the first day otherwise', () => {
    const change = { start: { dateTime: '2026-11-16T09:00', timeZone: TZ }, end: { dateTime: '2026-11-16T10:00', timeZone: TZ } };
    const base = ['SUMMARY:Off', 'DTSTART;VALUE=DATE:20261102', 'DTEND;VALUE=DATE:20261103', 'RRULE:FREQ=WEEKLY;COUNT=3'];
    expect(failure(() => edit(vcal(...event(...base, 'EXDATE;VALUE=DATE:20261109')), all(change, '2026-11-16'))).detail).toMatchObject({ reason: 'series_exceptions' });
    expect(shown(edit(vcal(...event(...base)), all(change, '2026-11-16')))).toEqual(['2026-11-02T09:00 Off', '2026-11-09T09:00 Off', '2026-11-16T09:00 Off']);
  });

  it('a change without times leaves every date line as it was', () => {
    const dated = (s: string): string[] => s.replace(/\r\n[ \t]/g, '').split('\r\n').filter((l) => /^(DTSTART|DTEND|EXDATE|RECURRENCE-ID|RRULE)/.test(l)).sort();
    expect(dated(edit(WEEKLY, all({ location: 'Room 4' })))).toEqual(dated(WEEKLY));
  });
});

describe('a repeat that ends on a date includes that whole day where the event takes place', () => {
  const daily = (start: object, until: string): string =>
    buildNewEvent({ summary: 'Pills', start, end: { ...start, dateTime: (start as { dateTime: string }).dateTime.replace('T19:00', 'T19:30').replace('T08:00', 'T08:30') },
      rrule: `FREQ=DAILY;UNTIL=${until}` } as Parameters<typeof buildNewEvent>[0], ctx).ics;

  it('west of UTC the last evening is kept', () => {
    const out = daily({ dateTime: '2026-12-29T19:00', timeZone: 'America/Chicago' }, '20261231');
    expect(out).toContain('UNTIL=20270101T055959Z');
    expect(shown(out).at(-1)).toBe('2026-12-31T19:00 Pills');
  });

  it('east of UTC no extra day is added', () => {
    expect(shown(daily({ dateTime: '2026-12-29T08:00', timeZone: 'Asia/Tokyo' }, '20261231')).at(-1)).toBe('2026-12-31T08:00 Pills');
  });

  it('a start with an offset and no zone uses that offset; an UNTIL with a time is kept as given', () => {
    expect(daily({ dateTime: '2026-12-29T19:00-06:00' }, '20261231')).toContain('UNTIL=20270101T055959Z');
    expect(daily({ dateTime: '2026-12-29T19:00', timeZone: TZ }, '20261231T120000Z')).toContain('UNTIL=20261231T120000Z');
  });

  it('a new rule on a stored event uses the zone of that event', () => {
    expect(edit(WEEKLY, all({ rrule: 'FREQ=WEEKLY;BYDAY=WE;UNTIL=20261216' }))).toContain('UNTIL=20261217T075959Z');
  });
});
