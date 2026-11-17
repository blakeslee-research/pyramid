// Local recurrence expansion (DESIGN §9.7, D-4): DST, EXDATE, RECURRENCE-ID overrides, all-day, floating/UTC,
// TZIDs without VTIMEZONE, long-running rules, hostile VTIMEZONEs.
import ICAL from 'ical.js';
import { describe, expect, it } from 'vitest';
import { expandInWindow, findInstance, masterOccurrence, parseIcs, timeOut, withZones, type Occurrence } from '../../../src/protocols/ical/recurrence';
import { BridgeError } from '../../../src/core/errors';
import { LIMITS } from '../../../src/core/limits';
import {
  ALL_DAY_MULTI, ALL_DAY_NO_END, DAILY_TEN_YEARS, FLOATING_AND_UTC, HOSTILE_VTIMEZONE, TZID_NO_VTIMEZONE, WEEKLY_DST,
} from '../../fixtures/ical/events';

const BERLIN = 'Europe/Berlin';

function expand(ics: string, from: number, to: number, tz = BERLIN): Occurrence[] {
  const root = parseIcs(ics);
  return withZones(root, { fromYear: new Date(from).getUTCFullYear(), toYear: new Date(to).getUTCFullYear() },
    () => expandInWindow(root, from, to, { ownerTz: tz }));
}

describe('weekly rule across a DST change with two EXDATEs and one moved override', () => {
  const occ = expand(WEEKLY_DST, Date.UTC(2026, 9, 1), Date.UTC(2026, 11, 1));

  it('produces the right instants on both sides of the change', () => {
    expect(occ.map((o) => new Date(o.startMs).toISOString())).toEqual([
      '2026-10-07T07:00:00.000Z',   // CEST 09:00
      '2026-10-21T07:00:00.000Z',   // Oct 14 EXDATE'd
      '2026-10-28T08:00:00.000Z',   // CET 09:00 after the change
      '2026-11-05T09:00:00.000Z',   // Nov 4 moved to Thu 10:00 CET
      '2026-11-18T08:00:00.000Z',   // Nov 11 EXDATE'd
      '2026-11-25T08:00:00.000Z',
    ]);
  });

  it('keeps the original start as recurrenceId and the override item for the moved instance', () => {
    const moved = occ[3]!;
    expect(moved.recurrenceId).toBe('2026-11-04T08:00:00Z');
    expect(moved.item.getFirstPropertyValue('summary')).toBe('Team sync (moved)');
    expect(occ[0]!.recurrenceId).toBe('2026-10-07T07:00:00Z');
    expect(occ.every((o) => o.isRecurring && !o.allDay)).toBe(true);
  });

  it('renders times with the zone offset in force at each instance', () => {
    expect(timeOut(occ[0]!.start, BERLIN)).toEqual({ dateTime: '2026-10-07T09:00:00+02:00', timeZone: BERLIN });
    expect(timeOut(occ[2]!.start, BERLIN)).toEqual({ dateTime: '2026-10-28T09:00:00+01:00', timeZone: BERLIN });
    expect(timeOut(occ[3]!.end, BERLIN)).toEqual({ dateTime: '2026-11-05T11:00:00+01:00', timeZone: BERLIN });
  });

  it('finds a single instance by recurrenceId, and none for an EXDATE', () => {
    const root = parseIcs(WEEKLY_DST);
    withZones(root, { fromYear: 2026, toYear: 2026 }, () => {
      expect(findInstance(root, '2026-11-04T08:00:00Z', BERLIN)?.item.getFirstPropertyValue('summary')).toBe('Team sync (moved)');
      expect(findInstance(root, '2026-10-28T08:00:00Z', BERLIN)?.startMs).toBe(Date.UTC(2026, 9, 28, 8));
      expect(findInstance(root, '2026-10-14T07:00:00Z', BERLIN)).toBeNull();
      expect(findInstance(root, '2026-10-28T09:00:00Z', BERLIN)).toBeNull();
      expect(masterOccurrence(root, BERLIN).isRecurring).toBe(true);
    });
    expect(() => withZones(root, { fromYear: 2026, toYear: 2026 }, () => findInstance(root, 'not-a-date', BERLIN))).toThrowError(BridgeError);
  });

  it('includes an instance moved INTO the window from outside it, and drops one moved out', () => {
    // Window Nov 5 only: the Nov 4 occurrence (outside) was moved to Nov 5.
    const inWin = expand(WEEKLY_DST, Date.UTC(2026, 10, 5), Date.UTC(2026, 10, 6));
    expect(inWin.map((o) => o.recurrenceId)).toEqual(['2026-11-04T08:00:00Z']);
    // Window Nov 4 only: the original slot is empty now.
    expect(expand(WEEKLY_DST, Date.UTC(2026, 10, 4), Date.UTC(2026, 10, 5))).toEqual([]);
  });
});

describe('a ten-year-old daily rule expanded into a 90-day window', () => {
  it('yields exactly 90 instances with stable recurrence ids', () => {
    const from = Date.UTC(2026, 10, 1);
    const to = from + 90 * 86_400_000;
    const occ = expand(DAILY_TEN_YEARS, from, to, 'UTC');
    expect(occ).toHaveLength(90);
    expect(occ[0]!.recurrenceId).toBe('2026-11-01T07:30:00Z');
    expect(occ[89]!.recurrenceId).toBe('2027-01-29T07:30:00Z');
    expect(timeOut(occ[0]!.end, 'UTC')).toEqual({ dateTime: '2026-11-01T07:45:00Z', timeZone: 'UTC' });
  });

  it('reports hitting the iteration cap instead of looping forever (a window ~184 years after the start)', () => {
    let hits = 0;
    const root = parseIcs(DAILY_TEN_YEARS);
    const occ = withZones(root, { fromYear: 2200, toYear: 2200 }, () =>
      expandInWindow(root, Date.UTC(2200, 0, 1), Date.UTC(2200, 1, 1), { ownerTz: 'UTC', onLimit: () => { hits++; } }));
    expect(occ).toEqual([]);
    expect(hits).toBe(1);
  });
});

function vevent(lines: string[]): string[] {
  return ['BEGIN:VEVENT', 'DTSTAMP:19700101T000000Z', ...lines, 'END:VEVENT'];
}
function calendar(...events: string[][]): string {
  return `${['BEGIN:VCALENDAR', 'VERSION:2.0', ...events.flat(), 'END:VCALENDAR'].join('\r\n')}\r\n`;
}
function run(ics: string, from: number, to: number, tz = 'UTC'): { occ: Occurrence[]; hits: number; ms: number } {
  const root = parseIcs(ics);
  let hits = 0;
  const t0 = Date.now();
  const occ = withZones(root, { fromYear: new Date(from).getUTCFullYear(), toYear: new Date(to).getUTCFullYear() },
    () => expandInWindow(root, from, to, { ownerTz: tz, onLimit: () => { hits++; } }));
  return { occ, hits, ms: Date.now() - t0 };
}

describe('long-lived ordinary rules are expanded in full', () => {
  const from = Date.UTC(2026, 10, 1);
  const to = from + 90 * 86_400_000;

  it('the per-series iteration cap is the central LIMITS.expansionMaxIterations (50,000)', () => {
    expect(LIMITS.expansionMaxIterations).toBe(50_000);
    // A daily rule whose window ends just before step 50,000 is expanded; one needing more steps hits the cap.
    const start = Date.UTC(1900, 0, 1);
    const ics = calendar(vevent(['UID:CAP', 'DTSTART:19000101T120000Z', 'RRULE:FREQ=DAILY', 'SUMMARY:cap']));
    const inside = start + (LIMITS.expansionMaxIterations - 10) * 86_400_000;
    expect(run(ics, inside, inside + 5 * 86_400_000)).toMatchObject({ hits: 0 });
    expect(run(ics, inside, inside + 5 * 86_400_000).occ).toHaveLength(5);
    const beyond = start + (LIMITS.expansionMaxIterations + 10) * 86_400_000;
    expect(run(ics, beyond, beyond + 5 * 86_400_000)).toMatchObject({ occ: [], hits: 1 });
  }, 60_000); // CPU-bound (~2.5 s alone): its own budget so the full parallel suite cannot push it past vitest's 5 s default

  it.each([['30', 1996], ['60', 1966]])('a daily rule that started %s years ago yields exactly 90 instances', (_y, year) => {
    const ics = calendar(vevent([
      'UID:DAILY-OLD', `DTSTART:${year}1101T073000Z`, `DTEND:${year}1101T074500Z`, 'RRULE:FREQ=DAILY', 'SUMMARY:Old standup',
    ]));
    const { occ, hits } = run(ics, from, to);
    expect(hits).toBe(0);
    expect(occ).toHaveLength(90);
    expect(occ[0]!.recurrenceId).toBe('2026-11-01T07:30:00Z');
    expect(occ[89]!.recurrenceId).toBe('2027-01-29T07:30:00Z');
    expect(occ.every((o) => o.endMs - o.startMs === 15 * 60_000)).toBe(true);
  });

  it('a daily rule with an owner-zone DST change still lands on local 09:00 after 60 years', () => {
    const ics = calendar(vevent(['UID:DAILY-LOCAL', 'DTSTART;TZID=Europe/Berlin:19661101T090000', 'RRULE:FREQ=DAILY', 'SUMMARY:x']));
    const { occ, hits } = run(ics, Date.UTC(2026, 9, 24), Date.UTC(2026, 9, 27), BERLIN);
    expect(hits).toBe(0);
    expect(occ.map((o) => new Date(o.startMs).toISOString())).toEqual([
      '2026-10-24T07:00:00.000Z', '2026-10-25T08:00:00.000Z', '2026-10-26T08:00:00.000Z',   // CEST, then CET from Oct 25
    ]);
  });

  it('a 60-year-old weekly rule keeps its EXDATEs and a moved override', () => {
    const ics = calendar(
      vevent([
        'UID:WEEKLY-OLD', 'DTSTART:19661102T090000Z', 'DTEND:19661102T100000Z', 'RRULE:FREQ=WEEKLY;BYDAY=WE', 'SUMMARY:Weekly',
        'EXDATE:20261111T090000Z', 'EXDATE:20261118T090000Z',
      ]),
      vevent([
        'UID:WEEKLY-OLD', 'RECURRENCE-ID:20261104T090000Z', 'DTSTART:20261105T100000Z', 'DTEND:20261105T110000Z', 'SUMMARY:Weekly (moved)',
      ]),
    );
    const { occ, hits } = run(ics, Date.UTC(2026, 10, 1), Date.UTC(2026, 11, 1));
    expect(hits).toBe(0);
    expect(occ.map((o) => [o.recurrenceId, new Date(o.startMs).toISOString()])).toEqual([
      ['2026-11-04T09:00:00Z', '2026-11-05T10:00:00.000Z'],
      ['2026-11-25T09:00:00Z', '2026-11-25T09:00:00.000Z'],
    ]);
    expect(occ[0]!.item.getFirstPropertyValue('summary')).toBe('Weekly (moved)');
    expect(occ[1]!.item.getFirstPropertyValue('summary')).toBe('Weekly');
    // The excluded instances are gone, and findInstance resolves the moved one and the plain one.
    const root = parseIcs(ics);
    withZones(root, { fromYear: 2026, toYear: 2026 }, () => {
      expect(findInstance(root, '2026-11-11T09:00:00Z', 'UTC')).toBeNull();
      expect(findInstance(root, '2026-11-04T09:00:00Z', 'UTC')?.item.getFirstPropertyValue('summary')).toBe('Weekly (moved)');
      expect(findInstance(root, '2026-11-25T09:00:00Z', 'UTC')?.startMs).toBe(Date.UTC(2026, 10, 25, 9));
    });
  });

  it('a window before the series start, or after a COUNT/UNTIL-bounded series, is empty without hitting the cap', () => {
    const bounded = calendar(vevent(['UID:B', 'DTSTART:19660101T090000Z', 'RRULE:FREQ=DAILY;UNTIL=19700101T090000Z', 'SUMMARY:b']));
    expect(run(bounded, from, to)).toMatchObject({ occ: [], hits: 0 });
    const future = calendar(vevent(['UID:F', 'DTSTART:20300101T090000Z', 'RRULE:FREQ=DAILY', 'SUMMARY:f']));
    expect(run(future, from, to)).toMatchObject({ occ: [], hits: 0 });
  });
});

describe('pathological high-frequency rules are bounded and isolated', () => {
  const from = Date.UTC(2026, 10, 1);
  const to = from + 86_400_000;

  it.each(['SECONDLY', 'MINUTELY'])('a %s rule that began years ago returns quickly, reports the cap once and yields nothing', (freq) => {
    const ics = calendar(vevent(['UID:HOT', 'DTSTART:20150101T000000Z', `RRULE:FREQ=${freq}`, 'SUMMARY:hot']));
    const { occ, hits, ms } = run(ics, from, to);
    expect(hits).toBe(1);
    expect(occ).toEqual([]);
    expect(ms).toBeLessThan(10_000);
  });

  it('a capped series does not affect the other events of the same resource', () => {
    const ics = calendar(
      vevent(['UID:HOT', 'DTSTART:20150101T000000Z', 'RRULE:FREQ=SECONDLY', 'SUMMARY:hot']),
      vevent(['UID:OLD', 'DTSTART:19661101T073000Z', 'DTEND:19661101T074500Z', 'RRULE:FREQ=DAILY', 'SUMMARY:old']),
      vevent(['UID:ONE', 'DTSTART:20261101T120000Z', 'DTEND:20261101T130000Z', 'SUMMARY:one']),
    );
    const { occ, hits } = run(ics, from, to);
    expect(hits).toBe(1);
    expect(occ.map((o) => o.uid).sort()).toEqual(['OLD', 'ONE']);
    // The next resource expands normally afterwards (no leaked zone or iterator state).
    expect(run(calendar(vevent(['UID:N', 'DTSTART:20261101T120000Z', 'RRULE:FREQ=DAILY;COUNT=3', 'SUMMARY:n'])), from, from + 5 * 86_400_000).occ).toHaveLength(3);
  });

  it('findInstance on a pathological series gives up (null) instead of looping', () => {
    const root = parseIcs(calendar(vevent(['UID:HOT', 'DTSTART:20150101T000000Z', 'RRULE:FREQ=SECONDLY', 'SUMMARY:hot'])));
    const t0 = Date.now();
    withZones(root, { fromYear: 2026, toYear: 2026 }, () => {
      expect(findInstance(root, '2026-11-01T00:00:00Z', 'UTC')).toBeNull();   // the cap is hit before the target
    });
    expect(Date.now() - t0).toBeLessThan(10_000);
  });
});

describe('all-day, floating, UTC and zone fallbacks', () => {
  it('maps a multi-day all-day event to dates with an exclusive end, overlapping a window inside it', () => {
    const occ = expand(ALL_DAY_MULTI, Date.UTC(2026, 10, 21, 12), Date.UTC(2026, 10, 21, 13));
    expect(occ).toHaveLength(1);
    expect(occ[0]!.allDay).toBe(true);
    expect(timeOut(occ[0]!.start, BERLIN)).toEqual({ date: '2026-11-20' });
    expect(timeOut(occ[0]!.end, BERLIN)).toEqual({ date: '2026-11-23' });
    expect(occ[0]!.recurrenceId).toBeNull();
    // All-day spans are midnight-to-midnight in the owner's zone.
    expect(expand(ALL_DAY_MULTI, Date.UTC(2026, 10, 22, 23, 30), Date.UTC(2026, 10, 23))).toHaveLength(0);
    expect(expand(ALL_DAY_MULTI, Date.UTC(2026, 10, 22, 22, 30), Date.UTC(2026, 10, 22, 22, 45))).toHaveLength(1);
  });

  it('treats a missing DTEND on an all-day event as one day', () => {
    const occ = expand(ALL_DAY_NO_END, Date.UTC(2026, 10, 1), Date.UTC(2026, 11, 1));
    expect(occ).toHaveLength(1);
    expect(occ[0]!.endMs - occ[0]!.startMs).toBe(86_400_000);
  });

  it('interprets floating times in the owner zone and UTC times as UTC (DURATION fallback)', () => {
    const occ = expand(FLOATING_AND_UTC, Date.UTC(2026, 10, 12), Date.UTC(2026, 10, 13));
    const floating = occ.find((o) => o.uid === 'FLOAT-1')!;
    const utc = occ.find((o) => o.uid === 'UTC-1')!;
    expect(floating.startMs).toBe(Date.UTC(2026, 10, 12, 7));       // 08:00 Berlin (CET)
    expect(timeOut(floating.start, BERLIN)).toEqual({ dateTime: '2026-11-12T08:00:00+01:00', timeZone: null });
    expect(utc.startMs).toBe(Date.UTC(2026, 10, 12, 8));
    expect(utc.endMs - utc.startMs).toBe(45 * 60_000);
    expect(timeOut(utc.start, BERLIN)).toEqual({ dateTime: '2026-11-12T08:00:00Z', timeZone: 'UTC' });
  });

  it('resolves a valid TZID without VTIMEZONE via Intl and a bogus one as floating in the owner zone', () => {
    const occ = expand(TZID_NO_VTIMEZONE, Date.UTC(2026, 10, 10), Date.UTC(2026, 10, 11));
    const ny = occ.find((o) => o.uid === 'NOVTZ-1')!;
    const bogus = occ.find((o) => o.uid === 'NOVTZ-2')!;
    expect(ny.startMs).toBe(Date.UTC(2026, 10, 10, 14));           // 09:00 EST
    expect(timeOut(ny.start, BERLIN)).toEqual({ dateTime: '2026-11-10T09:00:00-05:00', timeZone: 'America/New_York' });
    expect(bogus.startMs).toBe(Date.UTC(2026, 10, 10, 8));         // 09:00 owner zone (Berlin, CET)
    expect(timeOut(bogus.start, BERLIN)).toEqual({ dateTime: '2026-11-10T09:00:00+01:00', timeZone: null });
  });

  it('ignores a VTIMEZONE whose observances recur SECONDLY and falls back to Intl for its TZID', () => {
    const t0 = Date.now();
    const occ = expand(HOSTILE_VTIMEZONE, Date.UTC(2026, 10, 10), Date.UTC(2026, 10, 11));
    expect(Date.now() - t0).toBeLessThan(5_000);
    expect(occ).toHaveLength(1);
    expect(occ[0]!.startMs).toBe(Date.UTC(2026, 10, 10, 8));        // Intl Europe/Berlin, not the hostile +05:00
  });

  it('isolates zones per resource: TimezoneService is empty again afterwards', () => {
    expand(WEEKLY_DST, Date.UTC(2026, 9, 1), Date.UTC(2026, 9, 8));
    expect(ICAL.TimezoneService.has('Europe/Berlin')).toBe(false);
  });

  it('rejects non-iCalendar input', () => {
    expect(() => parseIcs('BEGIN:VCARD\r\nVERSION:3.0\r\nEND:VCARD\r\n')).toThrowError(BridgeError);
    expect(() => parseIcs('garbage')).toThrowError(BridgeError);
  });
});
