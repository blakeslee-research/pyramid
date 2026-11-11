// Recurrence-rule corpus for the D-1 guard (src/calendar/rrule-safety.ts).
//
// ACCEPTED: rules real clients write (Apple Calendar, Google Calendar, Outlook/Exchange, dateutil-based generators),
// RFC 5545 §3.8.5.3 examples within what ical.js 2.2.1 expands, and VTIMEZONE observance rules. Each must be accepted
// from its DTSTART (DTSTART in iCalendar form; a bare date is an all-day start).
//
// REJECTED: every shape the fuzz campaign (2026-11-11, ~60,000 generated rules run against ical.js 2.2.1 under a
// wall-clock and heap watchdog) found to hang, run away or take pathological time, plus shapes the guard does not model.
// `witness` says how ical.js misbehaves on it (verified by rrule-safety.test.ts with an operation sentinel):
//  - 'loop'  one RecurIterator.next() call never returns (BY-rules evaluated forever, ~0.5 KB retained per step);
//  - 'init'  the iterator's constructor searches without a useful bound (MONTHLY: forever; YEARLY: to the year 20000);
//  - 'slow'  bounded, but far beyond a reasonable cost per call (sparse, huge INTERVAL);
//  - 'none'  not a hang in ical.js, rejected because the guard does not model it (or ical.js would throw/ignore it).

export interface CorpusRule { rule: string; dtstart: string; note: string }
export interface UnsafeRule extends CorpusRule { witness: 'loop' | 'init' | 'slow' | 'none' }

export const ACCEPTED_RULES: readonly CorpusRule[] = [
  // Apple Calendar
  { rule: 'FREQ=DAILY', dtstart: '20260105T090000Z', note: 'every day' },
  { rule: 'FREQ=DAILY;INTERVAL=2', dtstart: '20260105T090000Z', note: 'every other day' },
  { rule: 'FREQ=WEEKLY', dtstart: '20260105T090000Z', note: 'every week' },
  { rule: 'FREQ=WEEKLY;INTERVAL=2', dtstart: '20260105T090000Z', note: 'every other week' },
  { rule: 'FREQ=WEEKLY;BYDAY=MO,WE,FR', dtstart: '20260105T090000Z', note: 'Mon/Wed/Fri' },
  { rule: 'FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;WKST=SU', dtstart: '20260106T090000Z', note: 'Apple WKST=SU' },
  { rule: 'FREQ=MONTHLY', dtstart: '20260131T090000Z', note: 'monthly on the 31st (months without one are skipped)' },
  { rule: 'FREQ=MONTHLY;BYMONTHDAY=15', dtstart: '20260115T090000Z', note: 'monthly on the 15th' },
  { rule: 'FREQ=MONTHLY;BYMONTHDAY=1,15', dtstart: '20260101T090000Z', note: '1st and 15th' },
  { rule: 'FREQ=MONTHLY;BYDAY=2TU', dtstart: '20260113T090000Z', note: 'second Tuesday' },
  { rule: 'FREQ=MONTHLY;BYDAY=-1FR', dtstart: '20260130T090000Z', note: 'last Friday' },
  { rule: 'FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1', dtstart: '20260130T090000Z', note: 'last weekday' },
  { rule: 'FREQ=MONTHLY;BYDAY=SU,MO,TU,WE,TH,FR,SA;BYSETPOS=1', dtstart: '20260101T090000Z', note: 'first day' },
  { rule: 'FREQ=MONTHLY;BYDAY=SA,SU;BYSETPOS=1', dtstart: '20260103T090000Z', note: 'first weekend day' },
  { rule: 'FREQ=MONTHLY;BYDAY=5MO', dtstart: '20260330T090000Z', note: 'fifth Monday (months that have one)' },
  { rule: 'FREQ=YEARLY', dtstart: '20260105T090000Z', note: 'every year' },
  { rule: 'FREQ=YEARLY', dtstart: '16040315', note: 'Apple birthday without a year (1604)' },
  { rule: 'FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29', dtstart: '20240229', note: 'leap-day birthday' },
  { rule: 'FREQ=YEARLY;BYMONTH=11;BYDAY=4TH', dtstart: '20261126T120000Z', note: 'US Thanksgiving' },
  { rule: 'FREQ=YEARLY;BYMONTH=1;BYDAY=3MO', dtstart: '20260119', note: 'MLK Day' },
  { rule: 'FREQ=YEARLY;BYMONTH=5;BYDAY=-1MO', dtstart: '20260525', note: 'Memorial Day' },
  // Google Calendar
  { rule: 'FREQ=WEEKLY;WKST=SU;BYDAY=MO,TU,WE,TH,FR', dtstart: '20260105T083000Z', note: 'every weekday' },
  { rule: 'FREQ=MONTHLY;BYDAY=3WE', dtstart: '20260121T170000Z', note: 'third Wednesday' },
  { rule: 'FREQ=YEARLY;BYMONTHDAY=25;BYMONTH=12', dtstart: '20261225', note: 'Christmas' },
  { rule: 'FREQ=DAILY;UNTIL=20261231T235959Z', dtstart: '20260105T090000Z', note: 'until' },
  // Outlook / Exchange
  { rule: 'FREQ=WEEKLY;UNTIL=20271231T150000Z;INTERVAL=1;BYDAY=TU;WKST=SU', dtstart: '20260106T150000Z', note: 'Outlook weekly' },
  { rule: 'FREQ=MONTHLY;COUNT=10;BYMONTHDAY=5', dtstart: '20260105T090000Z', note: 'Outlook monthly' },
  { rule: 'FREQ=MONTHLY;BYDAY=TU;BYSETPOS=2', dtstart: '20260113T090000Z', note: 'Outlook "second Tuesday"' },
  { rule: 'FREQ=YEARLY;BYMONTH=6;BYMONTHDAY=1', dtstart: '20260601', note: 'Outlook yearly' },
  { rule: 'FREQ=DAILY;COUNT=5;INTERVAL=1', dtstart: '20260105T090000Z', note: 'Outlook daily count' },
  // dateutil-style generators (time parts equal to DTSTART)
  { rule: 'FREQ=WEEKLY;BYDAY=MO;BYHOUR=9;BYMINUTE=0;BYSECOND=0', dtstart: '20260105T090000Z', note: 'dateutil weekly' },
  { rule: 'FREQ=DAILY;BYHOUR=9;BYMINUTE=30', dtstart: '20260105T093000Z', note: 'dateutil daily' },
  { rule: 'FREQ=HOURLY;BYMINUTE=0;BYSECOND=0', dtstart: '20260105T090000Z', note: 'dateutil hourly' },
  // RFC 5545 §3.8.5.3 examples (DTSTART 1997-09-02 09:00 New York, here in UTC)
  { rule: 'FREQ=DAILY;COUNT=10', dtstart: '19970902T130000Z', note: 'RFC daily x10' },
  { rule: 'FREQ=DAILY;INTERVAL=10;COUNT=5', dtstart: '19970902T130000Z', note: 'RFC every 10 days' },
  { rule: 'FREQ=DAILY;BYMONTH=1', dtstart: '19980101T140000Z', note: 'RFC every day in January' },
  { rule: 'FREQ=YEARLY;UNTIL=20000131T140000Z;BYMONTH=1;BYDAY=SU,MO,TU,WE,TH,FR,SA', dtstart: '19980101T140000Z', note: 'RFC every day in January (yearly)' },
  { rule: 'FREQ=WEEKLY;UNTIL=19971007T000000Z;WKST=SU;BYDAY=TU,TH', dtstart: '19970902T130000Z', note: 'RFC weekly Tu/Th' },
  { rule: 'FREQ=WEEKLY;INTERVAL=2;WKST=SU;BYDAY=MO,WE,FR', dtstart: '19970901T130000Z', note: 'RFC every other week' },
  { rule: 'FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=MO', dtstart: '19970805T130000Z', note: 'RFC WKST example' },
  { rule: 'FREQ=MONTHLY;COUNT=10;BYDAY=1FR', dtstart: '19970905T130000Z', note: 'RFC first Friday' },
  { rule: 'FREQ=MONTHLY;INTERVAL=2;COUNT=10;BYDAY=1SU,-1SU', dtstart: '19970907T130000Z', note: 'RFC first and last Sunday' },
  { rule: 'FREQ=MONTHLY;COUNT=6;BYDAY=-2MO', dtstart: '19970922T130000Z', note: 'RFC second-to-last Monday' },
  { rule: 'FREQ=MONTHLY;BYMONTHDAY=-3', dtstart: '19970928T130000Z', note: 'RFC third-to-last day' },
  { rule: 'FREQ=MONTHLY;COUNT=10;BYMONTHDAY=2,15', dtstart: '19970902T130000Z', note: 'RFC 2nd and 15th' },
  { rule: 'FREQ=MONTHLY;COUNT=10;BYMONTHDAY=1,-1', dtstart: '19970930T130000Z', note: 'RFC first and last day' },
  { rule: 'FREQ=MONTHLY;INTERVAL=18;COUNT=10;BYMONTHDAY=10,11,12,13,14,15', dtstart: '19970910T130000Z', note: 'RFC every 18 months' },
  { rule: 'FREQ=MONTHLY;INTERVAL=2;BYDAY=TU', dtstart: '19970902T130000Z', note: 'RFC Tuesdays every other month' },
  { rule: 'FREQ=YEARLY;COUNT=10;BYMONTH=6,7', dtstart: '19970610T130000Z', note: 'RFC June and July' },
  { rule: 'FREQ=YEARLY;INTERVAL=2;COUNT=10;BYMONTH=1,2,3', dtstart: '19970310T130000Z', note: 'RFC every other year' },
  { rule: 'FREQ=YEARLY;INTERVAL=3;COUNT=10;BYYEARDAY=1,100,200', dtstart: '19970101T130000Z', note: 'RFC year days' },
  { rule: 'FREQ=YEARLY;BYMONTH=3;BYDAY=TH', dtstart: '19970313T130000Z', note: 'RFC every Thursday in March' },
  { rule: 'FREQ=YEARLY;BYDAY=TH;BYMONTH=6,7,8', dtstart: '19970605T130000Z', note: 'RFC Thursdays in summer' },
  { rule: 'FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13', dtstart: '19970902T130000Z', note: 'RFC Friday the 13th' },
  { rule: 'FREQ=MONTHLY;BYDAY=SA;BYMONTHDAY=7,8,9,10,11,12,13', dtstart: '19970913T130000Z', note: 'RFC first Saturday after first Sunday' },
  { rule: 'FREQ=YEARLY;INTERVAL=4;BYMONTH=11;BYDAY=TU;BYMONTHDAY=2,3,4,5,6,7,8', dtstart: '19961105T140000Z', note: 'RFC US election day' },
  { rule: 'FREQ=MONTHLY;COUNT=3;BYDAY=TU,WE,TH;BYSETPOS=3', dtstart: '19970904T130000Z', note: 'RFC third Tu/We/Th' },
  { rule: 'FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-2', dtstart: '19970929T130000Z', note: 'RFC second-to-last weekday' },
  { rule: 'FREQ=HOURLY;INTERVAL=3;UNTIL=19970902T210000Z', dtstart: '19970902T130000Z', note: 'RFC every 3 hours' },
  { rule: 'FREQ=MINUTELY;INTERVAL=15;COUNT=6', dtstart: '19970902T130000Z', note: 'RFC every 15 minutes' },
  { rule: 'FREQ=MINUTELY;INTERVAL=90;COUNT=4', dtstart: '19970902T130000Z', note: 'RFC every 90 minutes' },
  { rule: 'FREQ=DAILY;BYHOUR=9,10,11,12,13,14,15,16;BYMINUTE=0,20,40', dtstart: '19970902T090000Z', note: 'RFC every 20 minutes 9-17 (daily)' },
  { rule: 'FREQ=YEARLY;BYDAY=20MO', dtstart: '19970519T130000Z', note: 'RFC 20th Monday (ical.js reads 0MO; terminates)' },
  // Long-lived and sparse but legitimate
  { rule: 'FREQ=DAILY', dtstart: '19661101T073000Z', note: 'daily for 60 years' },
  { rule: 'FREQ=WEEKLY;BYDAY=WE', dtstart: '19661102T090000Z', note: 'weekly for 60 years' },
  { rule: 'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=29', dtstart: '20000229T090000Z', note: 'leap day via DAILY (gap 8 years)' },
  { rule: 'FREQ=MONTHLY;BYMONTH=2;BYMONTHDAY=29', dtstart: '20000229T090000Z', note: 'leap day via MONTHLY' },
  { rule: 'FREQ=MONTHLY;BYMONTHDAY=31', dtstart: '20260131T090000Z', note: 'the 31st' },
  { rule: 'FREQ=DAILY;BYDAY=FR;BYMONTHDAY=13', dtstart: '20260213T090000Z', note: 'Friday 13th via DAILY' },
  { rule: 'FREQ=DAILY;INTERVAL=7;BYDAY=TU', dtstart: '20261103T100000Z', note: 'every 7 days on Tuesdays, from a Tuesday' },
  { rule: 'FREQ=SECONDLY', dtstart: '20150101T000000Z', note: 'high frequency (capped at 50,000 calls, as before)' },
  // VTIMEZONE observances (YEARLY; as Apple, Outlook and tzurl write them)
  { rule: 'FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU', dtstart: '16010101T030000', note: 'Outlook STANDARD' },
  { rule: 'FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU', dtstart: '16010101T020000', note: 'Outlook DAYLIGHT' },
  { rule: 'FREQ=YEARLY;BYMONTH=3;BYDAY=2SU', dtstart: '20070311T020000', note: 'Apple US DST' },
  { rule: 'FREQ=YEARLY;BYMONTH=4;BYDAY=1SU;UNTIL=20060402T070000Z', dtstart: '19870405T020000', note: 'Apple US DST 1987-2006' },
  { rule: 'FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=8,9,10,11,12,13,14;BYDAY=SU', dtstart: '20070311T020000', note: 'Sunday on or after the 8th' },
  { rule: 'FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=22', dtstart: '20080322T000000', note: 'fixed-date transition' },
];

export const REJECTED_RULES: readonly UnsafeRule[] = [
  // DAILY: BY-rules are filters on a day lattice; a filter that never matches loops forever inside one next() call.
  { rule: 'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30', dtstart: '20261103T100000Z', witness: 'loop', note: 'every February 30th (D-1)' },
  { rule: 'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30;COUNT=3', dtstart: '20261103T100000Z', witness: 'loop', note: 'COUNT does not help' },
  { rule: 'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30;UNTIL=20270101T000000Z', dtstart: '20261103T100000Z', witness: 'loop', note: 'UNTIL does not help' },
  { rule: 'FREQ=DAILY;BYMONTH=4,6,9,11;BYMONTHDAY=31', dtstart: '20260101T100000Z', witness: 'loop', note: 'the 31st of 30-day months' },
  { rule: 'FREQ=DAILY;INTERVAL=7;BYDAY=TU', dtstart: '20261102T100000Z', witness: 'loop', note: 'every 7 days from a Monday never lands on a Tuesday' },
  { rule: 'FREQ=DAILY;INTERVAL=14;BYDAY=SA,SU', dtstart: '20261102T100000Z', witness: 'loop', note: 'INTERVAL multiple of 7 against BYDAY' },
  { rule: 'FREQ=DAILY;BYMONTHDAY=-1', dtstart: '20260115T100000Z', witness: 'loop', note: 'ical.js DAILY never matches a negative BYMONTHDAY' },
  { rule: 'FREQ=DAILY;BYDAY=1MO', dtstart: '20260115T100000Z', witness: 'loop', note: 'ical.js DAILY never matches an ordinal BYDAY' },
  { rule: 'FREQ=DAILY;BYDAY=+MO', dtstart: '20260115T100000Z', witness: 'loop', note: 'ical.js DAILY never matches a signed BYDAY' },
  { rule: 'FREQ=DAILY;BYMONTH=2;BYMONTHDAY=29;BYDAY=MO', dtstart: '20260115T100000Z', witness: 'slow', note: 'leap day on a Monday: ~28-40 years of daily steps per call' },
  { rule: 'FREQ=DAILY;INTERVAL=1000000', dtstart: '20260115T100000Z', witness: 'slow', note: 'INTERVAL far over the cap (each step adds its days one at a time)' },
  { rule: 'FREQ=DAILY;BYWEEKNO=-1', dtstart: '20260115T100000Z', witness: 'loop', note: 'BYWEEKNO: negative week numbers never match' },
  { rule: 'FREQ=DAILY;BYYEARDAY=100', dtstart: '20260115T100000Z', witness: 'none', note: 'ical.js throws (BYYEARDAY only in YEARLY)' },
  // Sub-daily: any day-level filter is a filter over seconds/minutes/hours.
  { rule: 'FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30', dtstart: '20260115T100000Z', witness: 'loop', note: 'secondly February 30th' },
  { rule: 'FREQ=MINUTELY;BYMONTHDAY=-1', dtstart: '20260115T100000Z', witness: 'loop', note: 'minutely, negative month day' },
  { rule: 'FREQ=HOURLY;BYDAY=1MO', dtstart: '20260115T100000Z', witness: 'loop', note: 'hourly, ordinal BYDAY' },
  { rule: 'FREQ=HOURLY;BYMONTH=2', dtstart: '20260315T100000Z', witness: 'slow', note: 'hourly in February only: ~8,000 steps per call from March' },
  { rule: 'FREQ=SECONDLY;BYHOUR=5', dtstart: '20260315T100000Z', witness: 'slow', note: 'secondly at 05h: 82,800 steps per call' },
  { rule: 'FREQ=MINUTELY;BYHOUR=9', dtstart: '20260315T100000Z', witness: 'none', note: 'contracting time part (1,380 steps per call; not modelled)' },
  // WEEKLY
  { rule: 'FREQ=WEEKLY;BYWEEKNO=20', dtstart: '20260115T100000Z', witness: 'loop', note: 'WEEKLY+BYWEEKNO jumps to week dates that never match' },
  { rule: 'FREQ=WEEKLY;BYDAY=TH;BYWEEKNO=10', dtstart: '20251216T220000Z', witness: 'loop', note: 'WEEKLY+BYWEEKNO' },
  { rule: 'FREQ=WEEKLY;INTERVAL=20871;BYMONTH=3', dtstart: '20260202T100000Z', witness: 'loop', note: 'every 400 years from February never reaches March' },
  { rule: 'FREQ=WEEKLY;INTERVAL=146097;BYMONTH=12,2,6;BYDAY=TH,SU', dtstart: '20260910T151551Z', witness: 'slow', note: 'over the INTERVAL cap: ~1,000,000 day increments per step' },
  { rule: 'FREQ=WEEKLY;BYMONTHDAY=7', dtstart: '20260115T100000Z', witness: 'none', note: 'ical.js throws (WEEKLY+BYMONTHDAY)' },
  // MONTHLY: the constructor searches for a month holding a 5th weekday without a bound.
  { rule: 'FREQ=MONTHLY;INTERVAL=48;BYDAY=5MO', dtstart: '20250203T100000Z', witness: 'init', note: 'every 4 years from a non-leap February: never 29 days' },
  { rule: 'FREQ=MONTHLY;INTERVAL=4800;BYDAY=-5SU', dtstart: '20250203T100000Z', witness: 'init', note: 'every 400 years: always the same February' },
  { rule: 'FREQ=MONTHLY;BYDAY=MO;BYSETPOS=6', dtstart: '20260105T100000Z', witness: 'none', note: 'no month has 6 Mondays (ical.js scans 336 months, then stops)' },
  { rule: 'FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;BYSETPOS=366', dtstart: '20260101T100000Z', witness: 'none', note: 'position never reached' },
  { rule: 'FREQ=MONTHLY;BYMONTH=2;BYMONTHDAY=30', dtstart: '20260101T100000Z', witness: 'none', note: 'never; ical.js gives up after 336 empty months' },
  { rule: 'FREQ=MONTHLY;BYDAY=9MO', dtstart: '20260101T100000Z', witness: 'none', note: 'ical.js throws (ordinal 6-9)' },
  // YEARLY: the constructor searches up to the year 20000 for a year with any candidate.
  { rule: 'FREQ=YEARLY;BYDAY=MO;BYMONTHDAY=-1', dtstart: '20260101T100000Z', witness: 'init', note: 'ical.js YEARLY never matches a negative BYMONTHDAY with BYDAY' },
  { rule: 'FREQ=YEARLY;BYMONTH=2;BYDAY=MO;BYSETPOS=10', dtstart: '20260101T100000Z', witness: 'init', note: 'tenth Monday of February' },
  { rule: 'FREQ=YEARLY;BYMONTH=11;BYDAY=2FR,5SA;BYSETPOS=7,4', dtstart: '19140901T063046Z', witness: 'init', note: 'positions never reached' },
  { rule: 'FREQ=YEARLY;BYMONTHDAY=-29;BYDAY=FR,5TH,TH', dtstart: '20060709T173058Z', witness: 'init', note: 'negative month day with BYDAY' },
  { rule: 'FREQ=YEARLY;BYYEARDAY=100;BYDAY=53MO', dtstart: '20260101T100000Z', witness: 'init', note: "'53MO' is read as the 3rd Monday: never day 100" },
  { rule: 'FREQ=YEARLY;BYMONTH=2;BYDAY=5MO', dtstart: '20260101T100000Z', witness: 'none', note: 'Februaries with five Mondays are up to 40 years apart (ical.js stops after 28)' },
  { rule: 'FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO', dtstart: '19970512T130000Z', witness: 'none', note: 'RFC example; BYWEEKNO is not modelled (ical.js handles it incorrectly)' },
  { rule: 'FREQ=YEARLY;BYWEEKNO=20', dtstart: '20260101T100000Z', witness: 'none', note: 'unimplemented in ical.js: constructor scans to 20000, yields nothing' },
];

/** VEVENT/VCALENDAR helpers for tests that need a whole resource. */
export function vevent(lines: readonly string[]): string[] {
  return ['BEGIN:VEVENT', 'DTSTAMP:20260101T000000Z', ...lines, 'END:VEVENT'];
}

export function vcalendar(...parts: readonly (readonly string[])[]): string {
  return `${['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//test//EN', ...parts.flat(), 'END:VCALENDAR'].join('\r\n')}\r\n`;
}
