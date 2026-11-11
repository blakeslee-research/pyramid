// iCalendar fixtures (DESIGN §10.1 "Required fixtures", workstream C). Kept as string modules because the unit tests
// run in workerd without a filesystem. Lines are joined with CRLF as a server would send them.

const crlf = (lines: string[]): string => `${lines.join('\r\n')}\r\n`;

/** Apple-style VTIMEZONE for Europe/Berlin (RRULE observances). */
export const BERLIN_VTIMEZONE = [
  'BEGIN:VTIMEZONE',
  'TZID:Europe/Berlin',
  'BEGIN:DAYLIGHT',
  'TZOFFSETFROM:+0100',
  'RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU',
  'DTSTART:19810329T020000',
  'TZNAME:CEST',
  'TZOFFSETTO:+0200',
  'END:DAYLIGHT',
  'BEGIN:STANDARD',
  'TZOFFSETFROM:+0200',
  'RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU',
  'DTSTART:19961027T030000',
  'TZNAME:CET',
  'TZOFFSETTO:+0100',
  'END:STANDARD',
  'END:VTIMEZONE',
];

/**
 * Weekly on Wednesdays 09:00 Europe/Berlin from 2026-10-07, across the 2026-10-25 DST change, with two EXDATEs
 * (Oct 14 and Nov 11) and one override moving the Nov 4 instance to Thu Nov 5 10:00–11:00.
 */
export const WEEKLY_DST = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'PRODID:-//Apple Inc.//macOS 15.0//EN',
  'CALSCALE:GREGORIAN',
  ...BERLIN_VTIMEZONE,
  'BEGIN:VEVENT',
  'UID:WEEKLY-DST-1',
  'DTSTAMP:20261001T080000Z',
  'CREATED:20261001T080000Z',
  'SEQUENCE:2',
  'SUMMARY:Team sync',
  'LOCATION:Room 4',
  'DTSTART;TZID=Europe/Berlin:20261007T090000',
  'DTEND;TZID=Europe/Berlin:20261007T093000',
  'RRULE:FREQ=WEEKLY;BYDAY=WE',
  'EXDATE;TZID=Europe/Berlin:20261014T090000',
  'EXDATE;TZID=Europe/Berlin:20261111T090000',
  'X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC',
  'BEGIN:VALARM',
  'ACTION:DISPLAY',
  'TRIGGER:-PT15M',
  'DESCRIPTION:Reminder',
  'END:VALARM',
  'END:VEVENT',
  'BEGIN:VEVENT',
  'UID:WEEKLY-DST-1',
  'DTSTAMP:20261001T080000Z',
  'SEQUENCE:3',
  'RECURRENCE-ID;TZID=Europe/Berlin:20261104T090000',
  'SUMMARY:Team sync (moved)',
  'DTSTART;TZID=Europe/Berlin:20261105T100000',
  'DTEND;TZID=Europe/Berlin:20261105T110000',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** A multi-day all-day event: Fri 2026-11-20 through Sun 2026-11-22 (exclusive end 11-23). */
export const ALL_DAY_MULTI = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'PRODID:-//Apple Inc.//macOS 15.0//EN',
  'BEGIN:VEVENT',
  'UID:ALLDAY-1',
  'DTSTAMP:20261001T080000Z',
  'SUMMARY:Weekend trip',
  'DTSTART;VALUE=DATE:20261120',
  'DTEND;VALUE=DATE:20261123',
  'TRANSP:TRANSPARENT',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** A single all-day event without DTEND (one day). */
export const ALL_DAY_NO_END = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'BEGIN:VEVENT',
  'UID:ALLDAY-2',
  'DTSTAMP:20261001T080000Z',
  'SUMMARY:Holiday',
  'DTSTART;VALUE=DATE:20261126',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** TZIDs without VTIMEZONE: one valid IANA zone (resolved with Intl), one bogus (floating in the owner's zone). */
export const TZID_NO_VTIMEZONE = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'BEGIN:VEVENT',
  'UID:NOVTZ-1',
  'DTSTAMP:20261001T080000Z',
  'SUMMARY:New York call',
  'DTSTART;TZID=America/New_York:20261110T090000',
  'DTEND;TZID=America/New_York:20261110T100000',
  'END:VEVENT',
  'BEGIN:VEVENT',
  'UID:NOVTZ-2',
  'DTSTAMP:20261001T080000Z',
  'SUMMARY:Bogus zone',
  'DTSTART;TZID=Bogus/Nowhere:20261110T090000',
  'DTEND;TZID=Bogus/Nowhere:20261110T100000',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** Floating and UTC times. */
export const FLOATING_AND_UTC = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'BEGIN:VEVENT',
  'UID:FLOAT-1',
  'DTSTAMP:20261001T080000Z',
  'SUMMARY:Floating',
  'DTSTART:20261112T080000',
  'DTEND:20261112T090000',
  'END:VEVENT',
  'BEGIN:VEVENT',
  'UID:UTC-1',
  'DTSTAMP:20261001T080000Z',
  'SUMMARY:UTC',
  'DTSTART:20261112T080000Z',
  'DURATION:PT45M',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** A daily rule started ten years ago (2016-11-01 07:30 UTC), still running. */
export const DAILY_TEN_YEARS = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'BEGIN:VEVENT',
  'UID:DAILY-10Y',
  'DTSTAMP:20161001T080000Z',
  'SUMMARY:Standup',
  'DTSTART:20161101T073000Z',
  'DTEND:20161101T074500Z',
  'RRULE:FREQ=DAILY',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** An Apple invitation from an allowlisted organizer (friend@example.org) to the owner, with X-APPLE props. */
export const APPLE_INVITATION = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'PRODID:-//Apple Inc.//iPhone OS 18.0//EN',
  'CALSCALE:GREGORIAN',
  ...BERLIN_VTIMEZONE,
  'BEGIN:VEVENT',
  'UID:INVITE-1',
  'DTSTAMP:20261101T080000Z',
  'CREATED:20261101T080000Z',
  'SEQUENCE:0',
  'SUMMARY:Dinner',
  'DTSTART;TZID=Europe/Berlin:20261118T190000',
  'DTEND;TZID=Europe/Berlin:20261118T210000',
  'ORGANIZER;CN=Friend;EMAIL=friend@example.org:mailto:friend@example.org',
  'ATTENDEE;CN=Friend;CUTYPE=INDIVIDUAL;PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:friend@example.org',
  'ATTENDEE;CN=Owner;CUTYPE=INDIVIDUAL;PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:owner@me.com',
  'X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC',
  'X-APPLE-STRUCTURED-LOCATION;VALUE=URI;X-TITLE=Bistro:geo:52.52,13.40',
  'X-WR-ALARMUID:1234',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** An invitation from a NON-allowlisted organizer. */
export const FOREIGN_INVITATION = APPLE_INVITATION
  .replace(/UID:INVITE-1/, 'UID:INVITE-2')
  .replace(/friend@example\.org/g, 'stranger@evil.example');

/**
 * A recurring event whose master has only allowlisted participants, but whose override adds a non-allowlisted
 * attendee (rule 3 must inspect every VEVENT).
 */
export const OVERRIDE_EXTRA_ATTENDEE = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'BEGIN:VEVENT',
  'UID:OVR-EXTRA-1',
  'DTSTAMP:20261101T080000Z',
  'SUMMARY:Weekly 1:1',
  'DTSTART:20261102T100000Z',
  'DTEND:20261102T103000Z',
  'RRULE:FREQ=WEEKLY;COUNT=10',
  'ORGANIZER:mailto:owner@icloud.com',
  'ATTENDEE;PARTSTAT=ACCEPTED:mailto:friend@example.org',
  'END:VEVENT',
  'BEGIN:VEVENT',
  'UID:OVR-EXTRA-1',
  'DTSTAMP:20261101T080000Z',
  'RECURRENCE-ID:20261109T100000Z',
  'SUMMARY:Weekly 1:1 (with guest)',
  'DTSTART:20261109T100000Z',
  'DTEND:20261109T103000Z',
  'ORGANIZER:mailto:owner@icloud.com',
  'ATTENDEE;PARTSTAT=ACCEPTED:mailto:friend@example.org',
  'ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:evil@x.com',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** A plain event that already has a non-allowlisted attendee. */
export const FOREIGN_ATTENDEE = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'BEGIN:VEVENT',
  'UID:FOREIGN-ATT-1',
  'DTSTAMP:20261101T080000Z',
  'SUMMARY:Meeting with a stranger',
  'DTSTART:20261115T100000Z',
  'DTEND:20261115T110000Z',
  'ORGANIZER:mailto:owner@icloud.com',
  'ATTENDEE:mailto:stranger@evil.example',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** A plain event without participants, with an EMAIL alarm (which every write must strip). */
export const PLAIN_WITH_EMAIL_ALARM = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'PRODID:-//Apple Inc.//macOS 15.0//EN',
  'BEGIN:VEVENT',
  'UID:PLAIN-1',
  'DTSTAMP:20261101T080000Z',
  'SEQUENCE:4',
  'SUMMARY:Dentist',
  'DTSTART:20261116T090000Z',
  'DTEND:20261116T100000Z',
  'X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC',
  'X-WR-CUSTOM:keep me',
  'BEGIN:VALARM',
  'ACTION:EMAIL',
  'TRIGGER:-PT1H',
  'SUMMARY:x',
  'DESCRIPTION:x',
  'ATTENDEE:mailto:stranger@evil.example',
  'END:VALARM',
  'BEGIN:VALARM',
  'ACTION:DISPLAY',
  'TRIGGER:-PT10M',
  'DESCRIPTION:Reminder',
  'END:VALARM',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** A plain event without participants or alarms. */
export const PLAIN = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'BEGIN:VEVENT',
  'UID:PLAIN-2',
  'DTSTAMP:20261101T080000Z',
  'SUMMARY:Gym',
  'DTSTART:20261117T170000Z',
  'DTEND:20261117T180000Z',
  'END:VEVENT',
  'END:VCALENDAR',
]);

/** A VTIMEZONE whose observance recurs SECONDLY (would make ical.js loop for a very long time); must be ignored. */
export const HOSTILE_VTIMEZONE = crlf([
  'BEGIN:VCALENDAR',
  'VERSION:2.0',
  'BEGIN:VTIMEZONE',
  'TZID:Europe/Berlin',
  'BEGIN:STANDARD',
  'DTSTART:19700101T000000',
  'RRULE:FREQ=SECONDLY',
  'TZOFFSETFROM:+0500',
  'TZOFFSETTO:+0500',
  'END:STANDARD',
  'END:VTIMEZONE',
  'BEGIN:VEVENT',
  'UID:HOSTILE-VTZ',
  'DTSTAMP:20261101T080000Z',
  'SUMMARY:Hostile zone',
  'DTSTART;TZID=Europe/Berlin:20261110T090000',
  'DTEND;TZID=Europe/Berlin:20261110T100000',
  'END:VEVENT',
  'END:VCALENDAR',
]);
