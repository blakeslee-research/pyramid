// The calendar presenter (src/categories/calendar/present/icloud.ts) key for key against what the old service returned
// (src/calendar/service.ts at commit e06082c, kept as test/oracle/calendar-service-head.ts):
//  1. presentCalendars against the frozen toCalendarInfos (test/oracle/calendar-caldav-head.ts, trusted sharing properties,
//     the only path the old service ran) over a corpus and over generated lists: the same infos, in the same order, with
//     the same keys in the same order, the same default, and the same error for a path too long for an id;
//  2. presentInstance and presentDetail against the mapping the old service called (toInstance and toDetail of
//     src/protocols/ical/ical-map.ts, a module shared with the frozen service and pinned at the base by
//     test/unit/oracle/calendar-heads.test.ts) over every occurrence of every event of the repository's calendar fixtures,
//     in the old listing's and the old getEvent's zone windows, and over the oddities the owner saw: `status` null where the
//     event carries none, `url` the empty string for an empty URL property and null for none;
//  3. the frozen service itself: its listCalendars and getEvent results over a scripted world equal the presenter's over
//     the same entries and occurrences.
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../oracle/dav-discovery-head', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../oracle/dav-discovery-head')>();
  return { ...real, discoverHome: vi.fn(real.discoverHome), withHome: vi.fn(real.withHome) };
});

import * as discovery from '../../../oracle/dav-discovery-head';
import type { DavHome } from '../../../oracle/dav-discovery-head';
import { createCalendarService } from '../../../oracle/calendar-service-head';
import { CALENDAR_PROPFIND_BODY, toCalendarEntry, toCalendarInfos, type CalendarEntry } from '../../../oracle/calendar-caldav-head';
import { DavClient } from '../../../oracle/dav-client-head';
import type { CalendarEntryDto } from '../../../../src/categories/calendar/dto';
import { presentCalendars, presentDetail, presentInstance } from '../../../../src/categories/calendar/present/icloud';
import { parseConfig } from '../../../../src/core/config';
import type { AppDeps, ServiceContext } from '../../../../src/core/context';
import type { Egress } from '../../../../src/core/egress';
import { BridgeError } from '../../../../src/core/errors';
import { encodePathId } from '../../../../src/core/ids';
import type { Logger } from '../../../../src/core/log';
import type { BridgeStateApi } from '../../../../src/core/state';
import { parseMultistatus } from '../../../../src/protocols/dav/multistatus';
import { NS } from '../../../../src/protocols/dav/xml';
import { toDetail, toInstance, type InstanceMeta } from '../../../../src/protocols/ical/ical-map';
import {
  expandInWindow, findInstance, masterOccurrence, newExpansionBudget, newZoneBudget, parseIcs, withZones, type Occurrence,
} from '../../../../src/protocols/ical/recurrence';
import {
  ALL_DAY_MULTI, ALL_DAY_NO_END, APPLE_INVITATION, DAILY_TEN_YEARS, FLOATING_AND_UTC, FOREIGN_ATTENDEE, FOREIGN_INVITATION,
  HOSTILE_VTIMEZONE, OVERRIDE_EXTRA_ATTENDEE, PLAIN, PLAIN_WITH_EMAIL_ALARM, TZID_NO_VTIMEZONE, WEEKLY_DST,
} from '../../../fixtures/ical/events';
import { testEnv } from '../../../fakes/test-deps';

const dtoOf = (e: CalendarEntry): CalendarEntryDto => ({ local: e.path, name: e.name, color: e.color, order: e.order, readOnly: e.readOnly, sharedByProps: e.sharedByProps });
const entry = (path: string, o: Partial<CalendarEntry> = {}): CalendarEntry => ({
  path, name: o.name ?? path.split('/').at(-2) ?? '', color: o.color ?? null, order: o.order ?? null, readOnly: o.readOnly ?? false,
  sharedByProps: o.sharedByProps ?? false,
});
const shared = (ids: readonly string[]): { calendarWriteShared: ReadonlySet<string> } => ({ calendarWriteShared: new Set(ids) });

/** Both sides on the same input: equal values, equal JSON (key order), or the same error. */
function same(entries: readonly CalendarEntry[], cfg: { calendarWriteShared: ReadonlySet<string> }): void {
  let old: unknown;
  let neu: unknown;
  try {
    old = { value: toCalendarInfos([...entries], cfg) };
  } catch (e) {
    old = { error: e instanceof BridgeError ? { code: e.code, detail: { ...e.detail } } : String(e) };
  }
  try {
    neu = { value: presentCalendars(entries.map(dtoOf), cfg) };
  } catch (e) {
    neu = { error: e instanceof BridgeError ? { code: e.code, detail: { ...e.detail } } : String(e) };
  }
  expect(JSON.stringify(neu)).toBe(JSON.stringify(old));
  expect(neu).toStrictEqual(old);
}

// =====================================================================================================================

describe('presentCalendars: the old toCalendarInfos (trusted sharing properties), key for key', () => {
  const H = '/123/calendars/';
  const CORPUS: readonly (readonly [string, readonly CalendarEntry[], readonly string[]])[] = [
    ['an empty home', [], []],
    ['a typical home: the default is the first writable unshared calendar by order', [
      entry(`${H}work/`, { name: 'Work', order: 2, color: '#FF2968' }), entry(`${H}home/`, { name: 'Home', order: 1, color: '#1BADF8' }),
      entry(`${H}family/`, { name: 'Family', order: 3, sharedByProps: true }), entry(`${H}ro/`, { name: 'Holidays', readOnly: true }),
      entry(`${H}sub/`, { name: 'Subscribed', readOnly: true, sharedByProps: true }),
    ], []],
    ['ties: the same order and name are ordered by path; no order sorts last', [
      entry(`${H}b/`, { name: 'Same', order: 5 }), entry(`${H}a/`, { name: 'Same', order: 5 }), entry(`${H}n/`, { name: 'Same' }),
      entry(`${H}m/`, { name: 'Alpha' }), entry(`${H}neg/`, { name: 'Neg', order: -999_999_999 }), entry(`${H}zero/`, { name: 'Zero', order: 0 }),
    ], []],
    ['names compared by code units (uppercase before lowercase, accents last)', [
      entry(`${H}x/`, { name: 'beta' }), entry(`${H}y/`, { name: 'Beta' }), entry(`${H}z/`, { name: String.fromCodePoint(0xc9, 0x74, 0xe9) }), entry(`${H}w/`, { name: '' }),
    ], []],
    ['a shared calendar listed as writable is writable, never the default', [
      entry(`${H}family/`, { name: 'Family', order: 1, sharedByProps: true }), entry(`${H}home/`, { name: 'Home', order: 2 }),
    ], [encodePathId('k1', `${H}family/`)]],
    ['a read-only calendar listed as writable stays read-only', [entry(`${H}ro/`, { readOnly: true, sharedByProps: true })], [encodePathId('k1', `${H}ro/`)]],
    ['no writable unshared calendar: no default', [entry(`${H}a/`, { sharedByProps: true }), entry(`${H}b/`, { readOnly: true })], []],
    ['a calendar path too long for an id: the bare internal error', [entry(`${H}home/`), entry(`${H}${'c'.repeat(1_100)}/`)], []],
    ['an escape in a path is kept as it is in the id', [entry(`${H}a%40b/`, { name: 'At' })], []],
  ];
  it.each(CORPUS)('%s', (_name, entries, writableShared) => {
    same(entries, shared(writableShared));
  });

  it('over generated homes (seeded): the same infos, order, keys and default', () => {
    let seed = 0x5eed;
    const next = (): number => { seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648; return seed / 2_147_483_648; };
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(next() * xs.length)]!;
    for (let n = 0; n < 300; n++) {
      const entries: CalendarEntry[] = [];
      const count = Math.floor(next() * 8);
      for (let i = 0; i < count; i++) {
        entries.push(entry(`${H}${pick(['a', 'b', 'c', 'home', 'work', 'x%41'])}${i % 3}/`, {
          name: pick(['Home', 'Work', 'home', '', 'Same', 'Same']), order: pick([null, null, 0, 1, 2, -1, 999_999_999]),
          color: pick([null, '#FFFFFF', '#00000080']), readOnly: next() < 0.3, sharedByProps: next() < 0.3,
        }));
      }
      const ids = entries.map((e) => encodePathId('k1', e.path));
      same(entries, shared(ids.filter(() => next() < 0.2)));
    }
  });
});

// =====================================================================================================================

const crlf = (lines: readonly string[]): string => `${lines.join('\r\n')}\r\n`;
/** A missing status, an empty or absent URL, and the other fields the detail reads, as Apple and other clients write them. */
const ODDITIES = crlf([
  'BEGIN:VCALENDAR', 'VERSION:2.0',
  'BEGIN:VEVENT', 'UID:ODD-1', 'DTSTAMP:20261101T080000Z', 'SUMMARY:No status, empty URL', 'DTSTART:20261118T100000Z', 'DTEND:20261118T110000Z', 'URL:', 'END:VEVENT',
  'BEGIN:VEVENT', 'UID:ODD-2', 'DTSTAMP:20261101T080000Z', 'SUMMARY:Confirmed, no URL', 'STATUS:CONFIRMED', 'DTSTART:20261119T100000Z', 'DTEND:20261119T110000Z', 'END:VEVENT',
  'BEGIN:VEVENT', 'UID:ODD-3', 'DTSTAMP:20261101T080000Z', 'SUMMARY:Odd status, long URL', 'STATUS:X-MAYBE', `URL:https://example.org/${'u'.repeat(2_100)}`,
  'DTSTART:20261120T100000Z', 'DTEND:20261120T110000Z', 'TRANSP:TRANSPARENT', 'DESCRIPTION:Line one\\nLine two', 'LOCATION:Somewhere',
  'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER;RELATED=END:-PT5M', 'END:VALARM', 'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT30M', 'END:VALARM', 'END:VEVENT',
  'BEGIN:VEVENT', 'UID:ODD-4', 'DTSTAMP:20261101T080000Z', 'SUMMARY:Tentative and cancelled override', 'STATUS:tentative', 'DTSTART:20261102T080000Z',
  'DTEND:20261102T083000Z', 'RRULE:FREQ=WEEKLY;COUNT=6', 'EXDATE:20261116T080000Z', 'ORGANIZER;CN=Owner:mailto:owner@icloud.com',
  'ATTENDEE;CN=Friend;PARTSTAT=TENTATIVE;ROLE=OPT-PARTICIPANT:mailto:friend@example.org', 'ATTENDEE;PARTSTAT=bogus:mailto:not an address', 'END:VEVENT',
  'BEGIN:VEVENT', 'UID:ODD-4', 'DTSTAMP:20261101T080000Z', 'RECURRENCE-ID:20261109T080000Z', 'SUMMARY:Cancelled', 'STATUS:CANCELLED', 'DTSTART:20261109T080000Z',
  'DTEND:20261109T083000Z', 'END:VEVENT',
  'BEGIN:VEVENT', 'UID:ODD-5', 'DTSTAMP:20261101T080000Z', 'SUMMARY:Unexpandable series', 'DTSTART:20261103T090000Z', 'DTEND:20261103T093000Z',
  'RRULE:FREQ=DAILY', 'RRULE:FREQ=WEEKLY', 'END:VEVENT',
  'END:VCALENDAR',
]);
const FIXTURES: readonly (readonly [string, string])[] = [
  ['WEEKLY_DST', WEEKLY_DST], ['ALL_DAY_MULTI', ALL_DAY_MULTI], ['ALL_DAY_NO_END', ALL_DAY_NO_END], ['TZID_NO_VTIMEZONE', TZID_NO_VTIMEZONE],
  ['FLOATING_AND_UTC', FLOATING_AND_UTC], ['DAILY_TEN_YEARS', DAILY_TEN_YEARS], ['APPLE_INVITATION', APPLE_INVITATION],
  ['FOREIGN_INVITATION', FOREIGN_INVITATION], ['OVERRIDE_EXTRA_ATTENDEE', OVERRIDE_EXTRA_ATTENDEE], ['FOREIGN_ATTENDEE', FOREIGN_ATTENDEE],
  ['PLAIN_WITH_EMAIL_ALARM', PLAIN_WITH_EMAIL_ALARM], ['PLAIN', PLAIN], ['HOSTILE_VTIMEZONE', HOSTILE_VTIMEZONE], ['ODDITIES', ODDITIES],
];
const ZONES = ['Europe/Berlin', 'UTC', 'America/Los_Angeles'] as const;
const WIN = { start: Date.UTC(2026, 9, 1), end: Date.UTC(2026, 11, 31) };

function metaFor(tz: string, writable: boolean, etag: string | null): InstanceMeta {
  const cfg = parseConfig(testEnv({ OWNER_TIMEZONE: tz }));
  return { eventId: encodePathId('e1', '/123/calendars/home/x.ics'), calendarId: encodePathId('k1', '/123/calendars/home/'), etag, writable, cfg };
}

/** The listing's occurrences of one resource, in the old listing's zone window (one budget per resource here). */
function occurrencesOf(ics: string, tz: string): Occurrence[] {
  const root = parseIcs(ics);
  const window = { fromYear: new Date(WIN.start).getUTCFullYear(), toYear: new Date(WIN.end).getUTCFullYear() };
  return withZones(root, window, () => expandInWindow(root, WIN.start, WIN.end, { ownerTz: tz, budget: newExpansionBudget() }), { zoneBudget: newZoneBudget() });
}

describe('presentInstance and presentDetail: the mapping the old service called, key for key, over every fixture event', () => {
  it.each(FIXTURES)('%s', (_name, ics) => {
    let compared = 0;
    for (const tz of ZONES) {
      for (const [writable, etag] of [[true, '"e1"'], [false, null]] as const) {
        const m = metaFor(tz, writable, etag);
        const root = parseIcs(ics);
        const window = { fromYear: 2025, toYear: 2027 };
        let looked = 0;
        withZones(root, window, () => {
          for (const occ of expandInWindow(root, WIN.start, WIN.end, { ownerTz: tz, budget: newExpansionBudget() })) {
            const neu = presentInstance(occ, m);
            const old = toInstance(occ, m);
            expect(JSON.stringify(neu)).toBe(JSON.stringify(old));
            expect(neu).toStrictEqual(old);
            const nd = presentDetail(occ, m);
            const od = toDetail(occ, m);
            expect(JSON.stringify(nd)).toBe(JSON.stringify(od));
            expect(nd).toStrictEqual(od);
            // An instance looked up by its recurrence id (as getEvent finds it), for the first few of each listing.
            if (occ.recurrenceId !== null && looked < 3) {
              looked++;
              const again = findInstance(root, occ.recurrenceId, tz);
              if (again !== null) expect(JSON.stringify(presentDetail(again, m))).toBe(JSON.stringify(toDetail(again, m)));
            }
            compared++;
          }
          const master = masterOccurrence(root, tz);
          expect(JSON.stringify(presentDetail(master, m))).toBe(JSON.stringify(toDetail(master, m)));
          compared++;
        });
      }
    }
    expect(compared).toBeGreaterThan(0);
  });

  it('the oddities are kept: status null without STATUS or with another value, url null for an empty URL (D-FIX-URL, was \'\') and for none, truncation', () => {
    const occ = occurrencesOf(ODDITIES, 'UTC');
    const m = metaFor('UTC', true, '"o"');
    const by = (summary: string) => {
      const o = occ.find((x) => toInstance(x, m).summary.text === summary);
      expect(o, summary).toBeDefined();
      return presentDetail(o!, m);
    };
    // D6b D-FIX-URL: an empty URL property is now null (was the empty string).
    expect(by('No status, empty URL')).toMatchObject({ status: null, url: null });
    expect(by('Confirmed, no URL')).toMatchObject({ status: 'confirmed', url: null });
    const odd = by('Odd status, long URL');
    expect(odd.status).toBeNull();
    expect(odd.url).toHaveLength(2_048);
    expect(odd).toMatchObject({ transparency: 'transparent', alarmsMinutesBefore: [30] });
    const tentative = occ.filter((x) => toInstance(x, m).summary.text === 'Tentative and cancelled override');
    expect(tentative.map((x) => presentInstance(x, m).status)).toEqual(tentative.map(() => 'tentative'));
    // The cancelled override and the excluded date are not listed; the unexpandable series is flagged.
    expect(occ.some((x) => toInstance(x, m).summary.text === 'Cancelled')).toBe(false);
    expect(occ.filter((x) => presentInstance(x, m).recurrenceUnexpanded === true).map((x) => presentInstance(x, m).summary.text)).toEqual(['Unexpandable series']);
    // The keys of an instance and of a detail, in the old order.
    expect(Object.keys(presentInstance(occ[0]!, m))).toEqual(Object.keys(toInstance(occ[0]!, m)));
    expect(Object.keys(presentDetail(occ[0]!, m))).toEqual([
      'eventId', 'calendarId', 'etag', 'recurrenceId', 'isRecurring', 'allDay', 'start', 'end', 'summary', 'location', 'status', 'organizer',
      'attendees', 'myPartStat', 'readOnly', 'description', 'rrule', 'exdates', 'alarmsMinutesBefore', 'transparency', 'url',
    ]);
  });
});

// =====================================================================================================================
// The frozen service's own results

const ORIGIN = 'https://p01-caldav.icloud.com';
const HOME: DavHome = Object.freeze({ origin: ORIGIN, principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null });
const T0 = Date.UTC(2026, 10, 16, 9, 30, 0);
const NO_LOG: Logger = { info: () => undefined, warn: () => undefined, error: () => undefined };
const MS_OPEN = `<d:multistatus xmlns:d="${NS.DAV}" xmlns:c="${NS.CALDAV}" xmlns:cs="${NS.CS}" xmlns:ic="${NS.ICAL}">`;
function calXml(href: string, name: string, extra = ''): string {
  return `<d:response><d:href>${href}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar/>${extra}</d:resourcetype>`
    + `<d:current-user-privilege-set><d:privilege><d:write/></d:privilege></d:current-user-privilege-set><d:displayname>${name}</d:displayname>`
    + '</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>';
}
const LISTING = `${MS_OPEN}${calXml('/123/calendars/work/', 'Work')}${calXml('/123/calendars/home/', 'Home')}${calXml('/123/calendars/fam/', 'Family', '<cs:shared-owner/>')}</d:multistatus>`;

/** The frozen service over a world of one listing and one event per path (GET answers), discovery answered by HOME. */
async function frozen<T>(gets: Readonly<Record<string, string>>, tz: string, call: (svc: ReturnType<typeof createCalendarService>) => Promise<T>): Promise<T> {
  const env = testEnv({ OWNER_TIMEZONE: tz });
  const cfg = parseConfig(env);
  const state = new Proxy({}, { get: (_t, p) => { if (p === 'then') return undefined; throw new Error(`state ${String(p)}`); } }) as BridgeStateApi;
  const egress = new Proxy({}, { get: (_t, p) => { if (p === 'then') return undefined; throw new Error(`egress ${String(p)}`); } }) as Egress;
  const deps: AppDeps = { env, cfg, log: NO_LOG, state, egress, now: () => T0 };
  const sctx: ServiceContext = { correlationId: 'cid-present', deadlineAt: Date.now() + 60_000, signal: new AbortController().signal, log: NO_LOG };
  vi.mocked(discovery.discoverHome).mockImplementation(async () => ({ ...HOME }));
  vi.mocked(discovery.withHome).mockImplementation((async (_c: unknown, _s: unknown, _st: unknown, fn: (h: DavHome) => Promise<unknown>) => fn({ ...HOME })) as typeof discovery.withHome);
  const spies = [
    vi.spyOn(DavClient.prototype, 'propfind').mockImplementation(async (url: string, depth: 0 | 1, body: string) => {
      if (body !== CALENDAR_PROPFIND_BODY) throw new Error('unexpected PROPFIND');
      if (depth === 1) return parseMultistatus(LISTING, NO_LOG);
      return parseMultistatus(`${MS_OPEN}${calXml(url.slice(ORIGIN.length), 'Home')}</d:multistatus>`, NO_LOG);
    }),
    vi.spyOn(DavClient.prototype, 'get').mockImplementation(async (url: string) => ({ body: gets[url.slice(ORIGIN.length)]!, etag: '"g1"' })),
  ];
  try {
    return await call(createCalendarService(deps, sctx));
  } finally {
    for (const s of spies) s.mockRestore();
    vi.mocked(discovery.discoverHome).mockReset();
    vi.mocked(discovery.withHome).mockReset();
  }
}

describe('the frozen service\'s results are the presenter\'s', () => {
  it('listCalendars: the infos of the listing', async () => {
    const old = await frozen({}, 'UTC', (svc) => svc.listCalendars());
    const entries = parseMultistatus(LISTING, NO_LOG).map((r) => toCalendarEntry(HOME, r)).filter((e): e is CalendarEntry => e !== null);
    const neu = presentCalendars(entries.map(dtoOf), parseConfig(testEnv()));
    expect(JSON.stringify(neu)).toBe(JSON.stringify(old));
    expect(neu).toStrictEqual(old);
  });

  it.each(FIXTURES)('getEvent of %s (the master, and each listed occurrence) in two zones', async (_name, ics) => {
    const path = '/123/calendars/home/x.ics';
    for (const tz of ['Europe/Berlin', 'UTC'] as const) {
      const cfg = parseConfig(testEnv({ OWNER_TIMEZONE: tz }));
      const m: InstanceMeta = { eventId: encodePathId('e1', path), calendarId: encodePathId('k1', '/123/calendars/home/'), etag: '"g1"', writable: true, cfg };
      const y = new Date(T0).getUTCFullYear();
      const master = await frozen({ [path]: ics }, tz, (svc) => svc.getEvent(encodePathId('e1', path)));
      const root = parseIcs(ics);
      const neu = withZones(root, { fromYear: y - 1, toYear: y + 1 }, () => presentDetail(masterOccurrence(root, tz), m));
      expect(JSON.stringify(neu)).toBe(JSON.stringify(master));
      for (const occ of occurrencesOf(ics, tz).filter((o) => o.recurrenceId !== null).slice(0, 3)) {
        const rid = occ.recurrenceId!;
        const old = await frozen({ [path]: ics }, tz, (svc) => svc.getEvent(encodePathId('e1', path), rid));
        const ridYear = Number(rid.slice(0, 4)) || y;
        const again = parseIcs(ics);
        const fresh = withZones(again, { fromYear: Math.min(y, ridYear) - 1, toYear: Math.max(y, ridYear) + 1 }, () => {
          const found = findInstance(again, rid, tz);
          expect(found).not.toBeNull();
          return presentDetail(found!, m);
        });
        expect(JSON.stringify(fresh)).toBe(JSON.stringify(old));
      }
    }
  });
});
