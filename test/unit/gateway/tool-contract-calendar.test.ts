// The calendar rows (10 to 16) of the caller-visible contract of D6b (plan §2): arguments, result keys and their order, errors.
// Driven through the real handler over the fake CalendarService (test/unit/mcp/helpers.ts harness), so what is pinned is what a
// client sees; the fake service is asked with TODAY's first-format ids, which the tool layer translates at the boundary.
// Also here, because they are D6b's small fixes of the calendar side and the DAV layer, each with its own trigger:
//   D-FIX-ALARM  stripEmailAlarms removed the alarm after each EMAIL alarm it removed only half the time (live child array);
//   D-FIX-HOME   a cached DAV home refused by the core's route checker is dropped and discovered once.
// (D-FIX-URL, an empty URL property is null, is pinned by test/unit/categories/calendar/present.test.ts.)
import ICAL from 'ical.js';
import { afterEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { CalendarWriteResult } from '../../../src/core/services';
import { encodeGlobalId } from '../../../src/gateway/ids';
import { stripEmailAlarms } from '../../../src/protocols/ical/ical-map';
import { DAV_HOME_TTL_SEC, homeCacheValue, isIcloudDavOrigin, withHomeVia, type DavHome, type DavPort, type DavPreset } from '../../../src/protocols/dav/connector-io';
import { FAKE_IDS, fakeEventDetail, fakeEventInstance } from '../../fakes/fake-services';
import { callTool, enveloped, errorOf, harness, listTools, resetSeam } from '../mcp/helpers';

afterEach(resetSeam);

const CAL = encodeGlobalId('calendar', 'icloud', FAKE_IDS.calendar);
const EVT = encodeGlobalId('event', 'icloud', FAKE_IDS.event);
const ACCT = { account: 'icloud' } as const;
const range = { start: { date: '2026-11-01' }, end: { date: '2026-11-30' } };
const written = (gate: CalendarWriteResult['gate']): CalendarWriteResult => ({ eventId: FAKE_IDS.event, etag: '"e9"', recurrenceId: null, gate, backupId: 4 });
const FANOUT_KEYS = ['items', 'sources', 'partial', 'nextCursor'];

describe('row 10: calendar_list_calendars', () => {
  it('arguments: {} , accounts, tags; a read tool refuses `account` (Δ4)', async () => {
    const h = harness();
    enveloped(await callTool(h, 'calendar_list_calendars', {}));
    enveloped(await callTool(h, 'calendar_list_calendars', { accounts: ['icloud'] }));
    expect(errorOf(await callTool(h, 'calendar_list_calendars', { account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
    expect(errorOf(await callTool(h, 'calendar_list_calendars', { accounts: ['nobody'] }))).toMatchObject({ code: 'invalid_input', field: 'accounts', reason: 'unknown_account' });
    expect(errorOf(await callTool(h, 'calendar_list_calendars', { accounts: [] }))).toMatchObject({ code: 'invalid_input', field: 'accounts' });
    expect(errorOf(await callTool(h, 'calendar_list_calendars', { tags: ['Not A Tag'] }))).toMatchObject({ code: 'invalid_input', field: 'tags.0' });
    expect(errorOf(await callTool(h, 'calendar_list_calendars', { cursor: 'p2.AAAAAAAAAAAAAAAAAAAAAA' }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
  });

  it('result: FanoutResult; each calendar has id (k2), then account and tags, then today\'s keys; nextCursor is always null', async () => {
    const h = harness();
    const { result } = enveloped(await callTool(h, 'calendar_list_calendars', {}));
    expect(Object.keys(result)).toEqual(FANOUT_KEYS);
    expect(Object.keys(result.items[0])).toEqual(['id', 'account', 'tags', 'name', 'color', 'readOnly', 'shared', 'writable', 'isDefault']);
    expect(result.items[0].id).toBe(CAL);
    expect(result.items[0].tags).toBeInstanceOf(Array);
    expect(Object.keys(result.sources[0])).toEqual(expect.arrayContaining(['account', 'label', 'tags', 'status', 'returned', 'more']));
    expect(result.sources[0]).toMatchObject({ account: 'icloud', label: 'iCloud', status: 'ok', returned: 2, more: false });
    expect(result.nextCursor).toBeNull();
  });

  it('errors: the only source failing returns its error unchanged', async () => {
    const h = harness();
    h.fake.calendar.impl.listCalendars = async () => { throw new BridgeError('upstream_unavailable', { reason: 'deadline' }); };
    expect(errorOf(await callTool(h, 'calendar_list_calendars', {}))).toMatchObject({ code: 'upstream_unavailable', reason: 'deadline', retryable: true });
  });
});

describe('row 11: calendar_list_events', () => {
  it('arguments: accounts, tags, p2 cursor, k2 calendarIds that limit the targets; a legacy id or cursor is stale_id', async () => {
    const h = harness();
    enveloped(await callTool(h, 'calendar_list_events', { ...range, accounts: ['icloud'], calendarIds: [CAL], limit: 10 }));
    expect(h.fake.callsTo('calendar', 'listEvents')[0]!.args).toEqual([{ ...range, calendarIds: [FAKE_IDS.calendar], limit: 10 }]);
    expect(errorOf(await callTool(h, 'calendar_list_events', { ...range, calendarIds: [encodeGlobalId('calendar', 'nobody', FAKE_IDS.calendar)] })))
      .toMatchObject({ code: 'invalid_input', reason: 'unknown_account' });
    expect(errorOf(await callTool(h, 'calendar_list_events', { ...range, calendarIds: [FAKE_IDS.calendar] }))).toMatchObject({ code: 'stale_id', reason: 'legacy_format' });
    expect(errorOf(await callTool(h, 'calendar_list_events', { ...range, cursor: 'p1.AAAA' }))).toMatchObject({ code: 'stale_id', reason: 'legacy_format', field: 'cursor' });
    expect(errorOf(await callTool(h, 'calendar_list_events', { ...range, cursor: 'p2.AAAAAAAAAAAAAAAAAAAAAA' }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    expect(errorOf(await callTool(h, 'calendar_list_events', { ...range, account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
  });

  it('the 93-day window is checked once per call', async () => {
    const h = harness();
    h.fake.calendar.impl.listEvents = async () => { throw new BridgeError('invalid_input', { field: 'end' }); };
    expect(errorOf(await callTool(h, 'calendar_list_events', { start: { date: '2026-01-01' }, end: { date: '2026-12-31' } }))).toMatchObject({ code: 'invalid_input', field: 'end' });
  });

  it('result: items start with account and tags (an event has no `id`), then eventId, calendarId; no skipped and no note when nothing was skipped', async () => {
    const h = harness();
    const { result } = enveloped(await callTool(h, 'calendar_list_events', range));
    expect(Object.keys(result)).toEqual(FANOUT_KEYS);
    expect(Object.keys(result.items[0]).slice(0, 4)).toEqual(['account', 'tags', 'eventId', 'calendarId']);
    expect(result.items[0]).toMatchObject({ eventId: EVT, calendarId: CAL, account: 'icloud' });
  });

  it('result: skipped is the sum over the sources and note follows it, appended in that order', async () => {
    const h = harness();
    h.fake.calendar.impl.listEvents = async () => ({ items: [fakeEventInstance({ isRecurring: true, recurrenceUnexpanded: true })], nextCursor: null, skipped: 3 });
    const { result } = enveloped(await callTool(h, 'calendar_list_events', range));
    expect(Object.keys(result)).toEqual([...FANOUT_KEYS, 'skipped', 'note']);
    expect(result.skipped).toBe(3);
    expect(result.note).toMatch(/^3 recurring event\(s\) could not be expanded safely/);
  });

  it('paging: a page with more gives a p2 handle; the next page is asked from the account\'s own cursor', async () => {
    const h = harness();
    h.fake.calendar.impl.listEvents = async (q) => ({ items: [fakeEventInstance()], nextCursor: q.cursor === undefined ? 'p1.next-position' : null });
    const first = enveloped(await callTool(h, 'calendar_list_events', { ...range, limit: 1 })).result;
    expect(first.nextCursor).toMatch(/^p2\.[A-Za-z0-9_-]{22}$/);
    expect(first.sources[0].more).toBe(true);
    const second = enveloped(await callTool(h, 'calendar_list_events', { ...range, limit: 1, cursor: first.nextCursor })).result;
    expect(h.fake.callsTo('calendar', 'listEvents')[1]!.args[0]).toMatchObject({ cursor: 'p1.next-position', limit: 1 });
    expect(second.nextCursor).toBeNull();
    // The handle belongs to the arguments it was made for.
    expect(errorOf(await callTool(h, 'calendar_list_events', { ...range, text: 'other', limit: 1, cursor: first.nextCursor }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
  });
});

describe('row 12: calendar_get_event', () => {
  it('arguments: eventId is e2; a legacy id is stale_id before anything else is checked', async () => {
    const h = harness();
    enveloped(await callTool(h, 'calendar_get_event', { eventId: EVT }));
    expect(h.fake.callsTo('calendar', 'getEvent')[0]!.args).toEqual([FAKE_IDS.event]);
    expect(errorOf(await callTool(h, 'calendar_get_event', { eventId: FAKE_IDS.event, bogus: 1 }))).toMatchObject({ code: 'stale_id', reason: 'legacy_format', field: 'eventId' });
    expect(errorOf(await callTool(h, 'calendar_get_event', { eventId: EVT, account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
    expect(errorOf(await callTool(h, 'calendar_get_event', { eventId: EVT, accounts: ['icloud'] }))).toMatchObject({ code: 'invalid_input', field: 'accounts' });
  });

  it('result: account and tags first (no `id`), then eventId and calendarId in v2; status stays null when absent', async () => {
    const h = harness();
    h.fake.calendar.impl.getEvent = async (id) => fakeEventDetail({ eventId: id, status: null, url: null });
    const { result } = enveloped(await callTool(h, 'calendar_get_event', { eventId: EVT }));
    expect(Object.keys(result).slice(0, 4)).toEqual(['account', 'tags', 'eventId', 'calendarId']);
    expect(result).toMatchObject({ account: 'icloud', eventId: EVT, calendarId: CAL, status: null, url: null });
  });

  it('errors: not_found passes unchanged', async () => {
    const h = harness();
    h.fake.calendar.impl.getEvent = async () => { throw new BridgeError('not_found'); };
    expect(errorOf(await callTool(h, 'calendar_get_event', { eventId: EVT })).code).toBe('not_found');
  });
});

describe('rows 13 to 16: the four calendar writes', () => {
  const create = { summary: 'Lunch', start: { date: '2026-11-13' }, end: { date: '2026-11-14' } };
  const ev = { eventId: EVT, etag: '"e1"' };

  it('arguments: `account` is required (Δ5) and must be a visible account; calendarId and eventId are ids of that account', async () => {
    const h = harness();
    const calls: [string, Record<string, unknown>][] = [
      ['calendar_create_event', create],
      ['calendar_update_event', { ...ev, scope: 'all', changes: { summary: 'x' } }],
      ['calendar_delete_event', { ...ev, scope: 'all' }],
      ['calendar_respond', { ...ev, response: 'accepted' }],
    ];
    for (const [tool, a] of calls) {
      expect(errorOf(await callTool(h, tool, a)), tool).toMatchObject({ code: 'invalid_input', field: 'account' });
      expect(errorOf(await callTool(h, tool, { ...a, account: 'nobody' })), tool).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_account' });
      expect(errorOf(await callTool(h, tool, { ...a, account: 'icloud', accounts: ['icloud'] })), tool).toMatchObject({ code: 'invalid_input', field: 'accounts' });
    }
    expect(errorOf(await callTool(h, 'calendar_update_event', { ...ACCT, eventId: FAKE_IDS.event, etag: '"e1"', scope: 'all', changes: { summary: 'x' } })))
      .toMatchObject({ code: 'stale_id', reason: 'legacy_format', field: 'eventId' });
    expect(h.fake.calls).toHaveLength(0);
  });

  it('an etag has 1 to 512 characters (was 256) on update, delete and respond', async () => {
    const h = harness();
    const long = 'x'.repeat(512);
    enveloped(await callTool(h, 'calendar_update_event', { ...ACCT, eventId: EVT, etag: long, scope: 'all', changes: { summary: 'x' } }));
    enveloped(await callTool(h, 'calendar_delete_event', { ...ACCT, eventId: EVT, etag: long, scope: 'all' }));
    enveloped(await callTool(h, 'calendar_respond', { ...ACCT, eventId: EVT, etag: long, response: 'accepted' }));
    for (const [tool, a] of [
      ['calendar_update_event', { scope: 'all', changes: { summary: 'x' } }], ['calendar_delete_event', { scope: 'all' }], ['calendar_respond', { response: 'accepted' }],
    ] as const) {
      expect(errorOf(await callTool(h, tool, { ...ACCT, eventId: EVT, etag: 'x'.repeat(513), ...a })), tool).toMatchObject({ code: 'invalid_input', field: 'etag' });
      expect(errorOf(await callTool(h, tool, { ...ACCT, eventId: EVT, etag: '', ...a })), tool).toMatchObject({ code: 'invalid_input', field: 'etag' });
    }
  });

  it('results: account first (no `id`), today\'s keys after it, ids in v2, and the outcome names the account\'s label', async () => {
    const h = harness();
    const keys = ['account', 'eventId', 'etag', 'recurrenceId', 'gate', 'backupId', 'outcome'];
    h.fake.calendar.impl.createEvent = async () => written({ decision: 'none' });
    h.fake.calendar.impl.updateEvent = async () => written({ decision: 'none' });
    h.fake.calendar.impl.deleteEvent = async () => written({ decision: 'none' });
    h.fake.calendar.impl.respond = async () => written({ decision: 'allow', attendees: ['a@example.org'] });
    const made = enveloped(await callTool(h, 'calendar_create_event', { ...ACCT, ...create, calendarId: CAL })).result;
    const upd = enveloped(await callTool(h, 'calendar_update_event', { ...ACCT, ...ev, scope: 'all', changes: { summary: 'x' } })).result;
    const del = enveloped(await callTool(h, 'calendar_delete_event', { ...ACCT, ...ev, scope: 'all' })).result;
    const resp = enveloped(await callTool(h, 'calendar_respond', { ...ACCT, ...ev, response: 'accepted' })).result;
    for (const r of [made, upd, del, resp]) {
      expect(Object.keys(r)).toEqual(keys);
      expect(r).toMatchObject({ account: 'icloud', eventId: EVT });
    }
    expect(made.outcome).toBe('Created in iCloud. No invitations were sent.');
    expect(upd.outcome).toBe('Updated in iCloud. No invitations were sent.');
    expect(del.outcome).toBe('Deleted from iCloud. No invitations were sent.');
    expect(resp.outcome).toBe('Response saved in iCloud. iCloud notifies the organizer.');
  });

  it('errors from the entry pass unchanged (conflict, readonly_calendar, gate_refused, not_found, daily_cap_reached)', async () => {
    const h = harness();
    for (const err of [new BridgeError('conflict'), new BridgeError('readonly_calendar'), new BridgeError('gate_refused', { reason: 'participant_mismatch' }),
      new BridgeError('not_found'), new BridgeError('daily_cap_reached', { limit: 5 })]) {
      h.fake.calendar.impl.updateEvent = async () => { throw err; };
      expect(errorOf(await callTool(h, 'calendar_update_event', { ...ACCT, ...ev, scope: 'all', changes: { summary: 'x' } }))).toMatchObject({ code: err.code, ...err.detail });
    }
  });
});

describe('descriptions (SEC-82): static, never naming an account, a label or a tag; the etag hints are there', () => {
  it('every calendar tool says to call accounts_list or points at the id; update, delete and respond carry the etag hint', async () => {
    const h = harness();
    const tools = (await listTools(h)).filter((t) => t.name.startsWith('calendar_'));
    expect(tools.map((t) => t.name)).toEqual([
      'calendar_list_calendars', 'calendar_list_events', 'calendar_get_event', 'calendar_create_event', 'calendar_update_event', 'calendar_delete_event', 'calendar_respond',
    ]);
    for (const t of tools) expect(t.description, t.name).not.toMatch(/icloud/i);
    for (const n of ['calendar_list_calendars', 'calendar_list_events', 'calendar_create_event']) {
      expect(tools.find((t) => t.name === n)!.description, n).toContain('accounts_list');
    }
    for (const n of ['calendar_update_event', 'calendar_delete_event', 'calendar_respond']) {
      expect(tools.find((t) => t.name === n)!.description, n).toMatch(/etag from the latest read/);
    }
  });
});

describe('D-FIX-ALARM: stripEmailAlarms keeps looking after each alarm it removes', () => {
  const alarm = (action: string): string[] => ['BEGIN:VALARM', `ACTION:${action}`, 'TRIGGER:-PT5M', 'END:VALARM'];
  const event = (alarms: string[][]): ICAL.Component => new ICAL.Component(ICAL.parse([
    'BEGIN:VCALENDAR', 'VERSION:2.0', 'BEGIN:VEVENT', 'UID:A', 'DTSTAMP:20261101T000000Z', 'DTSTART:20261113T120000Z', ...alarms.flat(), 'END:VEVENT', 'END:VCALENDAR', '',
  ].join('\r\n')) as unknown[]);
  const actions = (root: ICAL.Component): string[] => root.getFirstSubcomponent('vevent')!.getAllSubcomponents('valarm').map((a) => String(a.getFirstPropertyValue('action')));

  it('trigger: two ADJACENT EMAIL alarms — both are removed (the second used to stay)', () => {
    const root = event([alarm('EMAIL'), alarm('EMAIL'), alarm('DISPLAY')]);
    expect(stripEmailAlarms(root)).toBe(2);
    expect(actions(root)).toEqual(['DISPLAY']);
  });

  it('trigger: three EMAIL alarms in a row and EMAIL after DISPLAY — all EMAIL alarms go, DISPLAY stays', () => {
    const root = event([alarm('EMAIL'), alarm('EMAIL'), alarm('EMAIL'), alarm('DISPLAY'), alarm('EMAIL')]);
    expect(stripEmailAlarms(root)).toBe(4);
    expect(actions(root)).toEqual(['DISPLAY']);
  });

  it('unchanged: no EMAIL alarm, nothing removed; the spelling \' email \' counts', () => {
    const none = event([alarm('DISPLAY'), alarm('AUDIO')]);
    expect(stripEmailAlarms(none)).toBe(0);
    expect(actions(none)).toEqual(['DISPLAY', 'AUDIO']);
    const spelled = event([alarm(' email '), alarm('DISPLAY')]);
    expect(stripEmailAlarms(spelled)).toBe(1);
    expect(actions(spelled)).toEqual(['DISPLAY']);
  });
});

describe('D-FIX-HOME: a cached DAV home the core refused is dropped and discovered once', () => {
  const PRESET: DavPreset = { service: 'caldav', rootUrl: 'https://caldav.icloud.com/', originOk: (o) => isIcloudDavOrigin('caldav', o) };
  const HOME: DavHome = { origin: 'https://p42-caldav.icloud.com', principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null };
  const STOP = new Error('discovery reached');

  function port(cached: string | null): { port: DavPort; log: string[] } {
    const log: string[] = [];
    let value = cached;
    return {
      log,
      port: {
        propfind: async (route) => { log.push(`propfind ${route}`); throw STOP; },
        cacheGet: async () => { log.push('cacheGet'); return value; },
        cachePut: async (v) => { log.push(`cachePut ttl=${DAV_HOME_TTL_SEC}`); value = v; },
        cacheDelete: async () => { log.push('cacheDelete'); value = null; },
      },
    };
  }
  const refused = (): BridgeError => new BridgeError('internal', { reason: 'route_refused' });

  it('trigger: the cached home is listed first and the core refuses it (internal{route_refused}) → delete, discover (once), no third attempt', async () => {
    const p = port(homeCacheValue(HOME));
    let ran = 0;
    await expect(withHomeVia(p.port, PRESET, async () => { ran++; throw refused(); })).rejects.toBe(STOP);
    expect(ran).toBe(1);
    expect(p.log).toEqual(['cacheGet', 'cacheGet', 'cacheDelete', 'cacheGet', 'propfind principal']);
  });

  it('a not_found from the cached home still does the same (unchanged)', async () => {
    const p = port(homeCacheValue(HOME));
    await expect(withHomeVia(p.port, PRESET, async () => { throw new BridgeError('not_found'); })).rejects.toBe(STOP);
    expect(p.log).toContain('cacheDelete');
  });

  it('not for another internal reason, not for a home that was discovered (not cached), and not for other errors', async () => {
    const other = port(homeCacheValue(HOME));
    await expect(withHomeVia(other.port, PRESET, async () => { throw new BridgeError('internal', { reason: 'host_refused' }); })).rejects.toMatchObject({ code: 'internal', detail: { reason: 'host_refused' } });
    expect(other.log).not.toContain('cacheDelete');
    const fresh = port(null);
    await expect(withHomeVia(fresh.port, PRESET, async () => { throw refused(); })).rejects.toBe(STOP);   // discovery itself failed first
    expect(fresh.log).not.toContain('cacheDelete');
    const err = port(homeCacheValue(HOME));
    await expect(withHomeVia(err.port, PRESET, async () => { throw new BridgeError('upstream_unavailable'); })).rejects.toMatchObject({ code: 'upstream_unavailable' });
    expect(err.log).not.toContain('cacheDelete');
  });
});
