// CalDAV protocol integration test (DESIGN §10.4, workstream C): the real CalendarService, DavClient and discovery
// against Radicale, through the harness's pinned-host test egress (test-egress.ts). S5a: Radicale is an account at another
// provider here, so the GENERIC caldav connector runs (wide routes, .well-known, the account's login); the iCloud preset
// still refuses a server with other path shapes. Opt-in: needs the servers from
// test/integration/README.md (`pnpm test:integration`). Covers discovery, calendar listing, local expansion of the
// seeded recurring event (with an EXDATE), CRUD with recurrence and an override, the attendee gate, conflicts and
// backups. iCloud-specific quirks (sharing props, 503s, lost responses) are covered by the unit tests.
import ICAL from 'ical.js';
import { beforeAll, describe, expect, it } from 'vitest';
import { createCalendarEntry as createCalendarService } from '../../src/categories/calendar/entry';
import { BridgeError } from '../../src/core/errors';
import { encodePathId } from '../../src/core/ids';
import type { CalendarService } from '../../src/core/services';
import {
  createIntegrationContext, createProviderContext, loadEndpoints, PROVIDER_ACCOUNT, PROVIDER_HOST, type Endpoints, type IntegrationContext,
} from './test-egress';

let ep: Endpoints;

beforeAll(() => {
  ep = loadEndpoints();   // throws with instructions when the servers are not running
});

/** A fresh context per test: its own FakeState, logger and a 60 s service deadline. */
async function fresh(): Promise<{ ctx: IntegrationContext; svc: CalendarService }> {
  const ctx = await createProviderContext({ endpoints: ep, env: { OWNER_TIMEZONE: 'Europe/Berlin' } });
  return { ctx, svc: createCalendarService(ctx.deps, ctx.sctx, PROVIDER_ACCOUNT) };
}

async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return 'ok';
  } catch (e) {
    return e instanceof BridgeError ? `${e.code}${e.detail.reason !== undefined ? `:${e.detail.reason}` : ''}` : `other:${String(e)}`;
  }
}

/** The raw body of an event as the server stores it (read through the product's own DavClient). */
async function serverBody(ctx: IntegrationContext, path: string): Promise<string> {
  return (await ctx.davClient('caldav').get(`https://${PROVIDER_HOST}${path}`)).body;
}

function participants(ics: string): string[] {
  const root = new ICAL.Component(ICAL.parse(ics) as unknown[]);
  return root.getAllSubcomponents('vevent').flatMap((v) => [...v.getAllProperties('organizer'), ...v.getAllProperties('attendee')])
    .map((p) => String(p.getFirstValue()).toLowerCase()).sort();
}

const unique = (): string => `itest-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

describe('CalDAV against Radicale', () => {
  it('the iCloud preset still refuses a server with other path shapes: its routes are narrow', async () => {
    const ctx = createIntegrationContext({ endpoints: ep });
    expect(await codeOf(createCalendarService(ctx.deps, ctx.sctx).listCalendars())).toBe('internal:route_refused');
  });

  it('lists the seeded calendars as writable, unshared event calendars', async () => {
    const { svc } = await fresh();
    const cals = await svc.listCalendars();
    const ids = cals.map((c) => c.id);
    expect(ids).toContain(encodePathId('k1', ep.dav.calendarPath));
    expect(ids).toContain(encodePathId('k1', ep.dav.scratchCalendarPath));
    for (const c of cals) expect(c).toMatchObject({ shared: false, readOnly: false, writable: true });
    expect(cals.filter((c) => c.isDefault)).toHaveLength(1);
  });

  it('expands the seeded weekly standup locally, honouring its EXDATE, its moved override and Berlin time', async () => {
    const { svc } = await fresh();
    const page = await svc.listEvents({
      start: { date: '2026-11-01' }, end: { date: '2026-12-01' }, calendarIds: [encodePathId('k1', ep.dav.calendarPath)], limit: 200,
    });
    const standups = page.items.filter((i) => i.summary.text.startsWith('Weekly standup'));
    expect(standups.map((i) => `${i.recurrenceId} ${'dateTime' in i.start ? i.start.dateTime : i.start.date} ${i.summary.text}`)).toEqual([
      '2026-11-02T08:30:00Z 2026-11-02T09:30:00+01:00 Weekly standup',
      '2026-11-09T08:30:00Z 2026-11-09T10:30:00+01:00 Weekly standup (moved)',   // override of 11-09
      // 11-16 is an EXDATE
      '2026-11-23T08:30:00Z 2026-11-23T09:30:00+01:00 Weekly standup',
      '2026-11-30T08:30:00Z 2026-11-30T09:30:00+01:00 Weekly standup',
    ]);
    expect(standups.every((i) => i.isRecurring)).toBe(true);
  });

  it('creates, edits one instance, deletes one instance, edits the series and deletes it (with backups)', async () => {
    const { ctx, svc } = await fresh();
    const calendarId = encodePathId('k1', ep.dav.scratchCalendarPath);
    const title = unique();
    const created = await svc.createEvent({
      calendarId, summary: title, rrule: 'FREQ=WEEKLY;COUNT=4',
      start: { dateTime: '2026-10-19T10:00', timeZone: 'Europe/Berlin' }, end: { dateTime: '2026-10-19T11:00', timeZone: 'Europe/Berlin' },
      alarmsMinutesBefore: [15],
    });
    expect(created.gate).toEqual({ decision: 'none' });
    expect(created.etag).not.toBeNull();

    // The four instances straddle the 2026-10-25 DST change.
    const list = async (): Promise<string[]> => (await svc.listEvents({ start: { date: '2026-10-01' }, end: { date: '2026-12-01' }, calendarIds: [calendarId], limit: 200 }))
      .items.filter((i) => i.summary.text.startsWith(title)).map((i) => `${i.recurrenceId} ${'dateTime' in i.start ? i.start.dateTime : ''} ${i.summary.text}`);
    expect(await list()).toEqual([
      `2026-10-19T08:00:00Z 2026-10-19T10:00:00+02:00 ${title}`,
      `2026-10-26T09:00:00Z 2026-10-26T10:00:00+01:00 ${title}`,
      `2026-11-02T09:00:00Z 2026-11-02T10:00:00+01:00 ${title}`,
      `2026-11-09T09:00:00Z 2026-11-09T10:00:00+01:00 ${title}`,
    ]);

    // One instance moved (override), one instance deleted (EXDATE).
    const g1 = await svc.getEvent(created.eventId);
    const moved = await svc.updateEvent({ eventId: created.eventId, etag: g1.etag!, scope: 'this', recurrenceId: '2026-10-26T09:00:00Z',
      changes: { summary: `${title} (moved)`, start: { dateTime: '2026-10-27T14:00', timeZone: 'Europe/Berlin' } } });
    expect(moved.backupId).not.toBeNull();
    const dropped = await svc.deleteEvent({ eventId: created.eventId, etag: moved.etag ?? (await svc.getEvent(created.eventId)).etag!, scope: 'this', recurrenceId: '2026-11-02T09:00:00Z' });
    expect(dropped.backupId).not.toBeNull();
    expect(await list()).toEqual([
      `2026-10-19T08:00:00Z 2026-10-19T10:00:00+02:00 ${title}`,
      `2026-10-26T09:00:00Z 2026-10-27T14:00:00+01:00 ${title} (moved)`,
      `2026-11-09T09:00:00Z 2026-11-09T10:00:00+01:00 ${title}`,
    ]);

    // A stale etag is a conflict and changes nothing.
    expect(await codeOf(svc.updateEvent({ eventId: created.eventId, etag: g1.etag!, scope: 'all', changes: { summary: 'stale' } }))).toBe('conflict');

    // Series edit keeps the override; then delete everything.
    const g2 = await svc.getEvent(created.eventId);
    const all = await svc.updateEvent({ eventId: created.eventId, etag: g2.etag!, scope: 'all', changes: { location: 'Room 9' } });
    const body = await serverBody(ctx, ep.dav.scratchCalendarPath + resourceName(created.eventId));
    expect(body).toContain('LOCATION:Room 9');
    expect(body).toContain(`${title} (moved)`);
    expect(body).toContain('EXDATE;TZID=Europe/Berlin:20261102T100000');
    const del = await svc.deleteEvent({ eventId: created.eventId, etag: all.etag ?? (await svc.getEvent(created.eventId)).etag!, scope: 'all' });
    expect(del.backupId).not.toBeNull();
    expect(await codeOf(svc.getEvent(created.eventId))).toBe('not_found');
    expect(ctx.state.backups.map((b) => b.meta.op)).toEqual(['update', 'update', 'update', 'delete']);
    expect(ctx.state.quotaUsed(`deletes@a:${PROVIDER_ACCOUNT}`, 'utc-day')).toBe(1);
  });

  it('applies the attendee gate on create: allowlisted invitees are written, anything else is stripped', async () => {
    const { ctx, svc } = await fresh();
    const calendarId = encodePathId('k1', ep.dav.scratchCalendarPath);
    const owner = ctx.cfg.mail!.address;
    const friend = ep.accounts.friend.address.toLowerCase();
    const when = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };

    const allowed = await svc.createEvent({ calendarId, summary: unique(), ...when, attendees: [{ email: friend, name: 'x:mailto:evil@x.com;X=' }] });
    expect(allowed.gate).toEqual({ decision: 'allow', attendees: [friend] });
    const pathOf = (eventId: string): string => Buffer.from(eventId.slice(3), 'base64url').toString('utf8');
    expect(participants(await serverBody(ctx, pathOf(allowed.eventId)))).toEqual([`mailto:${friend}`, `mailto:${owner}`].sort());

    const stripped = await svc.createEvent({ calendarId, summary: unique(), ...when, attendees: [{ email: friend }, { email: 'stranger@evil.example' }] });
    expect(stripped.gate).toEqual({ decision: 'stripped', removed: ['stranger@evil.example'] });
    expect(participants(await serverBody(ctx, pathOf(stripped.eventId)))).toEqual([]);

    // Clean up (each delete is backed up).
    for (const id of [allowed.eventId, stripped.eventId]) {
      const g = await svc.getEvent(id);
      await svc.deleteEvent({ eventId: id, etag: g.etag!, scope: 'all' });
    }
    expect(ctx.logs.join('\n')).not.toContain(ep.dav.password);
  });
});

/** The resource name of an event id ('e1.' + b64url(path)) relative to its calendar. */
function resourceName(eventId: string): string {
  const path = Buffer.from(eventId.slice(3), 'base64url').toString('utf8');
  return path.slice(path.lastIndexOf('/') + 1);
}
