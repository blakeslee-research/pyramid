// Calendar test bed (workstream C): a FakeDav iCloud account with calendars covering every sharing state, the real
// egress pin (createTestDeps), FakeState, and a CalendarService over them.
import { createCalendarEntry as createCalendarService } from '../../../../src/categories/calendar/entry';
import type { Env } from '../../../../src/core/env';
import { encodePathId } from '../../../../src/core/ids';
import type { CalendarService } from '../../../../src/core/services';
import { FakeDav } from '../../../fakes/fake-dav';
import type { FakeState } from '../../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../../fakes/test-deps';

export const HOME = '/123/calendars/';
export const CAL = {
  home: `${HOME}home/`,
  family: `${HOME}family/`,          // shared by the owner (shared-owner + invite)
  fromFriend: `${HOME}fromfriend/`,  // shared to the owner (cs:shared)
  published: `${HOME}public/`,       // published (publish-url)
  invited: `${HOME}invited/`,        // invite list only
  subscribed: `${HOME}subscribed/`,  // subscription (source), read-only
  readonly: `${HOME}readonly/`,      // no write privilege
} as const;

export interface CalendarBed {
  dav: FakeDav; t: TestDeps; svc: CalendarService;
  calId(path: string): string;
  /** Seeds `<calendar><name>` with `ics`; returns the event id, etag and path. */
  seed(calendarPath: string, name: string, ics: string): { eventId: string; etag: string; path: string };
  /** PUT and DELETE requests seen by the fake server (writes). */
  writes(): { method: string; path: string; body: string }[];
}

export function calendarBed(o: { env?: Partial<Env>; omitPutEtag?: boolean; state?: FakeState; budgetMs?: number } = {}): CalendarBed {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD, omitPutEtag: o.omitPutEtag === true });
  dav.addCalendar(CAL.home, { displayname: 'Home', order: 1, color: '#1BADF8' });
  dav.addCalendar(CAL.family, { displayname: 'Family', order: 0, sharing: { sharedOwner: true, inviteUsers: ['spouse@example.net'] } });
  dav.addCalendar(CAL.fromFriend, { displayname: 'From a friend', order: 3, sharing: { shared: true } });
  dav.addCalendar(CAL.published, { displayname: 'Public', order: 4, sharing: { publishUrl: 'webcal://p42-caldav.icloud.com/published/2/abc' } });
  dav.addCalendar(CAL.invited, { displayname: 'Invited', order: 5, sharing: { inviteUsers: ['guest@example.net'] } });
  dav.addCalendar(CAL.subscribed, { displayname: 'Holidays', order: 6, readOnly: true, sharing: { source: 'https://example.net/holidays.ics' } });
  dav.addCalendar(CAL.readonly, { displayname: 'Read only', order: 7, readOnly: true });
  const t = createTestDeps({ dav, ...(o.env !== undefined ? { env: o.env } : {}), ...(o.state !== undefined ? { state: o.state } : {}), ...(o.budgetMs !== undefined ? { budgetMs: o.budgetMs } : {}) });
  const svc = createCalendarService(t.deps, t.sctx);
  return {
    dav, t, svc,
    calId: (path) => encodePathId('k1', path),
    seed(calendarPath, name, ics) {
      const path = `${calendarPath}${name}`;
      const etag = dav.putResource(path, ics);
      return { eventId: encodePathId('e1', path), etag, path };
    },
    writes: () => dav.requests.filter((r) => r.method === 'PUT' || r.method === 'DELETE').map((r) => ({ method: r.method, path: r.path, body: r.body })),
  };
}

/** Asserts a promise rejects with a BridgeError of `code` (and `reason` when given); returns the error. */
export async function rejectsWith(p: Promise<unknown>, code: string, reason?: string): Promise<{ code: string; detail: Record<string, unknown> }> {
  let err: unknown = null;
  try {
    await p;
  } catch (e) {
    err = e;
  }
  const e = err as { code?: string; detail?: Record<string, unknown>; name?: string } | null;
  if (e === null || e.name !== 'BridgeError') throw new Error(`expected BridgeError(${code}), got ${err === null ? 'success' : String(err)}`);
  if (e.code !== code) throw new Error(`expected BridgeError(${code}), got ${String(e.code)} ${JSON.stringify(e.detail)}`);
  if (reason !== undefined && e.detail?.reason !== reason) throw new Error(`expected reason ${reason}, got ${String(e.detail?.reason)}`);
  return { code: e.code, detail: e.detail ?? {} };
}
