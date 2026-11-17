// The captured built-ins are intact after REAL work (D4c-mail-1 "realm"; plan §2.9 items 3-4). The false-positive guard
// in test/unit/core/intrinsics.test.ts imports every module and serves two unauthenticated requests; this file goes
// further: authenticated tools/call requests through the real MCP handler (createMcpApiHandler, the MCP library, the
// schema library) and the REAL services (no services seam) against the existing fakes (the scripted IMAP server, the
// fake DAV server, the fake Durable Object). Between them the calls run the MIME parser, the compose path, the calendar
// code with its recurrence expansion and the recurrence guard, and the vCard code. After EACH call:
//  - realmIntact() of the intrinsics module reports intact. That module is the FIRST import of this file, so it
//    captured the realm before any app module was evaluated, exactly as src/index.ts imports it first in production;
//  - no log line carries the reason `realm_tampered` (the observation in createServices runs once per isolate, on the
//    first call, so the realmIntact() assertion is the per-call evidence; the log check pins that the live path logged
//    nothing either).
// A not-intact result here would mean a library replaced a captured built-in while doing ordinary work: a finding for
// the owner, not a test to adjust.
import { realmIntact } from '../../../src/core/intrinsics';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { __setServicesFactoryForTest } from '../../../src/app';
import { encodeMessageId, encodePathId } from '../../../src/core/ids';
import { createMcpApiHandler } from '../../../src/mcp/handler';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { ScriptedConnector, type ScriptStep } from '../../fakes/scripted-transport';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { PLAIN, WEEKLY_DST } from '../../fixtures/ical/events';
import { MESSAGE_LUNCH } from '../../fixtures/mail/imap/messages';
import { THREAD_ORIGINAL } from '../../fixtures/mail/mime/messages';
import { smallMessage } from '../../fixtures/mail/service/originals';
import { APPLE_CARD, BRIDGE_CARD } from '../../fixtures/vcard/cards';
import { append, expected, fetchBody, fetchSummaries, FRIEND, imapLogin, logout, open, pinUuid, primeFolders, search, store, UV } from '../mail/helpers';
import { CLIENT_ID, goodCtx, modernRequest, readRpc, v2Of } from './helpers';

/** D6b: the calls below are written in today's form; they are lifted to the new contract (second-format ids, `account` on
 *  writes) before they are sent. Nothing else changes. */
const WRITES = new Set(['mail_update', 'mail_draft', 'mail_send', 'calendar_create_event', 'calendar_update_event', 'calendar_delete_event',
  'calendar_respond', 'contacts_upsert', 'contacts_delete']);
const ID_KEYS = new Set(['id', 'ids', 'replyToId', 'forwardId', 'eventId', 'calendarId', 'calendarIds']);
function lift(tool: string, args: Record<string, unknown>): Record<string, unknown> {
  const up = (v: unknown): unknown => (typeof v === 'string' && /^[mkec]1\./.test(v) ? v2Of(v) : Array.isArray(v) ? v.map(up) : v);
  const out: Record<string, unknown> = WRITES.has(tool) ? { account: 'icloud' } : {};
  for (const [k, v] of Object.entries(args)) out[k] = ID_KEYS.has(k) ? up(v) : v;
  return out;
}

interface Outcome { isError: boolean; text: string }
interface World { call(tool: string, args?: Record<string, unknown>): Promise<Outcome>; logs: string[]; connector: ScriptedConnector; clock: FakeClock }

/** A fresh world: real services over the fakes, an authenticated owner, the folder cache primed. */
async function world(o: { scripts?: (ScriptStep[] | { openError: true })[]; dav?: FakeDav; clock?: FakeClock } = {}): Promise<World> {
  __setServicesFactoryForTest(null);
  const clock = o.clock ?? new FakeClock();
  const state = new FakeState({ now: clock.now });
  const connector = new ScriptedConnector(o.scripts ?? []);
  const t = createTestDeps({ state, now: clock.now, connect: connector.connect, ...(o.dav !== undefined ? { dav: o.dav } : {}) });
  t.state.oauthClientId = CLIENT_ID;
  t.scope.control = { killSwitch: false, circuit: { open: false, consecutiveFailures: 0, openedAt: null }, oauthClientId: CLIENT_ID, hasCredentials: true, connectArmedUntil: null };
  await primeFolders(state);
  return {
    logs: t.logs, connector, clock,
    async call(tool, args = {}) {
      const { body, headers } = modernRequest('tools/call', { name: tool, arguments: lift(tool, args) });
      const req = new Request('https://bridge.test/mcp', {
        method: 'POST', body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...headers },
      });
      const handler = createMcpApiHandler(t.deps, t.scope);
      const res = await handler.fetch(req as Parameters<typeof handler.fetch>[0], t.env, goodCtx() as unknown as ExecutionContext);
      expect(res.status).toBe(200);
      const msg = await readRpc(null, res);
      if (msg.error !== undefined) throw new Error(`JSON-RPC error for ${tool}: ${JSON.stringify(msg.error)}`);
      const r = msg.result as { content: { type: string; text: string }[]; isError?: boolean };
      return { isError: r.isError === true, text: r.content.map((c) => c.text).join('') };
    },
  };
}

/** The assertion after every call: the call did its work, the realm is intact, and nothing was logged as tampered. */
function expectIntactAfter(w: World, tool: string, out: Outcome): void {
  expect(out.isError, `${tool}: ${out.text.slice(0, 400)}`).toBe(false);
  expect(realmIntact(), `${tool}: a captured built-in was replaced during the call`).toEqual({ intact: true });
  expect(w.logs.filter((l) => l.includes('realm_tampered')), tool).toEqual([]);
}

const msgId = (uid: number): string => encodeMessageId('INBOX', UV, uid);

// The fake iCloud of the equivalence golden's DAV scenarios: a home calendar with a weekly event and a plain one, two cards.
const CAL_HOME = '/123/calendars/home/';
const BOOK = '/123/carddavhome/card/';
function davWorld(): { dav: FakeDav; gym: { id: string; etag: string }; apple: { id: string } } {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.addCalendar(CAL_HOME, { displayname: 'Home', order: 1, color: '#1BADF8' });
  dav.putResource(`${CAL_HOME}WEEKLY-DST-1.ics`, WEEKLY_DST);
  const gymEtag = dav.putResource(`${CAL_HOME}PLAIN-2.ics`, PLAIN);
  dav.putResource(`${BOOK}apple.vcf`, APPLE_CARD);
  dav.putResource(`${BOOK}bridge.vcf`, BRIDGE_CARD);
  return {
    dav,
    gym: { id: encodePathId('e1', `${CAL_HOME}PLAIN-2.ics`), etag: gymEtag },
    apple: { id: encodePathId('c1', `${BOOK}apple.vcf`) },
  };
}

afterEach(() => {
  __setServicesFactoryForTest(null);
  vi.restoreAllMocks();
});

describe('the captured built-ins are intact after real authenticated tool calls (no library replaces one while working)', () => {
  it('the realm is intact before any call, and the check is not vacuous (a replaced built-in is reported)', () => {
    expect(realmIntact()).toEqual({ intact: true });
    const original = Number.isSafeInteger;
    Number.isSafeInteger = (() => true) as typeof Number.isSafeInteger;
    try {
      expect(realmIntact()).toEqual({ intact: false, changed: ['Number.isSafeInteger'] });
    } finally {
      Number.isSafeInteger = original;
    }
    expect(realmIntact()).toEqual({ intact: true });
  });

  it('mail_search: EXAMINE, UID SEARCH and the listing FETCH, snippets parsed', async () => {
    const w = await world({ scripts: [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...search('a3', 'ALL', [5, 7]),
      ...fetchSummaries('a4', [{ uid: 5, raw: MESSAGE_LUNCH, flags: '\\Seen' }, { uid: 7, raw: smallMessage(7) }], { snippet: true }), ...logout('a5')]] });
    const out = await w.call('mail_search', { folder: 'inbox' });
    expectIntactAfter(w, 'mail_search', out);
    expect(out.text).toContain('Lunch');
    w.connector.assertDone();
  });

  it('mail_get: the whole message fetched and parsed by the MIME parser', async () => {
    const w = await world({ scripts: [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: THREAD_ORIGINAL }]),
      ...fetchBody('a4', 5, THREAD_ORIGINAL), ...logout('a5')]] });
    const out = await w.call('mail_get', { id: msgId(5) });
    expectIntactAfter(w, 'mail_get', out);
    expect(out.text).toContain('"body"');
    w.connector.assertDone();
  });

  it('mail_update: markRead and flagged through a write session (UID STORE)', async () => {
    const w = await world({ scripts: [[...imapLogin(), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...store('a4', [5, 7], '+', '\\Seen \\Flagged'), ...logout('a5')]] });
    const out = await w.call('mail_update', { ids: [msgId(5), msgId(7)], markRead: true, flagged: true });
    expectIntactAfter(w, 'mail_update', out);
    w.connector.assertDone();
  });

  it('mail_draft: composed (MIME) and appended to Drafts, with an idempotency key', async () => {
    pinUuid();
    const clock = new FakeClock();
    const d = expected('draft', clock, { to: [FRIEND], subject: 'Plan', body: 'Draft body' });
    const w = await world({ clock, scripts: [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: 33, uid: 4 }), ...logout('a3')]] });
    const out = await w.call('mail_draft', { to: [FRIEND], subject: 'Plan', body: 'Draft body', idempotencyKey: 'realm-draft-0001' });
    expectIntactAfter(w, 'mail_draft', out);
    w.connector.assertDone();
  });

  it('calendar_list_events: discovery, calendar-query REPORTs and recurrence expansion of a weekly event', async () => {
    const { dav } = davWorld();
    const w = await world({ dav });
    const out = await w.call('calendar_list_events', { start: { date: '2026-11-01' }, end: { date: '2026-12-01' } });
    expectIntactAfter(w, 'calendar_list_events', out);
    expect(out.text).toContain('recurrenceId');
  });

  it('calendar_create_event with a recurrence rule: the recurrence guard, the iCalendar build, a conditional PUT', async () => {
    const { dav } = davWorld();
    const w = await world({ dav });
    const out = await w.call('calendar_create_event', {
      calendarId: encodePathId('k1', CAL_HOME), summary: 'Standup', start: { dateTime: '2026-11-23T09:00:00Z' }, end: { dateTime: '2026-11-23T09:15:00Z' },
      rrule: 'FREQ=WEEKLY;BYDAY=MO;COUNT=10',
    });
    expectIntactAfter(w, 'calendar_create_event', out);
  });

  it('calendar_update_event: read, backup, the edited iCalendar body, an If-Match PUT', async () => {
    const { dav, gym } = davWorld();
    const w = await world({ dav });
    const out = await w.call('calendar_update_event', { eventId: gym.id, etag: gym.etag, scope: 'all', changes: { summary: 'Gym (evening)' } });
    expectIntactAfter(w, 'calendar_update_event', out);
  });

  it('contacts_get: one card read and parsed by the vCard code', async () => {
    const { dav, apple } = davWorld();
    const w = await world({ dav });
    const out = await w.call('contacts_get', { id: apple.id });
    expectIntactAfter(w, 'contacts_get', out);
  });

  it('contacts_upsert: the index sync, a new card built by the vCard code, a PUT and the index update', async () => {
    const { dav } = davWorld();
    const w = await world({ dav });
    const out = await w.call('contacts_upsert', { fields: { fullName: 'Nina Neu', emails: [{ value: 'nina@example.org', label: 'home' }] } });
    expectIntactAfter(w, 'contacts_upsert', out);
  });

  it('after all of the above, in one isolate, the realm is still intact', () => {
    expect(realmIntact()).toEqual({ intact: true });
  });
});
