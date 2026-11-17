// Writes and sends fail CLOSED without a policy (GATEWAY-DESIGN §8, P2): when the gateway model throws or is invalid,
// a send, a draft, a mail update and every calendar and contact write fail with internal{policy_unavailable} and make
// no upstream call and no state call (nothing is sent, saved or written); with a read-only tag policy they fail with
// disabled{read_only}. Reads never consult policy. With no usable model (no icloud mail binding: the model throws, is
// invalid, or lacks the live account) mail is unavailable since D4c-mail-1 (session logins come from the binding only):
// mail reads answer a bare disabled, and writes are refused as above, before any connection or storage call. Calendar
// and contacts reads are unaffected in this deploy and still succeed. The gated test hook is reset after every test.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { createContactsEntry as createContactsService } from '../../../src/categories/contacts/entry';
import { BridgeError } from '../../../src/core/errors';
import { encodeMessageId, encodePathId } from '../../../src/core/ids';
import { createIcloudMailEntry as createMailService } from '../../../src/categories/mail/entry';
import { FakeDav } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { CAL, calendarBed } from '../../fixtures/dav/calendar/setup';
import { APPLE_INVITATION, PLAIN } from '../../fixtures/ical/events';
import { THREAD_ORIGINAL } from '../../fixtures/mail/mime/messages';
import { BRIDGE_CARD } from '../../fixtures/vcard/cards';
import { fetchBody, fetchSummaries, harness, imapLogin, logout, open, pinUuid, Tags, UV } from '../mail/helpers';

const READ_ONLY_PERSONAL = { version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] };
const MODES = [
  ['the model throws', () => __setGatewayConfigForTest(null, new TypeError('forced model failure')), 'internal', 'policy_unavailable'],
  ['the model is invalid', () => __setGatewayConfigForTest({ version: 2 }), 'internal', 'policy_unavailable'],
  ['the live account is missing (synthesis off, no accounts)', () => __setGatewayConfigForTest({ version: 1, legacyEnv: 'off', tags: {}, accounts: [] }),
    'internal', 'policy_unavailable'],
  ['the personal tag is read-only', () => __setGatewayConfigForTest(READ_ONLY_PERSONAL), 'disabled', 'read_only'],
] as const;

beforeEach(() => pinUuid());
afterEach(() => {
  __setGatewayConfigForTest(null);
  vi.restoreAllMocks();
});

async function rejection(p: Promise<unknown>): Promise<BridgeError> {
  const e = await p.then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(BridgeError);
  return e as BridgeError;
}

const FRIEND = 'friend@example.org';
const BOOK = '/123/carddavhome/card/';
const when = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };

describe.each(MODES)('%s', (_label, arrange, code, reason) => {
  it('mail: send, draft and update are refused with no connection and no state call', async () => {
    const h = await harness([]);
    arrange();
    const svc = createMailService(h.deps, h.sctx);
    const id = encodeMessageId('INBOX', UV, 5);
    for (const p of [svc.send({ to: [FRIEND], subject: 's', body: 'b' }), svc.saveDraft({ to: [FRIEND], subject: 's', body: 'b' }),
      svc.update({ ids: [id], trash: true }), svc.update({ ids: [id], markRead: true })]) {
      const e = await rejection(p);
      expect([e.code, e.detail.reason]).toEqual([code, reason]);
    }
    expect(h.connector.calls).toEqual([]);
    expect(h.egressCalls).toEqual([]);
    expect(h.state.calls).toEqual([]);
  });

  it(code === 'disabled' ? 'mail: a read still succeeds' : 'mail: a read answers a bare disabled (no binding, no session account) with no connection and no state call', async () => {
    if (code !== 'disabled') {
      // No icloud mail binding in the model: no session account (D4c-mail-1), so the read is refused before anything.
      const h = await harness([]);
      arrange();
      const e = await rejection(createMailService(h.deps, h.sctx).get(encodeMessageId('INBOX', UV, 5), { maxChars: 20_000 }));
      expect([e.code, e.detail]).toEqual(['disabled', {}]);
      expect(h.connector.calls).toEqual([]);
      expect(h.egressCalls).toEqual([]);
      expect(h.state.calls).toEqual([]);
      return;
    }
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'EXAMINE', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: THREAD_ORIGINAL }]),
      ...fetchBody(t.next(), 5, THREAD_ORIGINAL), ...logout(t.next()),
    ]]);
    arrange();
    const m = await createMailService(h.deps, h.sctx).get(encodeMessageId('INBOX', UV, 5), { maxChars: 20_000 });
    expect(m.id).toBe(encodeMessageId('INBOX', UV, 5));
    h.connector.assertDone();
  });

  it('calendar: create, update, delete and respond are refused with no request and no state call; reads succeed', async () => {
    const bed = calendarBed({ env: { OWNER_TIMEZONE: 'Europe/Berlin' } });
    const p = bed.seed(CAL.home, 'plain.ics', PLAIN);
    const inv = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    arrange();
    for (const call of [
      () => bed.svc.createEvent({ summary: 'Lunch', ...when, attendees: [{ email: FRIEND }] }),
      () => bed.svc.updateEvent({ eventId: p.eventId, etag: p.etag, scope: 'all', changes: { summary: 'x' } }),
      () => bed.svc.deleteEvent({ eventId: p.eventId, etag: p.etag, scope: 'all' }),
      () => bed.svc.respond({ eventId: inv.eventId, etag: inv.etag, response: 'accepted' }),
    ]) {
      const e = await rejection(call());
      expect([e.code, e.detail.reason]).toEqual([code, reason]);
    }
    expect(bed.dav.requests).toEqual([]);
    expect(bed.t.egressCalls).toEqual([]);
    expect(bed.t.state.calls).toEqual([]);
    expect((await bed.svc.listCalendars()).length).toBeGreaterThan(0);
    expect((await bed.svc.getEvent(p.eventId)).eventId).toBe(p.eventId);
    expect(bed.writes()).toEqual([]);
  });

  it('contacts: create, update and delete are refused with no request and no state call; reads succeed', async () => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    const etag = dav.putResource(`${BOOK}BRIDGE.vcf`, BRIDGE_CARD);
    const t = createTestDeps({ dav });
    arrange();
    const svc = createContactsService(t.deps, t.sctx);
    const cid = encodePathId('c1', `${BOOK}BRIDGE.vcf`);
    for (const call of [
      () => svc.upsert({ fields: { fullName: 'New Person' } }),
      () => svc.upsert({ id: cid, etag, fields: { title: 'Engineer' } }),
      () => svc.delete({ id: cid, etag }),
    ]) {
      const e = await rejection(call());
      expect([e.code, e.detail.reason]).toEqual([code, reason]);
    }
    expect(dav.requests).toEqual([]);
    expect(t.state.calls).toEqual([]);
    expect((await svc.search({ limit: 10 })).items.length).toBe(1);
    expect((await svc.get(cid)).id).toBe(cid);
    expect(dav.requests.filter((r) => r.method === 'PUT' || r.method === 'DELETE')).toEqual([]);
  });
});

describe('a draft-only policy (declared on the personal tag)', () => {
  const DRAFT_ONLY_PERSONAL = { version: 1, tags: { personal: { policy: { draftOnly: true } }, work: {} }, accounts: [] };

  it('responding to an invitation is refused with reason draft_only (the existing-participants rule runs first) and writes nothing', async () => {
    const bed = calendarBed({ env: { OWNER_TIMEZONE: 'Europe/Berlin' } });
    const inv = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    __setGatewayConfigForTest(DRAFT_ONLY_PERSONAL);
    const e = await rejection(bed.svc.respond({ eventId: inv.eventId, etag: inv.etag, response: 'accepted' }));
    expect([e.code, e.detail.reason]).toEqual(['gate_refused', 'draft_only']);
    expect(bed.writes()).toEqual([]);
    expect(bed.dav.requests.filter((r) => r.method === 'PUT' || r.method === 'DELETE' || r.method === 'POST')).toEqual([]);
    expect(bed.t.egressCalls.filter((c) => c.detail === 'smtp')).toEqual([]);
  });
});

describe('input validation and the capability-family check still come first', () => {
  it('invalid input and a disabled family are reported as before, even with no policy', async () => {
    const h = await harness([], { env: { CAP_MAIL_SEND: 'false' } });
    __setGatewayConfigForTest(null, new TypeError('forced'));
    const svc = createMailService(h.deps, h.sctx);
    expect((await rejection(svc.send({ to: [FRIEND], subject: 's', body: 'b' }))).code).toBe('disabled');
    expect((await rejection(svc.saveDraft({ to: ['not an address'], subject: 's', body: 'b' }))).detail).toEqual({ field: 'to' });
    const bed = calendarBed();
    expect((await rejection(bed.svc.updateEvent({ eventId: 'e1.x', etag: '', scope: 'all', changes: {} }))).detail).toEqual({ field: 'etag' });
  });

  it('a policy failure is logged with its reason and error class only', async () => {
    const h = await harness([]);
    __setGatewayConfigForTest(null, new TypeError(`forced ${TEST_PASSWORD} owner@icloud.com`));
    await rejection(createMailService(h.deps, h.sctx).send({ to: [FRIEND], subject: 's', body: 'b' }));
    expect(h.records().some((r) => r.event === 'config' && r.reason === 'policy_unavailable' && r.errName === 'TypeError')).toBe(true);
    expect(h.logs.join('\n')).not.toMatch(/forced|@|canary/);
  });
});
