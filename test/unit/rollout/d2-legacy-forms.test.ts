// D2 rollout guard (GATEWAY-DESIGN §13.4, §13.7 row D2; SEC-105): the Durable Object accepts the widened key forms and
// the new consumeQuotas method, but NOTHING may use them before D4b, and every row written for the live account must be
// what today's code writes. This drives every write and send path of the three services against the fake state, with
// and without daily caps, and checks from the recorded calls that consumeQuotas is never called and that every quota
// key, lease kind and cache key is one today's code already uses (pinned below as literals).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createContactsEntry as createContactsService } from '../../../src/categories/contacts/entry';
import { encodeMessageId, encodePathId } from '../../../src/core/ids';
import { createIcloudMailEntry as createMailService } from '../../../src/categories/mail/entry';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeClock, type FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { CAL, calendarBed } from '../../fixtures/dav/calendar/setup';
import { APPLE_INVITATION, PLAIN, WEEKLY_DST } from '../../fixtures/ical/events';
import { smallMessage } from '../../fixtures/mail/service/originals';
import { BRIDGE_CARD } from '../../fixtures/vcard/cards';
import {
  append, expected, fetchSummaries, harness, imapLogin, logout, move, MOVE_CAPS, open, pinUuid, smtpSend, store, Tags, TRASH_UV, UV,
} from '../mail/helpers';

/** Today's keys (D1), pinned as literals: anything else written for the live account would be a new storage form. */
const TODAY_QUOTA_KEYS = new Set(['send', 'drafts', 'mail-updates', 'mail-trash', 'calendar-writes', 'contact-writes', 'deletes', 'imap-logins']);
const TODAY_LEASE_KINDS = new Set(['imap', 'smtp']);
const TODAY_CACHE_KEYS = new Set(['mail:folders', 'dav:caldav', 'dav:carddav']);

const CAPS_ON = {
  LIMIT_SEND_PER_DAY: '50', LIMIT_DRAFTS_PER_DAY: '50', LIMIT_MAIL_UPDATES_PER_DAY: '50', LIMIT_MAIL_TRASH_PER_DAY: '50',
  LIMIT_CALENDAR_WRITES_PER_DAY: '50', LIMIT_CONTACT_WRITES_PER_DAY: '50', LIMIT_DELETES_PER_DAY: '50',
};
const VARIANTS = [['no caps', {}], ['every cap set', CAPS_ON]] as const;

const seen = { quota: new Set<string>(), lease: new Set<string>(), cache: new Set<string>() };

/** Checks one fake's calls and returns the quota charges it made, in order (`method key [limit window]`). */
function audit(state: FakeState): string[] {
  expect(state.callCount('consumeQuotas')).toBe(0);
  const charges: string[] = [];
  for (const c of state.calls) {
    const a = c.args;
    if (c.method === 'consumeQuota') {
      expect(TODAY_QUOTA_KEYS.has(a[0] as string), String(a[0])).toBe(true);
      expect(a[3]).toBe(a[0] === 'imap-logins' ? 'minute' : 'utc-day');
      seen.quota.add(a[0] as string);
      if (a[0] !== 'imap-logins') charges.push(`consume ${String(a[0])} ${String(a[1])}/${String(a[2])}`);
    } else if (c.method === 'countQuota') {
      expect(TODAY_QUOTA_KEYS.has(a[0] as string) && a[0] !== 'imap-logins', String(a[0])).toBe(true);
      seen.quota.add(a[0] as string);
      charges.push(`count ${String(a[0])} ${String(a[1])}`);
    } else if (c.method === 'acquireLease' || c.method === 'releaseLease') {
      expect(TODAY_LEASE_KINDS.has(a[0] as string), String(a[0])).toBe(true);
      seen.lease.add(a[0] as string);
    } else if (c.method === 'cacheGet' || c.method === 'cachePut' || c.method === 'cacheDelete') {
      expect(TODAY_CACHE_KEYS.has(a[0] as string), String(a[0])).toBe(true);
      seen.cache.add(a[0] as string);
    }
  }
  return charges;
}

beforeEach(() => pinUuid());
afterEach(() => vi.restoreAllMocks());

const FRIEND = 'friend@example.org';
const DRAFTS_UV = 33;
const SENT_UV = 55;
const id = (uid: number, mailbox = 'INBOX', uv = UV): string => encodeMessageId(mailbox, uv, uid);

describe.each(VARIANTS)('mail write and send paths use only today\'s forms (%s)', (label, env) => {
  const capped = label !== 'no caps';
  const charge = (key: string, n: number): string => (capped ? `consume ${key} ${n}/50` : `count ${key} ${n}`);

  it('send (delivered)', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Status', body: 'All good.' };
    const m = expected('send', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 9 }), ...logout('a3')],
      smtpSend(m.bytes, [FRIEND])], { clock, env });
    expect((await createMailService(h.deps, h.sctx).send(req)).disposition).toBe('sent');
    expect(audit(h.state)).toEqual([charge('send', 1)]);
  });

  it('send (not allowlisted: saved as a draft)', async () => {
    const clock = new FakeClock();
    const req = { to: ['stranger@evil.example'], subject: 'x', body: 'y' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 5 }), ...logout('a3')]], { clock, env });
    expect(await createMailService(h.deps, h.sctx).send(req)).toMatchObject({ disposition: 'draft', gate: { reason: 'not_allowlisted' } });
    expect(audit(h.state)).toEqual([charge('drafts', 1)]);
  });

  it('saveDraft', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Plan', body: 'Draft body' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 4 }), ...logout('a3')]], { clock, env });
    await createMailService(h.deps, h.sctx).saveDraft(req);
    expect(audit(h.state)).toEqual([charge('drafts', 1)]);
  });

  it('update (flags) and update (trash: the existing double charge, mail-updates then mail-trash)', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...store(t.next(), [5], '+', '\\Seen'), ...logout(t.next()),
    ]], { env });
    await createMailService(h.deps, h.sctx).update({ ids: [id(5)], markRead: true });
    expect(audit(h.state)).toEqual([charge('mail-updates', 1)]);

    const t2 = new Tags();
    const h2 = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t2.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t2.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...move(t2.next(), [5], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }), ...logout(t2.next()),
    ]], { env });
    await createMailService(h2.deps, h2.sctx).update({ ids: [id(5)], trash: true });
    expect(audit(h2.state)).toEqual([charge('mail-updates', 1), charge('mail-trash', 1)]);
  });
});

describe.each(VARIANTS)('calendar write paths use only today\'s forms (%s)', (label, env) => {
  const capped = label !== 'no caps';
  const charge = (key: string): string => (capped ? `consume ${key} 1/50` : `count ${key} 1`);
  const when = { start: { dateTime: '2026-11-20T12:00Z' }, end: { dateTime: '2026-11-20T13:00Z' } };

  it('create, update, delete (instance and whole: the existing double charge, deletes then calendar-writes), respond', async () => {
    const bed = calendarBed({ env: { OWNER_TIMEZONE: 'Europe/Berlin', ...env } });
    await bed.svc.createEvent({ summary: 'Lunch', ...when, attendees: [{ email: FRIEND }, { email: 'x@evil.example' }] });
    expect(audit(bed.t.state)).toEqual([charge('calendar-writes')]);
    bed.t.state.calls.length = 0;

    const p = bed.seed(CAL.home, 'plain.ics', PLAIN);
    await bed.svc.updateEvent({ eventId: p.eventId, etag: p.etag, scope: 'all', changes: { summary: 'Gym (late)' } });
    expect(audit(bed.t.state)).toEqual([charge('calendar-writes')]);
    bed.t.state.calls.length = 0;

    const w = bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    await bed.svc.deleteEvent({ eventId: w.eventId, etag: w.etag, scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' });
    expect(audit(bed.t.state)).toEqual([charge('calendar-writes')]);
    bed.t.state.calls.length = 0;

    const q = bed.seed(CAL.home, 'plain2.ics', PLAIN.replace('UID:PLAIN-2', 'UID:PLAIN-3'));
    await bed.svc.deleteEvent({ eventId: q.eventId, etag: q.etag, scope: 'all' });
    expect(audit(bed.t.state)).toEqual([charge('deletes'), charge('calendar-writes')]);
    bed.t.state.calls.length = 0;

    const inv = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    await bed.svc.respond({ eventId: inv.eventId, etag: inv.etag, response: 'accepted' });
    expect(audit(bed.t.state)).toEqual([charge('calendar-writes')]);
  });
});

describe.each(VARIANTS)('contacts write paths use only today\'s forms (%s)', (label, env) => {
  const capped = label !== 'no caps';
  const charge = (key: string): string => (capped ? `consume ${key} 1/50` : `count ${key} 1`);
  const BOOK = '/123/carddavhome/card/';

  it('create, update and delete (the existing double charge, contact-writes then deletes)', async () => {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    const etag = dav.putResource(`${BOOK}BRIDGE.vcf`, BRIDGE_CARD);
    const t = createTestDeps({ dav, env });
    const svc = createContactsService(t.deps, t.sctx);
    await svc.upsert({ fields: { fullName: 'New Person', emails: [{ value: 'new@example.org', label: 'home' }] } });
    expect(audit(t.state)).toEqual([charge('contact-writes')]);
    t.state.calls.length = 0;
    const r = await svc.upsert({ id: encodePathId('c1', `${BOOK}BRIDGE.vcf`), etag, fields: { title: 'Engineer' } });
    expect(audit(t.state)).toEqual([charge('contact-writes')]);
    t.state.calls.length = 0;
    await svc.delete({ id: encodePathId('c1', `${BOOK}BRIDGE.vcf`), etag: r.etag! });
    expect(audit(t.state)).toEqual([charge('contact-writes'), charge('deletes')]);
  });
});

describe('coverage of the drive above', () => {
  it('exercised quota keys, lease kinds and cache keys of every kind', () => {
    expect([...seen.quota].sort()).toEqual([...TODAY_QUOTA_KEYS].sort());
    expect([...seen.lease].sort()).toEqual(['imap', 'smtp']);
    expect([...seen.cache].sort()).toEqual([...TODAY_CACHE_KEYS].sort());
  });
});
