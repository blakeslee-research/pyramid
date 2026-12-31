// S5a: calendars and contacts of an account at another provider, end to end: the real entries over accountDeps, the real
// handles, route checker, DAV client and egress (with its host rule and password from the login object), against the fake
// DAV server in two path shapes that are not iCloud's. Example names and fake passwords only.
import { describe, expect, it } from 'vitest';
import { createCalendarEntry } from '../../../src/categories/calendar/entry';
import { createContactsEntry } from '../../../src/categories/contacts/entry';
import { withSettings } from '../../../src/core/config';
import { BridgeError } from '../../../src/core/errors';
import { encodePathId } from '../../../src/core/ids';
import type { AppDeps } from '../../../src/core/context';
import { accountPasswordRefOf, sealAccountPassword } from '../../../src/core/secrets';
import { accountDeps } from '../../../src/gateway/accounts';
import { providerOwner, type ProviderAccountDef } from '../../../src/settings/provider-doc';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeState } from '../../fakes/fake-state';
import { createTestDeps, TEST_PASSWORD, testEnv, type TestDeps } from '../../fakes/test-deps';
import { panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';

const USER = 'owner';
const PASSWORD = 'fake-provider-pw-not-real';
const HOST = 'dav.example.net';

interface Bed { readonly t: TestDeps; readonly dav: FakeDav; readonly deps: AppDeps; readonly request: AppDeps }
interface BedOptions {
  readonly account?: Partial<ProviderAccountDef>;
  /** A state an earlier bed used (its caches and all), the DAV server's host and its user name. */
  readonly state?: FakeState;
  readonly host?: string;
  readonly user?: string;
  /** The password the panel stored; null: none stored. */
  readonly stored?: string | null;
  readonly book?: string | null;
}

async function bed(layout: 'nextcloud' | 'radicale', o: BedOptions = {}): Promise<Bed> {
  const user = o.user ?? USER;
  const host = o.host ?? HOST;
  const dav = FakeDav.generic(layout, { user, password: PASSWORD, calHost: host, cardHost: host });
  const server = { root: `https://${host}/`, hosts: [] as string[] };
  const def: ProviderAccountDef = {
    label: 'Example', kind: 'standard', tag: 'work', address: 'me@example.org', aliases: [], user, smtpUser: null,
    enabled: true, readOnly: false, draftOnly: false, mail: null,
    calendar: { ...server, ops: { read: true, write: true }, shared: [] },
    contacts: { ...server, ops: { read: true, write: true }, book: o.book ?? null },
    passwordRef: 'acct:work:000000000000', ...o.account,
  };
  const owner = providerOwner('work', def);
  def.passwordRef = await accountPasswordRefOf(owner);
  const state = o.state ?? new FakeState({ now: () => Date.now() });
  const STATE = { idFromName: () => ({}), get: () => state } as never;
  const stored = o.stored === undefined ? PASSWORD : o.stored;
  if (stored !== null) await state.secretPut(def.passwordRef, await sealAccountPassword(testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, STATE }), stored, owner));
  const t = createTestDeps({ dav, state, env: { LINKED_TOKEN_KEY: STRONG_KEY, STATE } });
  const providers = { minReader: 1, items: { accounts: { work: def }, icloudPassword: null } };
  const cfg = withSettings(t.cfg, panelSnapshot(panelDoc({ extra: { providers } })));
  const request: AppDeps = { ...t.deps, cfg };
  return { t, dav, request, deps: accountDeps(request, 'work') };
}

async function failure(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (!(e instanceof BridgeError)) throw e;
    return e.detail.reason === undefined ? e.code : `${e.code}:${e.detail.reason}`;
  }
  return 'ok';
}

const calendarsOf = (b: Bed) => createCalendarEntry(b.deps, b.t.sctx, 'work');
const contactsOf = (b: Bed) => createContactsEntry(b.deps, b.t.sctx, 'work');
const basic = `Basic ${btoa(`${USER}:${PASSWORD}`)}`;
const WHEN = { start: { dateTime: '2026-11-20T10:00:00Z' }, end: { dateTime: '2026-11-20T11:00:00Z' } };

describe('calendars of a provider account', () => {
  for (const layout of ['nextcloud', 'radicale'] as const) {
    it(`${layout}: discovery through .well-known, then create, read, change and delete an event; backups name the account`, async () => {
      const b = await bed(layout);
      const path = `${b.dav.calendarHomePath}work/`;
      b.dav.addCalendar(path, { displayname: 'Work' });
      const svc = calendarsOf(b);
      expect((await svc.listCalendars()).map((c) => [c.name, c.shared, c.writable])).toEqual([['Work', false, true]]);
      expect(b.dav.requests[0]!.path).toBe('/.well-known/caldav');
      const created = await svc.createEvent({ calendarId: encodePathId('k1', path), summary: 'Review', ...WHEN });
      const event = await svc.getEvent(created.eventId);
      const changed = await svc.updateEvent({ eventId: created.eventId, etag: event.etag!, scope: 'all', changes: { summary: 'Review 2' } });
      await svc.deleteEvent({ eventId: created.eventId, etag: changed.etag!, scope: 'all' });
      expect(b.t.state.backups.map((x) => [x.meta.op, x.meta.account])).toEqual([['update', 'work'], ['delete', 'work']]);
      // Every request went to the account's host, signed with the account's password and never with iCloud's.
      expect([...new Set(b.dav.requests.map((r) => r.host))]).toEqual([HOST]);
      expect(b.dav.requests.filter((r) => r.path !== '/.well-known/caldav').every((r) => r.headers.get('authorization') === basic)).toBe(true);
      expect(b.t.logs.join('\n')).not.toContain(PASSWORD);
    });
  }

  it('a calendar of another principal is shared and not writable until the owner lists it', async () => {
    const b = await bed('nextcloud');
    const path = `${b.dav.calendarHomePath}theirs/`;
    b.dav.addCalendar(path, { displayname: 'Theirs', props: { '{DAV:}owner': '<d:href>/remote.php/dav/principals/users/other/</d:href>' } });
    expect((await calendarsOf(b).listCalendars()).map((c) => [c.shared, c.writable])).toEqual([[true, false]]);
    expect(await failure(calendarsOf(b).createEvent({ calendarId: encodePathId('k1', path), summary: 'x', ...WHEN }))).not.toBe('ok');
    expect(b.dav.requestsFor('PUT')).toEqual([]);
  });

  it('the request\'s own deps (iCloud\'s identity) are refused for a provider account, before any request', async () => {
    const b = await bed('radicale');
    expect(await failure(createCalendarEntry(b.request, b.t.sctx, 'work').listCalendars())).not.toBe('ok');
    expect(b.dav.requests).toEqual([]);
  });

  it('and a provider account\'s deps run no call of iCloud\'s', async () => {
    const b = await bed('radicale');
    expect(await failure(createCalendarEntry(b.deps, b.t.sctx, 'icloud').listCalendars())).toBe('internal');
    expect(await failure(createContactsEntry(b.deps, b.t.sctx, 'icloud').books())).toBe('internal');
    expect(b.dav.requests).toEqual([]);
    expect(b.t.logs.join('\n')).toContain('account_mismatch');
  });
});

describe('a cached home is of one server, one user and one account of an id', () => {
  const discoveries = (b: Bed): number => b.dav.requests.filter((r) => r.path.startsWith('/.well-known/')).length;
  const use = async (b: Bed): Promise<void> => {
    await calendarsOf(b).listCalendars();
    await contactsOf(b).books();
    await contactsOf(b).search({ limit: 1 });
  };

  it('another user, another host, or the id used again: discovered anew; nothing changed: the cache is used', async () => {
    const state = new FakeState({ now: () => Date.now() });
    const first = await bed('radicale', { state });
    await use(first);
    expect(discoveries(first)).toBe(2);
    const same = await bed('radicale', { state });
    await use(same);
    expect(discoveries(same)).toBe(0);
    // Each differs from the one before it: the user; then the server; then the id is added again as it first was.
    for (const next of [{ user: 'bob' }, { user: 'bob', host: 'dav2.example.net' }, {}]) {
      const b = await bed('radicale', { state, ...next });
      await use(b);
      expect(discoveries(b), JSON.stringify(next)).toBe(2);
      expect([...new Set(b.dav.requests.map((r) => r.host))]).toEqual([next.host ?? HOST]);
    }
  });

  it('a value stored without the account\'s mark is not used', async () => {
    const state = new FakeState({ now: () => Date.now() });
    await state.cachePut('c:work:caldav:dav:caldav' as never,
      JSON.stringify({ v: 1, origin: `https://${HOST}`, principalPath: '/alice/', homePath: '/alice/', collectionPath: null }), 3600);
    const b = await bed('radicale', { state });
    await calendarsOf(b).listCalendars();
    expect(discoveries(b)).toBe(1);
    expect(b.dav.requests.some((r) => r.path.startsWith('/alice/'))).toBe(false);
  });
});

describe('discovery and redirects stay on the account\'s hosts', () => {
  const principalOn = (href: string): string => '<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/</d:href><d:propstat><d:prop>'
    + `<d:current-user-principal><d:href>${href}</d:href></d:current-user-principal></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`;

  it('a redirect to another host is refused and nothing is sent there', async () => {
    const b = await bed('radicale');
    b.dav.redirect({ path: '/', to: 'https://elsewhere.example.com/', status: 301 });
    expect(await failure(calendarsOf(b).listCalendars())).toBe('upstream_unavailable:redirect_rejected');
    expect(b.dav.requests.some((r) => r.host !== HOST)).toBe(false);
  });

  it('a principal on another host is discovery_invalid and nothing is sent there; an extra host of the account is followed', async () => {
    const refused = await bed('radicale');
    refused.dav.fixture('PROPFIND', '/', principalOn('https://other.example.com/owner/'));
    expect(await failure(calendarsOf(refused).listCalendars())).toBe('upstream_unavailable:discovery_invalid');
    expect(refused.dav.requests.some((r) => r.host !== HOST)).toBe(false);

    const extra = await bed('radicale', { account: { calendar: { root: `https://${HOST}/`, hosts: ['p1.example.net'], ops: { read: true, write: true }, shared: [] } } });
    extra.dav.fixture('PROPFIND', '/', principalOn('https://p1.example.net/owner/'));
    await calendarsOf(extra).listCalendars();
    expect(extra.dav.requests.some((r) => r.host === 'p1.example.net')).toBe(true);
  });

  it('no stored password: disabled, and no request at all', async () => {
    const b = await bed('radicale', { stored: null });
    expect(await failure(calendarsOf(b).listCalendars())).toBe('disabled:account_password_missing');
    expect(b.dav.requests).toEqual([]);
  });

  it('a refused password is not tried again on the plain root', async () => {
    const b = await bed('radicale', { stored: 'another-fake-pw-not-real' });
    expect(await failure(calendarsOf(b).listCalendars())).toBe('upstream_auth_failed');
    // .well-known, the redirect it answered, and the 401 there: the root is not asked a second time.
    expect(b.dav.requests.map((r) => r.path)).toEqual(['/.well-known/caldav', '/']);
  });
});

describe('contacts of a provider account', () => {
  for (const layout of ['nextcloud', 'radicale'] as const) {
    it(`${layout}: create, search, read, change and delete a contact`, async () => {
      const b = await bed(layout);
      const svc = contactsOf(b);
      const made = await svc.upsert({ fields: { given: 'Ada', family: 'Example', emails: [{ value: 'ada@example.org', label: 'work' }] } });
      expect((await svc.search({ limit: 10 })).items.map((c) => c.fullName)).toEqual(['Ada Example']);
      const card = await svc.get(made.id);
      const changed = await svc.upsert({ id: made.id, etag: card.etag!, fields: { title: 'Engineer' } });
      await svc.delete({ id: made.id, etag: changed.etag! });
      expect(b.t.state.backups.map((x) => [x.meta.op, x.meta.account])).toEqual([['update', 'work'], ['delete', 'work']]);
      expect([...new Set(b.dav.requests.map((r) => r.host))]).toEqual([HOST]);
    });
  }

  it('books(): every address book of the home, the used one marked; the owner\'s choice is where contacts are read and made', async () => {
    const plain = await bed('nextcloud');
    const second = `${plain.dav.cardHomePath}second/`;
    plain.dav.addCollection(second, { displayname: 'Second' }, 'addressbook');
    expect(await contactsOf(plain).books()).toEqual([
      { path: plain.dav.addressBookPath, name: 'Contacts', chosen: true }, { path: second, name: 'Second', chosen: false },
    ]);

    const chosen = await bed('nextcloud', { book: second });
    chosen.dav.addCollection(second, { displayname: 'Second' }, 'addressbook');
    expect((await contactsOf(chosen).books()).map((x) => x.chosen)).toEqual([false, true]);
    await contactsOf(chosen).upsert({ fields: { given: 'Bo', family: 'Example' } });
    expect(chosen.dav.requestsFor('PUT').every((r) => r.path.startsWith(second))).toBe(true);
  });
});

describe('the account\'s own identity, never iCloud\'s', () => {
  it('an event with attendees: the organizer is the account\'s address, the gate is the usual one, nothing of iCloud is sent', async () => {
    const b = await bed('nextcloud');
    const path = `${b.dav.calendarHomePath}work/`;
    b.dav.addCalendar(path, { displayname: 'Work' });
    const svc = calendarsOf(b);
    const allowed = await svc.createEvent({ calendarId: encodePathId('k1', path), summary: 'a', ...WHEN, attendees: [{ email: 'friend@example.org' }] });
    expect(allowed.gate).toEqual({ decision: 'allow', attendees: ['friend@example.org'] });
    const stripped = await svc.createEvent({ calendarId: encodePathId('k1', path), summary: 'b', ...WHEN, attendees: [{ email: 'stranger@example.com' }] });
    expect(stripped.gate).toEqual({ decision: 'stripped', removed: ['stranger@example.com'] });
    expect(b.dav.requestsFor('PUT')[0]!.body).toContain('ORGANIZER:mailto:me@example.org');
    const sent = b.dav.requests.map((r) => `${r.host}${r.path} ${r.headers.get('authorization') ?? ''} ${r.body}`).join('\n');
    expect(sent).not.toContain('owner@icloud.com');
    expect(sent).not.toContain('icloud.com');
    expect(sent).not.toContain(btoa(`owner@example.com:${TEST_PASSWORD}`));
  });
});
