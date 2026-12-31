// The iCloud identity set on the panel, down to the wire and the caches (Run 2, S5b; rule R13), end to end over the real egress,
// sessions, handles and DAV client: which names IMAP, SMTP, CalDAV and CardDAV sign in with, under the Worker secret and under the
// panel's password; that a value cached under one name is a miss under another; and that with nothing on the panel no request, no
// descriptor and no cached value differs from before the step. The connection check for the account `icloud` is at the end.
// The egress is built from the DEPLOYMENT's Config, as src/app.ts builds it (createProviderWorld). Fake names and passwords only.
import { describe, expect, it } from 'vitest';
import { createCalendarEntry } from '../../../src/categories/calendar/entry';
import { createContactsEntry } from '../../../src/categories/contacts/entry';
import { parseConfig } from '../../../src/core/config';
import { createEgress, type DavHttpRequest } from '../../../src/core/egress';
import type { Env } from '../../../src/core/env';
import { ICLOUD_PANEL_LOGIN, type PasswordOwner } from '../../../src/core/provider-endpoints';
import { accountPasswordRefOf, sealAccountPassword } from '../../../src/core/secrets';
import { icloudSessionAccount } from '../../../src/gateway/accounts';
import { runProviderCheck } from '../../../src/gateway/provider-check';
import { checkSmtp } from '../../../src/gateway/send';
import { withImapSession } from '../../../src/gateway/sessions/imap';
import type { BasicsItems } from '../../../src/settings/basics-doc';
import { FakeDav } from '../../fakes/fake-dav';
import { linkedEnvFor } from '../../fakes/fake-linked';
import { createProviderWorld, PANEL_ICLOUD_PASSWORD, providerSeed, type ProviderWorld } from '../../fakes/fake-providers';
import { FakeState } from '../../fakes/fake-state';
import { noNetworkConnect, TEST_PASSWORD, testEnv } from '../../fakes/test-deps';

/** The config file's names (test-deps TEST_VARS) and the panel's. */
const FILE = { address: 'owner@icloud.com', mailUser: 'owner@icloud.com', calendarUser: 'owner@example.com' };
const PANEL = { address: 'panel@icloud.com', mailUser: 'panel', calendarUser: 'id@example.net' };
const OTHER = { address: 'other@icloud.com', mailUser: 'other@icloud.com', calendarUser: 'other@icloud.com' };
const ICLOUD_HOSTS = ['caldav.icloud.com', 'p42-caldav.icloud.com', 'contacts.icloud.com', 'p42-contacts.icloud.com'];

function basics(over: Partial<BasicsItems>): Record<string, unknown> {
  return { basics: { minReader: 1, items: { icloud: null, folders: null, connections: null, timeZone: null, switches: {}, ...over } } };
}
const basic = (user: string, password: string): string => `Basic ${btoa(`${user}:${password}`)}`;

interface Bed { w: ProviderWorld; dav: FakeDav; seen: DavHttpRequest[] }

/** iCloud's servers accept only `names` with the password in use; `panel` decides whether the names are stored on the panel. */
async function bed(names: typeof FILE, o: { panel: boolean; password?: 'panel'; state?: FakeState; env?: Partial<Env>; items?: Partial<BasicsItems> }): Promise<Bed> {
  const password = o.password === 'panel' ? PANEL_ICLOUD_PASSWORD : TEST_PASSWORD;
  const dav = FakeDav.icloud({ user: names.calendarUser, password });
  dav.addCalendar(`${dav.calendarHomePath}home/`, { displayname: 'Home' });
  const w = await createProviderWorld({
    accounts: [],
    ...(o.panel || o.items !== undefined
      ? { sections: basics({ ...(o.panel ? { icloud: { ...names, aliases: [] } } : {}), ...o.items }) } : {}),
    ...(o.password === 'panel' ? { icloudPassword: PANEL_ICLOUD_PASSWORD } : {}),
    icloud: { seed: providerSeed(), password },
    dav: Object.fromEntries(ICLOUD_HOSTS.map((h) => [h, dav.fetch])),
    ...(o.state !== undefined ? { state: o.state } : {}),
    ...(o.env !== undefined ? { env: o.env } : {}),
  });
  w.icloud!.acceptOnly(names.mailUser, password);
  Object.assign(w.icloudSmtp!.o, { user: names.address });
  const seen: DavHttpRequest[] = [];
  const real = w.deps.egress;
  w.deps.egress = { ...real, davFetch: (req) => { seen.push(req); return real.davFetch(req); } };
  return { w, dav, seen };
}

async function useAll({ w }: Bed): Promise<void> {
  const account = icloudSessionAccount(w.deps);
  await withImapSession(w.deps, w.sctx, account, 'read', (s) => s.folders());
  await checkSmtp(w.deps, w.sctx, account!);
  expect((await createCalendarEntry(w.deps, w.sctx).listCalendars()).map((c) => c.name)).toEqual(['Home']);
  await createContactsEntry(w.deps, w.sctx).search({ limit: 1 });
}

describe('the names on the wire', () => {
  for (const password of [undefined, 'panel'] as const) {
    it(`the panel's names, with ${password === undefined ? 'the Worker secret' : 'the password stored on the panel'}`, async () => {
      const b = await bed(PANEL, { panel: true, ...(password !== undefined ? { password } : {}) });
      const pw = password === undefined ? TEST_PASSWORD : PANEL_ICLOUD_PASSWORD;
      expect(icloudSessionAccount(b.w.deps)).toMatchObject({ address: PANEL.address, imapUser: PANEL.mailUser, smtpUser: PANEL.address });
      await useAll(b);
      expect(b.w.icloudSmtp!.logins).toEqual([{ user: PANEL.address, ok: true }]);
      expect(b.w.fetches.length).toBeGreaterThan(0);
      expect([...new Set(b.w.fetches.map((f) => f.authorization))]).toEqual([basic(PANEL.calendarUser, pw)]);
      expect([...new Set(b.w.fetches.map((f) => f.host))].every((h) => ICLOUD_HOSTS.includes(h))).toBe(true);
      expect(b.seen.every((r) => r.icloudUser === PANEL.calendarUser)).toBe(true);
      expect(b.w.logs.join('\n')).not.toContain(pw);
    });
  }

  it('nothing on the panel: the file\'s names, and requests and descriptor without the new members', async () => {
    const b = await bed(FILE, { panel: false });
    const account = icloudSessionAccount(b.w.deps)!;
    expect(Object.keys(account).sort()).toEqual(['address', 'id', 'imapUser', 'maxLeases', 'overrides', 'secret', 'smtpUser', 'writable']);
    await useAll(b);
    expect([...new Set(b.w.fetches.map((f) => f.authorization))]).toEqual([basic(FILE.calendarUser, TEST_PASSWORD)]);
    expect(b.seen.length).toBeGreaterThan(0);
    for (const r of b.seen) for (const k of ['icloudUser', 'login']) expect(Object.hasOwn(r, k), k).toBe(false);
  });

  it('other panel values (a time zone, folder names) leave the names, the requests and the cached values alone', async () => {
    const b = await bed(FILE, { panel: false, items: { timeZone: 'Asia/Tokyo', folders: { sent: 'Bank' } } });
    await useAll(b);
    expect(b.seen.some((r) => Object.hasOwn(r, 'icloudUser'))).toBe(false);
    expect(await b.w.state.cacheGet('mail:folders')).toMatch(/^\{/);
    const roles = await withImapSession(b.w.deps, b.w.sctx, icloudSessionAccount(b.w.deps), 'read', async (s) => (await s.folders()).roles);
    expect(roles.sent).toBe('Bank');
  });

  it('a panel identity works where the config file has none', async () => {
    const b = await bed(PANEL, { panel: true, env: { MAIL_ADDRESS: undefined, DAV_USERNAME: undefined } });
    await useAll(b);
    expect([...new Set(b.w.fetches.map((f) => f.authorization))]).toEqual([basic(PANEL.calendarUser, TEST_PASSWORD)]);
  });
});

describe('what is cached under one name is a miss under another', () => {
  const KEYS = ['mail:folders', 'dav:caldav', 'dav:carddav'] as const;
  const lists = (b: Bed): number => b.w.icloud!.sent('LIST').length;
  /** Requests for the principal: a cached home needs none. */
  const discoveries = (b: Bed): number => b.w.fetches.filter((f) => new URL(f.url).pathname === '/').length;

  it('the file\'s name: unmarked values, as before; a panel name: marked with it; each change of name reads anew', async () => {
    const state = new FakeState();
    const first = await bed(FILE, { panel: false, state });
    await useAll(first);
    expect(lists(first)).toBeGreaterThan(0);
    expect(discoveries(first)).toBeGreaterThan(0);
    const plain = await Promise.all(KEYS.map((k) => state.cacheGet(k)));
    for (const v of plain) expect(v).toMatch(/^\{/);

    const same = await bed(FILE, { panel: false, state });
    await useAll(same);
    expect([lists(same), discoveries(same)]).toEqual([0, 0]);
    expect(await Promise.all(KEYS.map((k) => state.cacheGet(k)))).toEqual(plain);

    for (const names of [PANEL, OTHER, PANEL]) {
      const b = await bed(names, { panel: true, state });
      await useAll(b);
      expect(lists(b), names.mailUser).toBe(lists(first));
      expect(discoveries(b), names.calendarUser).toBe(discoveries(first));
      const [folders, cal, card] = await Promise.all(KEYS.map((k) => state.cacheGet(k)));
      expect(folders!.startsWith(`basics:${names.mailUser}\n{`)).toBe(true);
      for (const v of [cal, card]) expect(v!.startsWith(`basics:${names.calendarUser}\n{`)).toBe(true);
      const again = await bed(names, { panel: true, state });
      await useAll(again);
      expect([lists(again), discoveries(again)], `${names.mailUser} again`).toEqual([0, 0]);
    }

    // The file's name again (a removed panel value, PANEL_SETTINGS=off, or an older version): a marked value cannot be read as one.
    const back = await bed(FILE, { panel: false, state });
    await useAll(back);
    expect([lists(back), discoveries(back)]).toEqual([lists(first), discoveries(first)]);
    expect(await Promise.all(KEYS.map((k) => state.cacheGet(k)))).toEqual(plain);
  });
});

describe('the egress and the panel\'s name', () => {
  const OTHER_LOGIN: PasswordOwner = { account: 'second', endpoints: { ...ICLOUD_PANEL_LOGIN.endpoints, user: 'second@icloud.com' } };
  const request = (over: Partial<DavHttpRequest>): DavHttpRequest => ({
    service: 'caldav', method: 'PROPFIND', url: 'https://caldav.icloud.com/', timeoutMs: 1_000, maxResponseBytes: 10_000, ...over,
  });
  async function egress(over: Partial<Env> = {}) {
    const state = new FakeState();
    const env = testEnv({ ...linkedEnvFor(state), ...over });
    await state.secretPut(await accountPasswordRefOf(ICLOUD_PANEL_LOGIN), await sealAccountPassword(env, PANEL_ICLOUD_PASSWORD, ICLOUD_PANEL_LOGIN));
    const auth: (string | null)[] = [];
    const doFetch = (async (_u: unknown, init?: RequestInit) => {
      auth.push(new Headers(init?.headers).get('authorization'));
      return new Response('<d:multistatus xmlns:d="DAV:"/>', { status: 207 });
    }) as typeof fetch;
    return { auth, e: createEgress(env, parseConfig(env), { fetch: doFetch, connect: noNetworkConnect }) };
  }

  it('is refused with another account\'s login, and when it is not a normalized address; nothing is sent', async () => {
    const { e, auth } = await egress();
    await expect(e.davFetch(request({ icloudUser: 'panel@icloud.com', login: OTHER_LOGIN }))).rejects.toMatchObject({ code: 'internal' });
    for (const bad of ['Panel@icloud.com', 'panel', '', 'a:b', ' panel@icloud.com', 7 as unknown as string, null as unknown as string]) {
      await expect(e.davFetch(request({ icloudUser: bad })), String(bad)).rejects.toMatchObject({ code: 'internal' });
    }
    expect(auth).toEqual([]);
  });

  it('never changes where a request may go', async () => {
    const { e, auth } = await egress();
    await expect(e.davFetch(request({ icloudUser: 'panel@icloud.com', url: 'https://dav.example.net/' }))).rejects.toMatchObject({ code: 'internal' });
    expect(auth).toEqual([]);
  });

  it('one egress keeps the sign-ins of two names apart, and the name works without one in the file', async () => {
    const { e, auth } = await egress({ DAV_USERNAME: undefined });
    for (const icloudUser of ['a@icloud.com', 'b@icloud.com', 'a@icloud.com']) await e.davFetch(request({ icloudUser, login: ICLOUD_PANEL_LOGIN }));
    await e.davFetch(request({ icloudUser: 'a@icloud.com' }));
    expect(auth).toEqual([...['a', 'b', 'a'].map((n) => basic(`${n}@icloud.com`, PANEL_ICLOUD_PASSWORD)), basic('a@icloud.com', TEST_PASSWORD)]);
    await expect(e.davFetch(request({}))).rejects.toMatchObject({ code: 'disabled' });
    await expect(e.davFetch(request({ login: ICLOUD_PANEL_LOGIN }))).rejects.toMatchObject({ code: 'disabled' });
  });
});

describe('the connection check for iCloud', () => {
  it('signs in with the panel\'s names, drops the three cached values first, resets the breaker and changes nothing', async () => {
    const b = await bed(PANEL, { panel: true, password: 'panel' });
    await useAll(b);
    b.w.state.calls.length = 0;
    const before = b.w.fetches.length;
    const out = await runProviderCheck(b.w.deps, b.w.sctx, 'icloud');
    expect(out.map((c) => [c.service, c.ok])).toEqual([['imap', true], ['smtp', true], ['caldav', true], ['carddav', true]]);
    expect(out[0]!.folders!.find((f) => f.name === 'Trash')?.role).toBe('trash');
    expect(out[2]!.calendars!.map((c) => c.name)).toEqual(['Home']);
    expect(b.w.state.calls.filter((c) => c.method === 'cacheDelete').map((c) => c.args[0]).slice(0, 3)).toEqual(['dav:caldav', 'dav:carddav', 'mail:folders']);
    expect(b.w.state.calls[0]).toMatchObject({ method: 'resetCircuitFor', args: ['icloud'] });
    expect(b.w.fetches.slice(before).every((f) => f.method === 'PROPFIND')).toBe(true);
    expect(b.w.fetches.slice(before).some((f) => new URL(f.url).pathname === '/')).toBe(true);
    for (const verb of ['SELECT', 'APPEND', 'STORE', 'FETCH']) expect(b.w.icloud!.sent(verb), verb).toHaveLength(0);
    expect(b.w.icloudSmtp!.mails).toHaveLength(0);
  });

  it('works for the deployment\'s own values too', async () => {
    const b = await bed(FILE, { panel: false });
    expect((await runProviderCheck(b.w.deps, b.w.sctx, 'icloud')).every((c) => c.ok)).toBe(true);
  });

  it('a switched-off service is not contacted; without any password nothing is; without a name there is no check', async () => {
    const off = await bed(FILE, { panel: false, items: { switches: { 'mail.send': false, 'calendar.read': false } } });
    const out = await runProviderCheck(off.w.deps, off.w.sctx, 'icloud');
    expect(out.map((c) => [c.service, c.ok, c.problem?.code ?? null])).toEqual([
      ['imap', true, null], ['smtp', false, 'disabled'], ['caldav', false, 'disabled'], ['carddav', true, null]]);
    expect(off.w.icloudSmtp!.connections).toBe(0);
    expect(off.w.fetches.some((f) => f.host.includes('caldav'))).toBe(false);

    const none = await bed(FILE, { panel: false, env: { APPLE_APP_PASSWORD: undefined } });
    const missing = await runProviderCheck(none.w.deps, none.w.sctx, 'icloud');
    expect(missing.map((c) => c.problem?.reason)).toEqual(Array(4).fill('account_password_missing'));
    expect([none.w.connects.length, none.w.fetches.length]).toEqual([0, 0]);

    const nameless = await bed(FILE, { panel: false, env: { MAIL_ADDRESS: undefined, DAV_USERNAME: undefined } });
    await expect(runProviderCheck(nameless.w.deps, nameless.w.sctx, 'icloud')).rejects.toMatchObject({ code: 'disabled' });
  });
});
