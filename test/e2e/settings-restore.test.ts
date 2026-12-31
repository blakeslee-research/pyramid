// S5b: the Settings page, the iCloud settings on the panel, the settings download and the restore, end to end. The real
// Worker entry, owner panel (with the passkey), settings store, sealed secrets, BridgeState Durable Object, MCP handler,
// tool layer, categories, connectors, sessions and egress; only the servers are fakes: IMAP, SMTP and DAV for iCloud and
// for one account at another provider, and one web service.
//   nothing set → moved to the panel → switches → an iCloud identity of the panel's → download → restore and undo →
//   a restore on a deployment that holds none of the secrets → files that are refused.
//
// The owner's connection check runs in the Worker's own egress, whose sockets are `cloudflare:sockets`: mocked here, so that
// they reach the same fakes as the tool layer's. Example names and obviously fake passwords only.
import { runInDurableObject } from 'cloudflare:test';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { ConnectFn } from '../../src/core/egress';
import type { Env } from '../../src/core/env';
import { STATE_OBJECT_NAME } from '../../src/core/state';
import { canonicalJson } from '../../src/settings/doc';
import { resetSettingsCache } from '../../src/settings/store';
import type { BridgeState } from '../../src/state/bridge-state';
import { FakeDav } from '../fakes/fake-dav';
import { DAV_HOST, FakeSmtp, MAIL_HOST, PROVIDER_ADDRESS, PROVIDER_PASSWORD, providerBox, providerMessage, providerSeed, SMTP_HOST } from '../fakes/fake-providers';
import { FAKE_WEB_KEY, FakeWeb, webJson } from '../fakes/fake-web';
import { ICLOUD_CAPABILITIES, PROVIDER_GREETING, ScriptedImapServer } from '../kit/scripted-imap-server';
import { Browser, confirmChange, formFieldsFor, ownerHtml, planChange, unescapeHtml, type Owner } from '../unit/auth/helpers';
import {
  addWebTool, applyEdit, b64u, captureConsole, confirmRestore, connect, downloadSettings, E2E_LINK_KEY, enterApp, enveloped, errorOf,
  fanout, G_APP_CLIENT, G_APP_SECRET, installSeam, locationOf, McpClient, msgId, OWNER, pageText, plainResult, removeSeam, SETUP_TOKEN,
  TEST_PASSWORD, undoRevision, uploadSettings, webTextArg, World, type ConsoleCapture, type RestorePage, type ToolResult,
} from './helpers';

const sockets = vi.hoisted(() => ({ connect: null as null | ((address: unknown, options: unknown) => unknown) }));
vi.mock('cloudflare:sockets', () => ({
  connect: (address: unknown, options: unknown) => {
    if (sockets.connect === null) throw new Error('e2e: a socket with no fake server');
    return sockets.connect(address, options);
  },
}));

let quiet: ConsoleCapture | null = null;
beforeAll(() => { installSeam(); });
afterAll(() => { removeSeam(); });
afterEach(() => {
  quiet?.restore();
  quiet = null;
  sockets.connect = null;
  resetSettingsCache();
});

const ACCOUNT = 'work-mail';
const SETTINGS = '/owner/settings';
const ICLOUD_PAGE = '/owner/account?id=icloud';
const PANEL_PASSWORD = 'abcd-efgh-ijkl-mnop';
/** On the OUTBOUND_ALLOWLIST of the e2e config. */
const FRIEND = 'friend@example.org';

/** The names iCloud is used with: the config file's (vitest.e2e.config.ts) and the ones typed on the panel. */
interface Names { address: string; mailUser: string; calendarUser: string }
const FILE_NAMES: Names = { address: OWNER, mailUser: OWNER, calendarUser: 'owner@example.com' };
const PANEL_NAMES: Names = { address: 'sender.panel@icloud.com', mailUser: 'panel.signin', calendarUser: 'panel.dav@example.com' };
const IDENTITY_FORM = { edit: 'basics-icloud', ...PANEL_NAMES, aliases: '' };

const ADD_ACCOUNT: Record<string, string> = {
  edit: 'provider-put', id: '', create: '1', part: '', choice: 'other', label: 'Work mail', tag: 'work', address: PROVIDER_ADDRESS,
  user: '', secret: PROVIDER_PASSWORD, mail: '1', calendar: '1', contacts: '1', imapHost: MAIL_HOST, smtpHost: SMTP_HOST, smtpPort: '465',
  calendarRoot: DAV_HOST, contactsRoot: DAV_HOST,
};

const PLACE = {
  name: 'place_info', description: 'Looks up a place by city name.', url: 'https://api.example.com/v1/places/{city}',
  ...webTextArg('city', 'The city to look up'),
};

/** iCloud's INBOX: one message nobody hides, and one for each of three mail filter rules. */
const INBOX = {
  plain: { uid: 1, subject: 'From the orchard', from: 'Pal <pal@friends.example>' },
  always: { uid: 2, subject: 'Never shown', from: 'News <news@always.example>', domain: 'always.example' },
  bank: { uid: 3, subject: 'Your statement', from: 'Teller <teller@bank.example>', domain: 'bank.example' },
  later: { uid: 4, subject: 'Offers', from: 'Deals <deals@later.example>', domain: 'later.example' },
} as const;

// ---------------------------------------------------------------------------------------------------------------------
// The world

interface Ctx {
  w: World; owner: Owner; mcp: McpClient; web: FakeWeb;
  icloud: ScriptedImapServer; icloudSmtp: FakeSmtp;
  imap: ScriptedImapServer; smtp: FakeSmtp;
}

/** The iCloud DAV fake's one accepted login. */
function davLogin(w: World, user: string, password: string): void {
  Object.assign((w.dav as unknown as { opts: { user: string; password: string } }).opts, { user, password });
}

async function setup(env: Partial<Env> = {}): Promise<Ctx> {
  quiet?.restore();
  quiet = captureConsole();
  const w = await World.create({ env: { LINKED_TOKEN_KEY: E2E_LINK_KEY, ...env } });
  const icloud = new ScriptedImapServer({
    capabilities: ICLOUD_CAPABILITIES,
    canaries: [],
    mailboxes: [
      providerBox('INBOX', 1001, Object.values(INBOX).map((m) => providerMessage(m.uid, m.subject, { from: m.from, to: OWNER }))),
      providerBox('Sent Messages', 1002), providerBox('Drafts', 1003), providerBox('Deleted Messages', 1004), providerBox('Junk', 1005),
      providerBox('Archive', 1006),
    ],
  });
  icloud.acceptOnly(FILE_NAMES.mailUser, TEST_PASSWORD);
  davLogin(w, FILE_NAMES.calendarUser, TEST_PASSWORD);
  const imap = new ScriptedImapServer(providerSeed());
  imap.setGreeting(PROVIDER_GREETING);
  imap.acceptOnly(PROVIDER_ADDRESS, PROVIDER_PASSWORD);
  const smtp = new FakeSmtp({ user: PROVIDER_ADDRESS, password: PROVIDER_PASSWORD });
  const dav = FakeDav.generic('nextcloud', { user: PROVIDER_ADDRESS, password: PROVIDER_PASSWORD });
  dav.addCalendar(`${dav.calendarHomePath}personal/`, { displayname: 'Personal' });
  const web = new FakeWeb();
  w.web = web;
  const c: Ctx = { w, web, icloud, icloudSmtp: new FakeSmtp({ user: FILE_NAMES.address, password: TEST_PASSWORD }), imap, smtp } as Ctx;

  const socket: ConnectFn = (address, options) => {
    const opened = (s: FakeSmtp): ReturnType<ConnectFn> => s.open(options.secureTransport === 'on') as unknown as ReturnType<ConnectFn>;
    if (address.hostname === 'imap.mail.me.com') return c.icloud.connect(address, options);
    if (address.hostname === 'smtp.mail.me.com') return opened(c.icloudSmtp);
    if (address.hostname === MAIL_HOST) return c.imap.connect(address, options);
    if (address.hostname === SMTP_HOST) return opened(c.smtp);
    throw new Error(`e2e: unexpected socket to ${address.hostname}:${address.port}`);
  };
  /** Every mail host, and every DAV host of iCloud (the Worker's own egress, the connection check, reaches them here). */
  const hosts = new (class extends Set<string> {
    override has(host: string): boolean {
      return host.endsWith('.icloud.com') || ['imap.mail.me.com', 'smtp.mail.me.com', MAIL_HOST, SMTP_HOST, DAV_HOST].includes(host);
    }
  })();
  w.providers = {
    hosts,
    connect: socket,
    fetch: async (input, init) => {
      const host = new URL(input instanceof Request ? input.url : String(input)).hostname;
      return host === DAV_HOST ? dav.fetch(input, init) : w.dav.fetch(input, init);
    },
  };
  sockets.connect = socket as never;
  await w.state().cacheDelete('mail:folders');   // the servers' own LIST, not the harness's primed folder names
  const session = await connect(w);
  c.owner = session.owner;
  c.mcp = new McpClient(w, session.tokens.access_token);
  return c;
}

async function addAccount(c: Ctx): Promise<void> {
  const plan = await planChange(c.owner.browser, '/owner/provider-account?new=1&choice=other', ADD_ACCOUNT);
  expect(plan.res.status, plan.html.slice(0, 600)).toBe(200);
  const res = await confirmChange(c.owner.browser, plan, { auth: c.owner.auth, secret: PROVIDER_PASSWORD });
  expect(locationOf(res)).toBe(`/owner/provider-account?id=${ACCOUNT}&notice=settings-applied`);
}

/** A change through the ordinary plan and apply routes, which must be saved; says whether it asked for the passkey. */
async function change(c: Ctx, page: string, fields: Record<string, string>, secret?: string): Promise<{ passkey: boolean }> {
  const { plan, res } = await applyEdit(c.owner, page, fields, secret === undefined ? {} : { secret });
  expect(res.status, `${fields.edit}: ${(await res.clone().text()).slice(0, 600)}`).toBe(303);
  return { passkey: plan.stepUp !== null };
}

const setSwitch = (c: Ctx, name: string, on: boolean): Promise<{ passkey: boolean }> =>
  change(c, SETTINGS, { edit: 'basics-switch', switch: name, on: on ? '1' : '0' });

const stubOf = (w: World): DurableObjectStub<BridgeState> =>
  w.env.STATE.get(w.env.STATE.idFromName(STATE_OBJECT_NAME)) as unknown as DurableObjectStub<BridgeState>;

/** The per-minute sign-in counters are cleared first (a test makes more calls than the owner does in a minute). */
async function ready(c: Ctx): Promise<void> {
  c.w.activate();
  await runInDurableObject(stubOf(c.w), (_i, state) => { state.storage.sql.exec("DELETE FROM quotas WHERE key LIKE 'imap-logins%'"); });
}
async function call(c: Ctx, name: string, args: Record<string, unknown> = {}): Promise<ToolResult> {
  await ready(c);
  return c.mcp.call(name, args);
}
const listed = async (c: Ctx): Promise<string[]> => { await ready(c); return c.mcp.listTools(); };

/** The answer to a call of a tool that is not listed: the protocol's, not a tool result. */
async function unlisted(c: Ctx, name: string, args: Record<string, unknown>): Promise<string> {
  await ready(c);
  const r = await c.mcp.modern('tools/call', { name, arguments: args });
  return JSON.stringify(r.msg);
}

const subjects = (r: ToolResult): string[] => fanout(r).items.map((m: { subject: { text: string } }) => m.subject.text).sort();
const inbox = async (c: Ctx): Promise<string[]> => subjects(await call(c, 'mail_search', { accounts: ['icloud'] }));
const providerInbox = `m2.${ACCOUNT}.${b64u(`${b64u('INBOX')}.11.1`)}`;

async function storedDoc(c: Ctx): Promise<string> {
  const head = await c.w.state().settingsGet(-1);
  if ('unchanged' in head || head.doc === null) throw new Error('nothing stored');
  return canonicalJson(JSON.parse(head.doc));
}
const revision = async (c: Ctx): Promise<number> => (await c.w.state().settingsGet(-1)).rev;

async function download(c: Ctx): Promise<string> {
  const res = await downloadSettings(c.owner);
  expect(res.status).toBe(200);
  return res.text();
}

async function checkPage(c: Ctx, file: string): Promise<RestorePage> {
  const page = await uploadSettings(c.w, c.owner, file);
  expect(page.res.status, page.html.slice(0, 900)).toBe(200);
  expect(page.stepUp).not.toBeNull();   // a restore always asks for the passkey
  return page;
}

async function restore(c: Ctx, page: RestorePage): Promise<void> {
  const res = await confirmRestore(c.w, c.owner, page);
  expect(res.status, (await res.clone().text()).slice(0, 900)).toBe(303);
  expect(locationOf(res)).toMatch(/^\/owner\/settings\?notice=settings-applied(-tools)?$/);
}

const unescape = unescapeHtml;
/** account_info without the two things every call moves: the clock and the time of the last good sign-in. */
const withoutTimes = (info: unknown): unknown => JSON.parse(JSON.stringify(info, (k, v: unknown) => (['now', 'nowLocal', 'lastOkAt'].includes(k) ? undefined : v)));
/** The entries of one of the check page's two lists: each heading with its items. */
function warnings(html: string, id: 'restore-looser' | 'restore-tighter'): { text: string; items: string }[] {
  const from = html.indexOf(`id="${id}"`);
  const list = html.slice(from, html.indexOf('<h2>', from));
  return [...list.matchAll(/<div data-restore-warning><p>(.*?)<\/p>(.*?)<\/div>/gs)].map((m) => ({ text: unescape(m[1]!), items: unescape(m[2]!) }));
}

/** The `Still needed` list of the Settings page. */
async function needed(c: Ctx): Promise<string[]> {
  const html = await ownerHtml(c.owner.browser, SETTINGS);
  const list = /<ul id="still-needed">(.*?)<\/ul>/s.exec(html)?.[1] ?? '';
  return [...list.matchAll(/<a href="[^"]*">(.*?)<\/a>/g)].map((m) => unescape(m[1]!));
}

/** Removes the mail filter rule for `domain` with its row's button. */
async function removeRule(c: Ctx, domain: string): Promise<{ passkey: boolean }> {
  const html = await ownerHtml(c.owner.browser, '/owner/mail-filter');
  const row = html.split('<li data-rule=').map((r) => r.split('</li>')[0]!).find((r) => r.includes(domain) && r.includes('mf-rule-remove'));
  const fields = Object.fromEntries([...(row ?? '').matchAll(/name="(edit|account|index|digest)" value="([^"]*)"/g)].map((m) => [m[1]!, m[2]!]));
  return change(c, '/owner/mail-filter', fields);
}

const addRule = (c: Ctx, domain: string): Promise<{ passkey: boolean }> =>
  change(c, '/owner/mail-filter', { edit: 'mf-rule-add', account: '*', kind: 'domain', value: domain, effect: 'block', field: '' });

// ---------------------------------------------------------------------------------------------------------------------

describe('with nothing set on the panel, and moving the settings there', () => {
  it('leaves the tool list, account_info and iCloud reads as they were', async () => {
    const c = await setup();
    const snapshot = async (): Promise<unknown> => {
      await ready(c);
      return {
        tools: await c.mcp.toolDefs(),
        info: withoutTimes(plainResult(await call(c, 'account_info'))),
        mail: await inbox(c),
        calendars: fanout(await call(c, 'calendar_list_calendars', { accounts: ['icloud'] })).items,
      };
    };
    const before = await snapshot();
    expect(c.icloud.logins.map((l) => l.user)).toContain(FILE_NAMES.mailUser);
    expect(await ownerHtml(c.owner.browser, SETTINGS)).toContain('id="move-note"');

    expect((await change(c, SETTINGS, { edit: 'basics-copy' })).passkey).toBe(true);
    const basics = (JSON.parse(await storedDoc(c)) as { sections: { basics: { items: Record<string, unknown> } } }).sections.basics.items;
    expect(basics.icloud).toMatchObject({ address: FILE_NAMES.address, calendarUser: FILE_NAMES.calendarUser });
    expect(Object.keys(basics.switches as object)).toHaveLength(7);
    expect(await ownerHtml(c.owner.browser, SETTINGS)).toContain('id="moved-all"');
    expect(await snapshot()).toEqual(before);
    expect(c.icloud.logins.every((l) => l.ok && l.user === FILE_NAMES.mailUser)).toBe(true);
  });
});

describe('the seven switches', () => {
  it('off without the passkey, refused for every account; on again only with it', async () => {
    const c = await setup();
    await addAccount(c);
    const all = await listed(c);
    const window = { start: { date: '2026-11-01' }, end: { date: '2026-12-01' } };
    const send = (account: string): Record<string, unknown> => ({ account, to: [FRIEND], subject: 'Hello', body: 'Hello there.' });

    for (const name of ['mail.send', 'calendar.read', 'contacts.read']) expect((await setSwitch(c, name, false)).passkey, name).toBe(false);
    const off = await listed(c);
    expect(all.filter((t) => !off.includes(t))).toEqual(['mail_send', 'calendar_list_calendars', 'calendar_list_events',
      'calendar_get_event', 'contacts_search', 'contacts_get']);
    const contacted = [c.icloud.logins.length, c.icloudSmtp.logins.length, c.imap.logins.length, c.smtp.logins.length, c.w.dav.requests.length];
    for (const account of ['icloud', ACCOUNT]) {
      expect(await unlisted(c, 'mail_send', send(account)), account).toMatch(/not found/i);
      expect(await unlisted(c, 'calendar_list_events', { ...window, accounts: [account] }), account).toMatch(/not found/i);
      expect(await unlisted(c, 'contacts_search', { accounts: [account] }), account).toMatch(/not found/i);
    }
    expect([c.icloud.logins.length, c.icloudSmtp.logins.length, c.imap.logins.length, c.smtp.logins.length, c.w.dav.requests.length]).toEqual(contacted);
    expect(await inbox(c)).toContain(INBOX.plain.subject);   // reading mail has its own switch

    // On again: a check page that asks for the passkey, and without the answer nothing is saved.
    const rev = await revision(c);
    const plan = await planChange(c.owner.browser, SETTINGS, { edit: 'basics-switch', switch: 'mail.send', on: '1' });
    expect([plan.direction, plan.stepUp !== null]).toEqual(['widen', true]);
    expect((await confirmChange(c.owner.browser, plan)).status).not.toBe(303);
    expect(await revision(c)).toBe(rev);
    for (const name of ['mail.send', 'calendar.read', 'contacts.read']) expect((await setSwitch(c, name, true)).passkey, name).toBe(true);
    expect(await listed(c)).toEqual(all);
    for (const account of ['icloud', ACCOUNT]) {
      expect(enveloped(await call(c, 'mail_send', send(account))).result, account).toMatchObject({ disposition: expect.stringMatching(/sent|draft/) });
    }
  });

  it('a switch the config file holds off stays off, whatever is posted', async () => {
    const c = await setup({ CAP_MAIL_SEND: 'false' });
    const html = await ownerHtml(c.owner.browser, SETTINGS);
    const row = html.split('<tr').find((r) => r.includes('data-switch="mail.send"'))!;
    expect(row).toContain('data-on="0"');
    expect(row).toContain('Held off by the config file');
    expect(row).not.toContain('name="on" value="1"');
    expect(await listed(c)).not.toContain('mail_send');

    // Posted all the same (the page offers no button): it takes the passkey and is stored, and has no effect.
    const plan = await planChange(c.owner.browser, SETTINGS, { edit: 'basics-switch', switch: 'mail.send', on: '1' });
    expect([plan.res.status, plan.direction, plan.stepUp !== null]).toEqual([200, 'widen', true]);
    expect((await confirmChange(c.owner.browser, plan, { auth: c.owner.auth })).status).toBe(303);
    expect(JSON.parse(await storedDoc(c)).sections.basics.items.switches).toEqual({ 'mail.send': true });
    expect(await ownerHtml(c.owner.browser, SETTINGS)).toContain('Held off by the config file');
    expect(await listed(c)).not.toContain('mail_send');
    expect(await unlisted(c, 'mail_send', { account: 'icloud', to: [FRIEND], subject: 's', body: 'b' })).toMatch(/not found/i);
    expect(c.icloudSmtp.logins).toEqual([]);
  });
});

describe('an iCloud identity set on the panel', () => {
  it('is on the wire for IMAP, SMTP and DAV, and the config file\'s again once taken back; nothing cached crosses over', async () => {
    const c = await setup();
    const use = async (who: Names): Promise<void> => {
      c.icloud.acceptOnly(who.mailUser, TEST_PASSWORD);
      c.icloudSmtp = new FakeSmtp({ user: who.address, password: TEST_PASSWORD });
      davLogin(c.w, who.calendarUser, TEST_PASSWORD);
      const before = { imap: c.icloud.logins.length, list: c.icloud.sent('LIST').length, dav: c.w.dav.requests.length };

      expect(fanout(await call(c, 'calendar_list_calendars', { accounts: ['icloud'] })).partial).toBe(false);
      expect(fanout(await call(c, 'contacts_search', { accounts: ['icloud'] })).partial).toBe(false);
      expect(await inbox(c)).toContain(INBOX.plain.subject);
      const sent = enveloped(await call(c, 'mail_send', { account: 'icloud', to: [FRIEND], subject: 'Hi', body: 'Hi.' })).result;
      expect(sent).toMatchObject({ disposition: 'sent' });

      const logins = c.icloud.logins.slice(before.imap);
      expect(new Set(logins.map((l) => `${l.user} ${l.ok}`))).toEqual(new Set([`${who.mailUser} true`]));
      expect(c.icloudSmtp.logins).toEqual([{ user: who.address, ok: true }]);
      expect(c.icloudSmtp.mails.map((m) => m.from)).toEqual([who.address]);
      expect(c.icloudSmtp.mails[0]!.data).toContain(who.address);
      const dav = c.w.dav.requests.slice(before.dav);
      expect(new Set(dav.map((r) => atob((r.headers.get('authorization') ?? '').replace(/^Basic /, ''))))).toEqual(new Set([`${who.calendarUser}:${TEST_PASSWORD}`]));
      // What was cached under the other name is not used: the folders are listed and both homes discovered again.
      expect(c.icloud.sent('LIST').length).toBeGreaterThan(before.list);
      for (const host of [/caldav\.icloud\.com$/, /contacts\.icloud\.com$/]) {
        expect(dav.some((r) => r.method === 'PROPFIND' && host.test(r.host) && r.path === '/'), String(host)).toBe(true);
      }
    };

    await use(FILE_NAMES);
    expect((await change(c, ICLOUD_PAGE, IDENTITY_FORM)).passkey).toBe(true);
    await use(PANEL_NAMES);

    // The connection check signs in with the panel's names too, through the Worker's own egress.
    const before = { imap: c.icloud.logins.length, dav: c.w.dav.requests.length, mails: c.icloudSmtp.mails.length };
    const fields = formFieldsFor(await ownerHtml(c.owner.browser, ICLOUD_PAGE), '/owner/provider-account/check');
    await ready(c);
    const checked = await c.owner.browser.postForm('/owner/provider-account/check', fields);
    expect(checked.status).toBe(200);
    const found = await checked.text();
    for (const service of ['imap', 'smtp', 'caldav', 'carddav']) expect(found, service).toContain(`data-check="${service}"`);
    expect(found).not.toContain('data-ok="0"');
    expect(c.icloud.logins.slice(before.imap).map((l) => l.user)).toContain(PANEL_NAMES.mailUser);
    expect(c.icloudSmtp.mails.length).toBe(before.mails);
    expect(c.w.dav.requests.slice(before.dav).every((r) => r.method === 'PROPFIND' || r.method === 'REPORT')).toBe(true);

    expect((await change(c, ICLOUD_PAGE, { edit: 'basics-file', part: 'icloud' })).passkey).toBe(true);
    await use(FILE_NAMES);
  });
});

describe('the settings file', () => {
  it('has the documented form, holds no password, key, sign-in or secret name, and is refused to another site', async () => {
    const c = await setup();
    await addAccount(c);
    await enterApp(c.owner, { provider: 'google', label: 'Work Google', clientId: G_APP_CLIENT, secret: G_APP_SECRET });
    await addWebTool(c.owner, { ...PLACE, auth: 'bearer' }, FAKE_WEB_KEY);
    await change(c, ICLOUD_PAGE, { edit: 'icloud-password', secret: PANEL_PASSWORD }, PANEL_PASSWORD);
    await change(c, SETTINGS, { edit: 'basics-copy' });

    const res = await downloadSettings(c.owner);
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Disposition')).toMatch(/^attachment; filename="pyramid-settings-\d{4}-\d{2}-\d{2}\.json"$/);
    expect(res.headers.get('Content-Type')).toBe('application/json; charset=utf-8');
    expect([res.headers.get('Cache-Control'), res.headers.get('X-Content-Type-Options'), res.headers.get('X-Frame-Options')]).toEqual(['no-store', 'nosniff', 'DENY']);
    expect(res.headers.get('Content-Security-Policy')).toBe("default-src 'none'; sandbox");
    const text = await res.text();
    const file = JSON.parse(text) as { covers: string[]; sections: Record<string, unknown>; needs: { kind: string }[]; from: unknown; mark: string };
    expect(Object.keys(file)).toEqual(['format', 'version', 'about', 'exportedAt', 'from', 'covers', 'sections', 'needs', 'mark']);
    expect(file).toMatchObject({ format: 'pyramid-settings', version: 1 });
    expect(file.from).toEqual({ hostname: 'bridge.test', revision: await revision(c) });
    expect(file.mark).toMatch(/^[0-9a-f]{64}$/);
    for (const name of ['basics', 'providers', 'web', 'apps']) {
      expect(file.covers).toContain(name);
      expect(Object.keys(file.sections)).toContain(name);
    }
    expect(file.needs.map((n) => n.kind).sort()).toEqual(['account-password', 'app-secret', 'icloud-password', 'web-key']);
    for (const canary of [PROVIDER_PASSWORD, PANEL_PASSWORD, TEST_PASSWORD, FAKE_WEB_KEY, G_APP_SECRET, E2E_LINK_KEY, SETUP_TOKEN]) {
      expect(text).not.toContain(canary);
      expect(text).not.toContain(btoa(canary));
    }
    expect(text).not.toMatch(/secretRef|keyRef|passwordRef/);
    expect(text).not.toMatch(/(acct|tool|app):[A-Za-z0-9_.-]+:[0-9a-f]{12}/);

    const fromElsewhere: Record<string, string>[] = [{ 'Sec-Fetch-Site': 'cross-site' }, { 'Sec-Fetch-Site': 'same-site' }, { Origin: 'https://evil.example' }];
    for (const headers of fromElsewhere) {
      const refused = await downloadSettings(c.owner, headers);
      expect(refused.status, JSON.stringify(headers)).toBe(403);
      expect(await refused.text()).not.toContain('pyramid-settings');
    }
    const stranger = await new Browser(c.w.auth).get('/owner/settings/download');
    expect([stranger.status, locationOf(stranger)]).toEqual([303, '/owner/login']);
    expect(quiet!.lines.join('\n')).not.toContain(PROVIDER_ADDRESS);
  });
});

describe('a restore', () => {
  it('shows what gets looser, replaces everything as one change, and Undo returns exactly what was there', async () => {
    const c = await setup();
    await addRule(c, INBOX.always.domain);
    await addRule(c, INBOX.bank.domain);
    const { id: kept } = await addWebTool(c.owner, { ...PLACE, auth: 'bearer' }, FAKE_WEB_KEY);
    await change(c, SETTINGS, { edit: 'basics-copy' });
    const subjectsNow = async (hidden: (keyof typeof INBOX)[]): Promise<void> => {
      const shown = (Object.keys(INBOX) as (keyof typeof INBOX)[]).filter((k) => !hidden.includes(k));
      expect(await inbox(c)).toEqual(shown.map((k) => INBOX[k].subject).sort());
      for (const k of hidden) expect(errorOf(await call(c, 'mail_get', { id: msgId(INBOX[k].uid, 'INBOX', 1001) })).code, k).toBe('not_found');
    };
    await subjectsNow(['always', 'bank']);
    const file = await download(c);
    const downloaded = await storedDoc(c);
    const toolsThen = await listed(c);

    // Several things change: a rule goes and another comes, the web tool goes and another comes, calendars stop being read.
    expect((await removeRule(c, INBOX.bank.domain)).passkey).toBe(true);
    await addRule(c, INBOX.later.domain);
    expect((await applyEdit(c.owner, `/owner/web-tool?id=${kept}`, { edit: 'web-remove', id: kept })).res.status).toBe(303);
    await addWebTool(c.owner, { ...PLACE, name: 'second_info', url: 'https://tasks.example.org/v1/tasks/{city}' });
    await setSwitch(c, 'calendar.read', false);
    await subjectsNow(['always', 'later']);
    const changed = await storedDoc(c);
    const toolsNow = await listed(c);
    const rev = await revision(c);

    const page = await checkPage(c, file);
    expect(page.html).toContain('data-mark="own"');
    const looser = warnings(page.html, 'restore-looser');
    expect(looser[0]!.text).toContain('Mail filter rules that are removed');
    expect(looser[0]!.items).toContain(INBOX.later.domain);
    expect(looser[0]!.items).not.toContain(INBOX.always.domain);
    const red = looser.map((w) => `${w.text} ${w.items}`).join('\n');
    expect(red).toMatch(/Web tools added[^\n]*place_info/);
    expect(red).toContain('api.example.com');
    expect(red).toMatch(/Switched on:[^\n]*calendar/i);
    const tighter = warnings(page.html, 'restore-tighter').map((w) => `${w.text} ${w.items}`).join('\n');
    expect(tighter).toContain(INBOX.bank.domain);
    expect(tighter).toContain('second_info');
    expect(page.html).toContain('The stored key of the web tool');
    expect(page.html).not.toContain(FAKE_WEB_KEY);

    // Checking changed nothing, and neither does confirming without the passkey.
    expect(await storedDoc(c)).toBe(changed);
    await subjectsNow(['always', 'later']);
    const unanswered = await confirmRestore(c.w, c.owner, page, { passkey: false });
    expect(unanswered.status).not.toBe(303);
    expect(await revision(c)).toBe(rev);

    await restore(c, await checkPage(c, file));
    expect(await revision(c)).toBe(rev + 1);
    expect(await storedDoc(c)).toBe(downloaded);
    await subjectsNow(['always', 'bank']);
    expect(await listed(c)).toEqual(toolsThen);
    c.web.reply(webJson(200, { ok: true }));
    enveloped(await call(c, 'place_info', { city: 'Turku' }));
    expect(c.web.requests[c.web.requests.length - 1]!.headers.get('Authorization')).toBe(`Bearer ${FAKE_WEB_KEY}`);
    expect(await pageText(c.owner, '/owner/changes')).toContain('Restore settings from a file made');

    expect((await undoRevision(c.owner, rev + 1)).status).toBe(303);
    expect(await storedDoc(c)).toBe(changed);
    await subjectsNow(['always', 'later']);
    expect(await listed(c)).toEqual(toolsNow);
  });

  it('on a deployment without the secrets: each is shown as needed and refused until it is typed', async () => {
    const a = await setup();
    await addAccount(a);
    const app = await enterApp(a.owner, { provider: 'google', label: 'Work Google', clientId: G_APP_CLIENT, secret: G_APP_SECRET });
    const { id: tool } = await addWebTool(a.owner, { ...PLACE, auth: 'bearer' }, FAKE_WEB_KEY);
    await change(a, ICLOUD_PAGE, { edit: 'icloud-password', secret: PANEL_PASSWORD }, PANEL_PASSWORD);
    const file = await download(a);

    resetSettingsCache();
    const b = await setup({ LINKED_TOKEN_KEY: `other-${E2E_LINK_KEY}` });
    const page = await checkPage(b, file);
    expect(page.html).toContain('data-mark="other"');
    for (const word of ['Password needed for the account “Work mail” (work-mail)', 'Key needed for the web tool “place_info”',
      'Client secret needed for the provider app “Work Google” (google)', 'The iCloud app-specific password is needed']) expect(unescape(page.html)).toContain(word);
    const looser = warnings(page.html, 'restore-looser').map((w) => `${w.text} ${w.items}`).join('\n');
    expect(looser).toContain(MAIL_HOST);
    expect(looser).toContain('place_info');
    await restore(b, page);

    const still = await needed(b);
    expect(still).toHaveLength(4);
    for (const word of ['Work mail', 'place_info', 'Work Google', 'iCloud']) expect(still.join('\n')).toContain(word);

    // The account, iCloud and the tool are refused; no server is asked.
    const contacted = (): number[] => [b.icloud.logins.length, b.imap.logins.length, b.w.dav.requests.length, b.web.requests.length];
    const quietly = contacted();
    for (const [name, args] of [['mail_get', { id: providerInbox }], ['mail_get', { id: msgId(1, 'INBOX', 1001) }]] as const) {
      expect(errorOf(await call(b, name, args))).toMatchObject({ code: 'disabled', reason: 'account_password_missing' });
    }
    expect(await listed(b)).toContain('place_info');
    expect(errorOf(await call(b, 'place_info', { city: 'Turku' }))).toMatchObject({ code: 'disabled', reason: 'web_key_missing' });
    expect(contacted()).toEqual(quietly);

    await change(b, `/owner/provider-account?id=${ACCOUNT}`, { ...ADD_ACCOUNT, id: ACCOUNT, create: '0' }, PROVIDER_PASSWORD);
    await change(b, ICLOUD_PAGE, { edit: 'icloud-password', secret: PANEL_PASSWORD }, PANEL_PASSWORD);
    await change(b, `/owner/web-tool?id=${tool}`, {
      edit: 'web-put', id: tool, create: '0', method: 'GET', effect: '', body: '', auth: 'bearer', authUsername: '', authHeader: '', authQuery: '',
      dailyLimit: '100', perMinute: '', maxChars: '', enabled: '1', ...PLACE, secret: FAKE_WEB_KEY,
    }, FAKE_WEB_KEY);
    await change(b, '/owner/apps', { edit: 'app-put', app, provider: 'google', label: 'Work Google', clientId: G_APP_CLIENT, secret: G_APP_SECRET }, G_APP_SECRET);
    expect(await needed(b)).toEqual([]);

    b.icloud.acceptOnly(FILE_NAMES.mailUser, PANEL_PASSWORD);
    davLogin(b.w, FILE_NAMES.calendarUser, PANEL_PASSWORD);
    expect(enveloped(await call(b, 'mail_get', { id: providerInbox })).result.body.text).toContain('Body of Lunch');
    expect(await inbox(b)).toContain(INBOX.plain.subject);
    b.web.reply(webJson(200, { ok: true }));
    enveloped(await call(b, 'place_info', { city: 'Turku' }));
  });

  it('refuses a file it cannot trust, and one changed between the check and the confirmation', async () => {
    const c = await setup();
    await addAccount(c);
    await change(c, SETTINGS, { edit: 'basics-timezone', timeZone: 'Europe/Helsinki' });
    const file = await download(c);
    await change(c, SETTINGS, { edit: 'basics-timezone', timeZone: 'Europe/Lisbon' });
    const [doc, rev] = [await storedDoc(c), await revision(c)];

    type File = { version: number; covers: string[]; sections: Record<string, any> };
    const edited = (f: (x: File) => void): string => {
      const x = JSON.parse(file) as File;
      f(x);
      return JSON.stringify(x);
    };
    const refusals: [string, string, string][] = [
      ['not JSON', 'HOSTILEMARKER is not JSON', 'The file is not JSON, so it is not a settings file.'],
      ['newer', edited((x) => { x.version = 2; }), 'This file was made by a newer version of Pyramid. Restore it on that version.'],
      ['unknown section', edited((x) => { x.covers.push('HOSTILEMARKER'); x.sections.HOSTILEMARKER = {}; }), 'This file holds settings this version of Pyramid does not know'],
      ['secret reference', edited((x) => { x.sections.providers.accounts[ACCOUNT].passwordRef = `acct:${ACCOUNT}:000000000000`; }), 'The file names a stored secret, which no settings file may do.'],
    ];
    for (const [name, content, words] of refusals) {
      const page = await uploadSettings(c.w, c.owner, content);
      expect(page.res.status, name).toBe(422);
      expect(unescape(page.html), name).toContain(words);
      expect(page.html, name).toContain('id="settings-refused"');
      expect(page.html, name).not.toContain('HOSTILEMARKER');
      expect(page.fields, name).toEqual({});
    }
    expect([await storedDoc(c), await revision(c)]).toEqual([doc, rev]);

    // Changed after the check page: the passkey answer was for other settings, so a new check page, and nothing saved.
    const page = await checkPage(c, file);
    const other = page.fields.file!.replace('Europe/Helsinki', 'Europe/Dublin');
    expect(other).not.toBe(page.fields.file);
    const res = await confirmRestore(c.w, c.owner, page, { file: other });
    expect(res.status).not.toBe(303);
    expect(unescape(await res.text())).toContain('Europe/Dublin');
    expect([await storedDoc(c), await revision(c)]).toEqual([doc, rev]);

    await restore(c, await checkPage(c, file));
    expect(plainResult(await call(c, 'account_info')).ownerTimeZone).toBe('Europe/Helsinki');
  });
});
