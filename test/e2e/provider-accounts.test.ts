// S5a: accounts at other providers, end to end. The real Worker entry, owner panel (with the passkey), settings store, sealed
// passwords, BridgeState Durable Object, MCP handler, tool layer, generic connectors, sessions and egress; only the servers
// are fakes: one IMAP, one SMTP and one DAV server (not iCloud's path shapes) for the provider account, and the scripted
// IMAP server and FakeDav for iCloud.
//   add on the panel → check the connection → listed in a new session → mail, calendar and contacts through the tools →
//   the mail filter → the send list → switched off → the iCloud password set on the panel and taken back.
//
// The owner's connection check runs in the Worker's own egress, whose sockets are `cloudflare:sockets`: mocked here, so that
// they reach the same fakes as the tool layer's. Example names and obviously fake passwords only.
import { runInDurableObject } from 'cloudflare:test';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { providerSwitchFields } from '../../src/auth/pages';
import type { ConnectFn } from '../../src/core/egress';
import type { Env } from '../../src/core/env';
import { STATE_OBJECT_NAME } from '../../src/core/state';
import type { BridgeState } from '../../src/state/bridge-state';
import { FakeDav } from '../fakes/fake-dav';
import { DAV_HOST, FakeSmtp, MAIL_HOST, PROVIDER_ADDRESS, PROVIDER_PASSWORD, providerBox, providerMessage, providerSeed, SMTP_HOST } from '../fakes/fake-providers';
import { PLAIN } from '../fixtures/ical/events';
import { ICLOUD_CAPABILITIES, PROVIDER_GREETING, ScriptedImapServer } from '../kit/scripted-imap-server';
import { confirmChange, formFieldsFor, ownerHtml, planChange, type Owner, type PlanPage } from '../unit/auth/helpers';
import {
  applyEdit, b64u, captureConsole, connect, E2E_LINK_KEY, enveloped, errorOf, fanout, installSeam, locationOf, McpClient, OWNER, pageText,
  removeSeam, TEST_PASSWORD, textOf, World, type ConsoleCapture, type ToolResult,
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
});

const ID = 'work-mail';
const PAGE = `/owner/provider-account?id=${ID}`;
const ICLOUD_PAGE = '/owner/account?id=icloud';
const PANEL_PASSWORD = 'abcd-efgh-ijkl-mnop';
const LISTED_LATER = 'carol@friends.example';

/** The add form, as the owner fills it in for "Other". */
const ADD: Record<string, string> = {
  edit: 'provider-put', id: '', create: '1', part: '', choice: 'other', label: 'Work mail', tag: 'work', address: PROVIDER_ADDRESS,
  user: '', secret: PROVIDER_PASSWORD, mail: '1', calendar: '1', contacts: '1', imapHost: MAIL_HOST, smtpHost: SMTP_HOST, smtpPort: '465',
  calendarRoot: DAV_HOST, contactsRoot: DAV_HOST,
};

const CARD = 'BEGIN:VCARD\r\nVERSION:3.0\r\nUID:e2e-nora\r\nFN:Nora Provider\r\nN:Provider;Nora;;;\r\nEMAIL;TYPE=INTERNET:nora@friends.example\r\nEND:VCARD\r\n';

// ---------------------------------------------------------------------------------------------------------------------
// The world

interface Ctx {
  w: World; owner: Owner; mcp: McpClient;
  imap: ScriptedImapServer; smtp: FakeSmtp; dav: FakeDav; icloud: ScriptedImapServer;
  /** `user:password` of every request the provider's DAV server got. */
  davLogins: string[];
  calendarPath: string;
}

async function setup(env: Partial<Env> = {}): Promise<Ctx> {
  quiet = captureConsole();
  const w = await World.create({ env: { LINKED_TOKEN_KEY: E2E_LINK_KEY, ...env } });
  const imap = new ScriptedImapServer(providerSeed({
    mailboxes: [
      providerBox('INBOX', 11, [providerMessage(1, 'Lunch'), providerMessage(2, 'Your letter', { from: 'Teller <teller@bank.example>' })]),
      providerBox('Sent', 12, [], ['\\HasNoChildren', '\\Sent']),
      providerBox('Drafts', 13, [], ['\\HasNoChildren', '\\Drafts']),
      providerBox('Trash', 14, [], ['\\HasNoChildren', '\\Trash']),
      providerBox('Spam', 15, [], ['\\HasNoChildren', '\\Junk']),
      providerBox('Archive', 16, [], ['\\HasNoChildren', '\\Archive']),
      providerBox('Private', 17, [providerMessage(1, 'Household sums')]),
    ],
  }));
  imap.setGreeting(PROVIDER_GREETING);
  imap.acceptOnly(PROVIDER_ADDRESS, PROVIDER_PASSWORD);
  const smtp = new FakeSmtp({ user: PROVIDER_ADDRESS, password: PROVIDER_PASSWORD });
  const dav = FakeDav.generic('nextcloud', { user: PROVIDER_ADDRESS, password: PROVIDER_PASSWORD });
  const calendarPath = `${dav.calendarHomePath}personal/`;
  dav.addCalendar(calendarPath, { displayname: 'Personal' });
  dav.putResource(`${calendarPath}gym.ics`, PLAIN);
  dav.putResource(`${dav.addressBookPath}nora.vcf`, CARD);
  const icloud = new ScriptedImapServer({
    capabilities: ICLOUD_CAPABILITIES,
    canaries: [],
    mailboxes: [providerBox('INBOX', 1001, [providerMessage(1, 'From the orchard', { to: OWNER })]), providerBox('Sent Messages', 1002), providerBox('Drafts', 1003)],
  });
  icloud.acceptOnly(OWNER, TEST_PASSWORD);

  const davLogins: string[] = [];
  const socket: ConnectFn = (address, options) => {
    if (address.hostname === 'imap.mail.me.com' && address.port === 993) return icloud.connect(address, options);
    if (address.hostname === MAIL_HOST && address.port === 993) return imap.connect(address, options);
    if (address.hostname === SMTP_HOST && address.port === 465) return smtp.open(options.secureTransport === 'on') as unknown as ReturnType<ConnectFn>;
    throw new Error(`e2e: unexpected socket to ${address.hostname}:${address.port}`);
  };
  w.providers = {
    hosts: new Set(['imap.mail.me.com', MAIL_HOST, SMTP_HOST, DAV_HOST]),
    connect: socket,
    fetch: async (input, init) => {
      const basic = new Headers(init?.headers).get('authorization')?.replace(/^Basic /, '') ?? '';
      davLogins.push(atob(basic));
      return dav.fetch(input, init);
    },
  };
  sockets.connect = socket as never;
  await w.state().cacheDelete('mail:folders');   // the servers' own LIST, not the harness's primed folder names
  const c = await connect(w);
  return { w, owner: c.owner, mcp: new McpClient(w, c.tokens.access_token), imap, smtp, dav, icloud, davLogins, calendarPath };
}

/** Adds the account through the panel routes: the form, the check page, the passkey and the password typed again. */
async function addAccount(c: Ctx): Promise<PlanPage> {
  const plan = await planChange(c.owner.browser, '/owner/provider-account?new=1&choice=other', ADD);
  expect(plan.res.status, plan.html.slice(0, 600)).toBe(200);
  expect(plan.direction).toBe('widen');
  expect(plan.stepUp).not.toBeNull();
  const res = await confirmChange(c.owner.browser, plan, { auth: c.owner.auth, secret: PROVIDER_PASSWORD });
  expect(locationOf(res)).toBe(`${PAGE}&notice=settings-applied`);
  return plan;
}

const stubOf = (w: World): DurableObjectStub<BridgeState> =>
  w.env.STATE.get(w.env.STATE.idFromName(STATE_OBJECT_NAME)) as unknown as DurableObjectStub<BridgeState>;

/** A tool call; the per-minute sign-in counter is cleared first (a test makes more calls than the owner does in a minute). */
async function call(c: Ctx, name: string, args: Record<string, unknown> = {}): Promise<ToolResult> {
  c.w.activate();
  await runInDurableObject(stubOf(c.w), (_i, state) => { state.storage.sql.exec("DELETE FROM quotas WHERE key LIKE 'imap-logins%'"); });
  return c.mcp.call(name, args);
}

const subjects = (r: ToolResult): string[] => fanout(r).items.map((m: { subject: { text: string } }) => m.subject.text).sort();
/** The id of a message of the provider account, in the tools' second format. */
const providerId = (mailbox: string, uidValidity: number, uid: number): string => `m2.${ID}.${b64u(`${b64u(mailbox)}.${uidValidity}.${uid}`)}`;
/** An error without its per-request id: what two requests that must not be told apart are compared by. */
function shape(r: ToolResult): Record<string, unknown> {
  const { correlationId: _cid, ...rest } = errorOf(r);
  return rest;
}

const accountRows = async (c: Ctx): Promise<any[]> => {
  return enveloped(await call(c, 'accounts_list')).result.accounts as any[];
};

// ---------------------------------------------------------------------------------------------------------------------

describe('an account at another provider', () => {
  it('added on the panel, checked, listed in a new session, and read and written in each category', async () => {
    const c = await setup();
    expect((await accountRows(c)).map((a) => a.account)).toEqual(['icloud']);

    const plan = await addAccount(c);
    expect(plan.html).not.toContain(PROVIDER_PASSWORD);
    expect(c.davLogins).toEqual([]);                 // saving contacts no server
    expect(c.imap.logins.length).toBe(0);
    expect(await pageText(c.owner, '/owner/accounts')).toContain('Work mail');

    // "Check the connection": every service signs in and lists, nothing is read or written.
    const fields = formFieldsFor(await ownerHtml(c.owner.browser, PAGE), '/owner/provider-account/check');
    const checked = await c.owner.browser.postForm('/owner/provider-account/check', fields);
    expect(checked.status).toBe(200);
    const found = await checked.text();
    for (const service of ['imap', 'smtp', 'caldav', 'carddav']) expect(found, service).toContain(`data-check="${service}"`);
    expect(found).not.toContain('data-ok="0"');
    for (const word of ['INBOX', 'Sent', 'Personal', 'Contacts']) expect(found).toContain(word);
    expect(found).not.toContain(PROVIDER_PASSWORD);
    expect(c.smtp.logins).toEqual([{ user: PROVIDER_ADDRESS, ok: true }]);
    expect(c.smtp.mails).toEqual([]);
    expect(c.dav.requests.filter((r) => r.method === 'PUT' || r.method === 'DELETE')).toEqual([]);

    // A new session lists the account.
    const rows = await accountRows(c);
    expect(rows.map((a) => a.account)).toEqual(['icloud', ID]);
    expect(JSON.stringify(rows)).not.toContain(PROVIDER_PASSWORD);

    // Mail: a search covers both mailboxes, a message is read, a draft is saved.
    expect(subjects(await call(c, 'mail_search', {}))).toEqual(['From the orchard', 'Lunch', 'Your letter']);
    const found1 = fanout(await call(c, 'mail_search', { accounts: [ID] })).items as { id: string; subject: { text: string } }[];
    const lunch = found1.find((m) => m.subject.text === 'Lunch')!;
    expect(lunch.id).toBe(providerId('INBOX', 11, 1));
    expect(enveloped(await call(c, 'mail_get', { id: lunch.id })).result.body.text).toContain('Body of Lunch');
    const draft = enveloped(await call(c, 'mail_draft', { account: ID, to: [LISTED_LATER], subject: 'A note', body: 'Later.' })).result;
    expect(draft.draftId).toMatch(new RegExp(`^m2\\.${ID}\\.`));

    // Calendar: the event is listed, and one is created on the provider's server.
    const window = { start: { date: '2026-11-01' }, end: { date: '2026-12-01' } };
    const events = fanout(await call(c, 'calendar_list_events', { ...window, accounts: [ID] })).items as { summary: { text: string } }[];
    expect(events.map((e) => e.summary.text)).toContain('Gym');
    const cals = fanout(await call(c, 'calendar_list_calendars', { accounts: [ID] })).items as { id: string; name: string }[];
    const personal = cals.find((x) => x.name === 'Personal')!;
    enveloped(await call(c, 'calendar_create_event', {
      account: ID, calendarId: personal.id, summary: 'Planning', start: { date: '2026-11-20' }, end: { date: '2026-11-21' },
    }));
    const puts = c.dav.requests.filter((r) => r.method === 'PUT');
    expect(puts.map((r) => [r.host, r.path.startsWith(c.calendarPath)])).toEqual([[DAV_HOST, true]]);

    // Contacts.
    const people = fanout(await call(c, 'contacts_search', { query: 'Nora' })).items as { id: string; fullName: string }[];
    expect(people.map((p) => [p.fullName, p.id.startsWith(`c2.${ID}.`)])).toEqual([['Nora Provider', true]]);

    // Every request to the provider carried the account's own login; iCloud's password never left for it.
    expect(new Set(c.davLogins)).toEqual(new Set([`${PROVIDER_ADDRESS}:${PROVIDER_PASSWORD}`]));
    expect(c.w.dav.requests.every((r) => r.host.endsWith('icloud.com'))).toBe(true);
    expect(quiet!.lines.join('\n')).not.toContain(PROVIDER_PASSWORD);
    expect(JSON.stringify(await c.w.state().listAudit(100))).not.toContain(PROVIDER_PASSWORD);
  });

  it('the mail filter: what a sender rule and a folder rule hide answers as if it did not exist', async () => {
    const c = await setup();
    await addAccount(c);
    const letter = providerId('INBOX', 11, 2);
    const sums = providerId('Private', 17, 1);
    // Before the rules, all of it is there.
    expect(subjects(await call(c, 'mail_search', { accounts: [ID] }))).toEqual(['Lunch', 'Your letter']);
    expect(subjects(await call(c, 'mail_search', { accounts: [ID], folder: 'Private' }))).toEqual(['Household sums']);
    enveloped(await call(c, 'mail_get', { id: letter }));
    enveloped(await call(c, 'mail_get', { id: sums }));

    const page = `/owner/mail-filter?account=${ID}`;
    // The account follows the settings for all accounts until it is given its own.
    expect((await applyEdit(c.owner, page, { edit: 'mf-own', account: ID })).res.status).toBe(303);
    for (const [kind, value] of [['domain', 'bank.example'], ['folder', 'Private']] as const) {
      const { plan, res } = await applyEdit(c.owner, page, { edit: 'mf-rule-add', account: ID, kind, value, effect: 'block', field: '' });
      expect(plan.direction).toBe('narrow');
      expect(res.status, (await res.clone().text()).slice(0, 400)).toBe(303);
    }

    expect(subjects(await call(c, 'mail_search', { accounts: [ID] }))).toEqual(['Lunch']);
    expect(subjects(await call(c, 'mail_search', {}))).toEqual(['From the orchard', 'Lunch']);
    const folders = fanout(await call(c, 'mail_list_folders', { accounts: [ID] })).items as { name: string }[];
    expect(folders.map((f) => f.name)).toContain('INBOX');
    expect(folders.map((f) => f.name)).not.toContain('Private');
    // By id and by folder name: exactly the answer of something that is not there. A hidden message answers as a missing
    // one; a message of a hidden folder answers as one of a folder that does not exist.
    const missing = shape(await call(c, 'mail_get', { id: providerId('INBOX', 11, 999) }));
    expect(shape(await call(c, 'mail_get', { id: letter }))).toEqual(missing);
    const noFolder = shape(await call(c, 'mail_get', { id: providerId('Nowhere', 17, 1) }));
    expect(shape(await call(c, 'mail_get', { id: sums }))).toEqual(noFolder);
    expect([missing.code, noFolder.code]).toEqual(['not_found', 'not_found']);
    const absent = await call(c, 'mail_search', { accounts: [ID], folder: 'Nowhere' });
    const hidden = await call(c, 'mail_search', { accounts: [ID], folder: 'Private' });
    expect(shape(hidden)).toEqual(shape(absent));
    expect(shape(hidden).code).toBe('not_found');
  });

  it('a send is a draft until the recipient is listed; switched off without the passkey, the tools refuse it', async () => {
    // Without the deployment's recipient ceiling (OUTBOUND_ALLOWLIST), so the panel's lists alone decide.
    const c = await setup({ OUTBOUND_ALLOWLIST: undefined });
    await addAccount(c);
    const message = { account: ID, to: [LISTED_LATER], subject: 'Hello', body: 'Hello there.' };
    const first = enveloped(await call(c, 'mail_send', message)).result;
    expect(first).toMatchObject({ disposition: 'draft', gate: { decision: 'draft' } });
    expect(c.smtp.mails).toEqual([]);

    const listed = await applyEdit(c.owner, '/owner/policy', { edit: 'allow-add', scope: 'global', addresses: LISTED_LATER });
    expect(listed.plan.stepUp).not.toBeNull();
    expect(listed.res.status).toBe(303);
    const second = enveloped(await call(c, 'mail_send', message)).result;
    expect(second).toMatchObject({ disposition: 'sent', gate: { decision: 'send', recipients: [LISTED_LATER] } });
    expect(c.smtp.mails.map((m) => [m.user, m.from, m.recipients])).toEqual([[PROVIDER_ADDRESS, PROVIDER_ADDRESS, [LISTED_LATER]]]);

    const on = {
      enabled: true, readOnly: false, draftOnly: false, mail: { read: true, write: true, send: true },
      calendar: { read: true, write: true }, contacts: { read: true, write: true },
    };
    const off = await applyEdit(c.owner, PAGE, { edit: 'account-switches', account: ID, ...providerSwitchFields(on, false) });
    expect(off.plan.direction).toBe('narrow');
    expect(off.plan.stepUp).toBeNull();
    expect(off.res.status).toBe(303);
    const logins = [c.imap.logins.length, c.smtp.logins.length, c.davLogins.length];
    for (const [name, args] of [
      ['mail_search', { accounts: [ID] }], ['mail_get', { id: providerId('INBOX', 11, 1) }], ['mail_send', message],
      ['calendar_list_events', { start: { date: '2026-11-01' }, end: { date: '2026-12-01' }, accounts: [ID] }],
      ['contacts_search', { accounts: [ID] }],
    ] as const) {
      // Switched off is not offered: the tools answer as for an account that does not exist.
      expect(errorOf(await call(c, name, args)), name).toMatchObject({ code: 'invalid_input', reason: 'unknown_account' });
    }
    expect(subjects(await call(c, 'mail_search', {}))).toEqual(['From the orchard']);
    expect([c.imap.logins.length, c.smtp.logins.length, c.davLogins.length]).toEqual(logins);   // nothing was contacted
  });
});

describe('the iCloud password on the panel', () => {
  it('is used by iCloud calls once set with the passkey, and the deployment\'s again once taken back', async () => {
    const c = await setup();
    const davPassword = (password: string): void => { (c.w.dav as unknown as { opts: { password: string } }).opts.password = password; };
    const icloudLogins = (): string[] => c.w.dav.requests.map((r) => atob((r.headers.get('authorization') ?? '').replace(/^Basic /, '')));
    const reads = async (password: string): Promise<void> => {
      davPassword(password);
      c.icloud.acceptOnly(OWNER, password);
      const before = c.w.dav.requests.length;
      expect(fanout(await call(c, 'calendar_list_calendars', { accounts: ['icloud'] })).partial).toBe(false);
      expect(subjects(await call(c, 'mail_search', { accounts: ['icloud'] }))).toEqual(['From the orchard']);
      expect(c.w.dav.requests.length).toBeGreaterThan(before);
      expect(new Set(icloudLogins().slice(before))).toEqual(new Set([`owner@example.com:${password}`]));
    };

    await reads(TEST_PASSWORD);
    const set = await applyEdit(c.owner, ICLOUD_PAGE, { edit: 'icloud-password', secret: PANEL_PASSWORD }, { secret: PANEL_PASSWORD });
    expect(set.plan.direction).toBe('widen');
    expect(set.plan.stepUp).not.toBeNull();
    expect(set.plan.html).not.toContain(PANEL_PASSWORD);
    expect(locationOf(set.res)).toBe(`${ICLOUD_PAGE}&notice=settings-applied`);
    expect(await ownerHtml(c.owner.browser, ICLOUD_PAGE)).toContain('data-source="panel"');
    await reads(PANEL_PASSWORD);

    const back = await applyEdit(c.owner, ICLOUD_PAGE, { edit: 'icloud-password-back' });
    expect(back.plan.stepUp).not.toBeNull();
    expect(locationOf(back.res)).toBe(`${ICLOUD_PAGE}&notice=settings-applied`);
    expect(await ownerHtml(c.owner.browser, ICLOUD_PAGE)).toContain('data-source="deployment"');
    await reads(TEST_PASSWORD);
    expect(quiet!.lines.join('\n')).not.toContain(PANEL_PASSWORD);
  });
});
