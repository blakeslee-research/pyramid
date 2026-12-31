// The pages of password accounts (S5a) as pure functions of their view models: everything a server or the owner wrote is
// escaped, no password field is ever filled in, and the confirm page says where the password goes.
import { describe, expect, it } from 'vitest';
import {
  COMBINED_FOLDER_TEXT, PASSWORD_AGAIN_TEXT, PASSWORD_REMOVAL_TEXT, PROVIDER_REFUSED_TEXT, accountEditPage, accountsPage, planPage,
  providerAccountPage, providerSwitchesSummary, removeCleanupPage,
} from '../../../src/auth/pages';
import { blankProviderForm, providerChoice } from '../../../src/auth/provider-form';
import type {
  AccountEditView, AccountsView, OwnerFrame, PlanView, ProviderAccountView, ProviderPageView,
} from '../../../src/auth/pages/types';
import { htmlEscape } from '../../../src/core/http';

const HOSTILE = '"><img src=x onerror=alert(1)><script>alert(2)</script>';
const FRAME: OwnerFrame = { now: 0, csrf: 'csrf-token', actionToken: 'action-token', sessionExpiresAt: 3_600_000, hostname: 'bridge.test', notice: null };

const ACCOUNT: ProviderAccountView = {
  id: 'work-mail', label: HOSTILE, kind: 'standard',
  switches: { enabled: true, readOnly: false, draftOnly: false, mail: { read: true, write: true, send: true }, calendar: { read: true, write: true }, contacts: { read: true, write: false } },
  password: { state: 'stored', at: 0 }, servers: [{ what: 'Incoming mail (IMAP)', host: HOSTILE }],
  allowlist: [HOSTILE], caps: { send: 3 }, shared: [HOSTILE], folders: { sent: HOSTILE }, book: HOSTILE, mailFilter: 'off',
};

function form(over: Partial<ReturnType<typeof blankProviderForm>> = {}): ReturnType<typeof blankProviderForm> {
  return {
    ...blankProviderForm(providerChoice('other')!), id: 'work-mail', isNew: false, label: HOSTILE, address: HOSTILE, user: HOSTILE,
    smtpUser: HOSTILE, aliases: HOSTILE, mail: true, calendar: true, contacts: true, imapHost: HOSTILE, smtpHost: HOSTILE,
    calendarRoot: HOSTILE, contactsRoot: HOSTILE, calendarHosts: HOSTILE, contactsHosts: HOSTILE, ...over,
  };
}

function view(over: Partial<ProviderPageView> = {}): ProviderPageView {
  return {
    ...FRAME, mode: 'edit', form: form(), account: ACCOUNT, check: null, reasons: [], capActions: ['send'], problems: [], settingsOff: false,
    tokenKeyMissing: false, ...over,
  };
}

const CHECK: ProviderPageView['check'] = {
  reasons: [HOSTILE],
  services: [
    { service: 'imap', ok: true, ms: 12, folders: [{ name: HOSTILE, role: null, view: false }, { name: 'Sent', role: 'sent', view: false }], calendars: null, books: null, problem: null },
    { service: 'smtp', ok: false, ms: 1, folders: null, calendars: null, books: null, problem: HOSTILE },
    { service: 'caldav', ok: true, ms: 1, folders: null, calendars: [{ name: HOSTILE, id: HOSTILE, shared: true, readOnly: false }], books: null, problem: null },
    { service: 'carddav', ok: true, ms: 1, folders: null, calendars: null, books: [{ path: HOSTILE, name: HOSTILE, chosen: true }, { path: '/b/', name: 'B', chosen: false }], problem: null },
  ],
};

function noMarkup(html: string): void {
  expect(html).not.toContain('<img src=x');
  expect(html).not.toContain('<script>alert(2)');
  expect(html).toContain(htmlEscape(HOSTILE));
}
/** Every password input of a page, which must all be empty. */
const passwordInputs = (html: string): string[] => [...html.matchAll(/<input type="password"[^>]*>/g)].map((m) => m[0]);

describe('the account page', () => {
  it('the first step offers the five choices and nothing to type', () => {
    const html = providerAccountPage(view({ mode: 'choose', form: null, account: null }), 'n');
    for (const k of ['fastmail', 'mailbox', 'yahoo', 'icloud', 'other']) expect(html).toContain(`choice=${k}`);
    expect(passwordInputs(html)).toHaveLength(0);
  });

  it('the form of a new account: prefilled servers, an empty password box, mail only for Yahoo, fixed servers for iCloud', () => {
    const fast = providerAccountPage(view({ mode: 'new', account: null, form: blankProviderForm(providerChoice('fastmail')!) }), 'n');
    expect(fast).toContain('value="imap.fastmail.com"');
    expect(fast).toContain(`value="${htmlEscape('https://caldav.fastmail.com/')}"`);
    expect(passwordInputs(fast)).toHaveLength(1);
    expect(passwordInputs(fast)[0]).toContain('value=""');
    const yahoo = providerAccountPage(view({ mode: 'new', account: null, form: blankProviderForm(providerChoice('yahoo')!) }), 'n');
    expect(yahoo).not.toContain('name="calendar"');
    expect(yahoo).not.toContain('name="calendarRoot"');
    const icloud = providerAccountPage(view({ mode: 'new', account: null, form: blankProviderForm(providerChoice('icloud')!) }), 'n');
    expect(icloud).not.toContain('name="imapHost"');
    expect(icloud).toContain('id="icloud-servers"');
  });

  it('escapes everything the owner typed and everything a server answered, and never fills a password box', () => {
    const html = providerAccountPage(view({ check: CHECK, reasons: [HOSTILE], problems: [HOSTILE] }), 'n');
    noMarkup(html);
    expect(html).toContain(htmlEscape(PROVIDER_REFUSED_TEXT));
    for (const i of passwordInputs(html)) expect(i).toContain('value=""');
  });

  it('shows the check per service, the folder choices, and the warning for a missing folder', () => {
    const html = providerAccountPage(view({ check: CHECK }), 'n');
    for (const s of ['imap', 'smtp', 'caldav', 'carddav']) expect(html).toContain(`data-check="${s}"`);
    expect(html).toContain('id="folders-form"');
    expect(html).toContain('name="has.trash"');
    expect(html).toContain('id="roles-missing"');
    expect(html).toContain('id="book-form"');
    expect(html).toContain(htmlEscape(COMBINED_FOLDER_TEXT));
    expect(COMBINED_FOLDER_TEXT).toContain('A folder rule hides it only in the folder you named; use a sender or subject rule as well.');
  });

  it('offers no check without a stored password', () => {
    const html = providerAccountPage(view({ account: { ...ACCOUNT, password: { state: 'missing' } } }), 'n');
    expect(html).not.toContain('id="check-form"');
    expect(html).toContain('id="check-no-password"');
  });

  it('says what the switches allow', () => {
    expect(providerSwitchesSummary({ ...ACCOUNT.switches, enabled: false })).toContain('Switched off');
    expect(providerSwitchesSummary({ ...ACCOUNT.switches, draftOnly: true })).toContain('save emails as drafts');
    expect(providerSwitchesSummary({ ...ACCOUNT.switches, readOnly: true })).toContain('Read-only.');
  });
});

describe('the confirm page and the other pages', () => {
  const plan: PlanView = {
    ...FRAME, section: 'accounts', summary: HOSTILE, direction: 'widen', hash: 'a'.repeat(64), lines: [{ what: HOSTILE, before: null, after: HOSTILE }],
    fields: { edit: 'provider-put', label: HOSTILE, secretSet: '1' }, secretAgain: true, stepUp: {}, message: null, back: '/owner/accounts',
    secretLabel: 'Password',
    provider: {
      heading: HOSTILE, note: 'This is the account.', servers: [{ what: 'Incoming mail (IMAP)', host: HOSTILE }], serversLead: 'The password you type will be sent to these servers, and to no other:',
      may: ['Read mail.'], filter: 'off', warnings: [HOSTILE],
    },
  };

  it('names the servers, what Claude may do and the missing filter, and asks the password again in an empty box', () => {
    const html = planPage(plan, 'n');
    noMarkup(html);
    expect(html).toContain('id="plan-servers"');
    expect(html).toContain('id="plan-may"');
    expect(html).toContain('data-filter-state="off"');
    expect(html).toContain('No mail filter applies to this account');
    expect(html).toContain(htmlEscape(PASSWORD_AGAIN_TEXT));
    expect(passwordInputs(html)).toHaveLength(1);
    expect(passwordInputs(html)[0]).toContain('value=""');
  });

  it('says what the removal of a password account deletes', () => {
    const html = planPage({ ...plan, secretAgain: false, direction: 'narrow', provider: null, removal: { provider: null, password: true } }, 'n');
    expect(html).toContain(htmlEscape(PASSWORD_REMOVAL_TEXT));
    const done = removeCleanupPage({ ...FRAME, account: 'work-mail', provider: null, app: null, password: true, result: null }, 'n');
    expect(done).toContain('Delete the stored password and data');
  });

  it('the Accounts page lists a switched-off account with its own switch, and what is left over', () => {
    const v: AccountsView = {
      ...FRAME, accounts: [], usageDay: '2026-12-31', problems: [], families: [], allowlist: [], writableSharedCalendars: [], limits: {}, timeZone: 'UTC',
      manage: {
        panelAccounts: [], icloud: null, hasApps: false, leftovers: [], panelOff: false,
        providers: {
          accounts: [{ id: 'work-mail', label: HOSTILE, kind: 'standard', switches: { ...ACCOUNT.switches, enabled: false }, password: { state: 'missing' }, servers: [] }],
          dropped: ['old-one'], passwordLeftovers: ['gone-one'], problems: [HOSTILE],
        },
      },
    };
    const html = accountsPage(v, 'n');
    noMarkup(html);
    expect(html).toContain('data-manage="work-mail"');
    expect(html).toContain('href="/owner/provider-account?new=1"');
    expect(html).toContain('>Switch on</button>');
    expect(html).toContain('data-dropped="old-one"');
    expect(html).toContain('data-leftover="gone-one"');
    expect(html).not.toContain('id="accounts-empty"');
  });

  it('the iCloud page says which password is in use and offers the way back only for the panel’s', () => {
    const base: AccountEditView = {
      ...FRAME, mode: 'icloud', account: null, apps: [], capActions: [],
      icloud: { switches: null, ceiling: { read: true, write: true, send: true } },
      icloudPassword: { source: 'deployment', stored: null, deploymentHasOne: true },
    };
    const dep = accountEditPage(base, 'n');
    expect(dep).toContain('data-source="deployment"');
    expect(dep).toContain('id="icloud-password-form"');
    expect(dep).not.toContain('value="icloud-password-back"');
    const panel = accountEditPage({ ...base, icloudPassword: { source: 'panel', stored: { state: 'stored', at: 0 }, deploymentHasOne: false } }, 'n');
    expect(panel).toContain('value="icloud-password-back"');
    expect(panel).toContain('id="icloud-back-none"');
    for (const i of passwordInputs(panel)) expect(i).toContain('value=""');
  });

  it('the Add an account page offers another provider', () => {
    const html = accountEditPage({ ...FRAME, mode: 'add', account: null, apps: [], capActions: [] }, 'n');
    expect(html).toContain('id="add-other-provider"');
  });
});
