// The owner routes of password accounts (S5a): adding, changing and removing an account at another provider, the passkey
// cases, the clean-up's guard, the connection check behind the owner-form protections, the iCloud password, and the plain
// refusal without LINKED_TOKEN_KEY for every kind of secret the panel stores.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  CHECK_REFUSED_MESSAGE, CLIENT_SECRET_UNSTORABLE_MESSAGE, KEY_UNSTORABLE_MESSAGE, PASSWORD_MISMATCH_MESSAGE, PASSWORD_UNSTORABLE_MESSAGE,
  STEPUP_REQUIRED_MESSAGE,
} from '../../../src/auth/owner';
import { APPLE_SHAPE_WARNING } from '../../../src/auth/provider-form';
import { providerSwitchFields } from '../../../src/auth/pages';
import { blankForm, newWebToolId } from '../../../src/auth/web-tools-form';
import { createEgress, type ConnectFn } from '../../../src/core/egress';
import type { Env } from '../../../src/core/env';
import { htmlEscape } from '../../../src/core/http';
import { canonicalJson } from '../../../src/settings/doc';
import { resetSettingsCache } from '../../../src/settings/store';
import { FakeDav } from '../../fakes/fake-dav';
import {
  DAV_HOST, FakeSmtp, MAIL_HOST, PROVIDER_ADDRESS, SMTP_HOST, providerBox, providerSeed,
} from '../../fakes/fake-providers';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { PROVIDER_GREETING, ScriptedImapServer } from '../../kit/scripted-imap-server';
import { stateNamespace } from '../gateway/oauth/helpers';
import {
  Browser, ORIGIN, PANEL_TOKEN_KEY, actionTokenFrom, confirmChange, csrfFrom, enrollOwner, formFieldsFor, harness, newAuthenticator,
  ownerHtml, planChange, type Harness, type PlanPage,
} from './helpers';

beforeEach(() => resetSettingsCache());
afterEach(() => resetSettingsCache());

const PW = 'fake-owner-password-1';
const ICLOUD_PW = 'abcd-efgh-ijkl-mnop';
const HOSTILE_FOLDER = '<img src=x onerror=1>';
const HOSTILE_CALENDAR = '<script>alert(3)</script>';
const PAGE = '/owner/provider-account?id=work-mail';
const NEW_PAGE = '/owner/provider-account?new=1&choice=other';

const ADD: Record<string, string> = {
  edit: 'provider-put', id: '', create: '1', part: '', choice: 'other', label: 'Work mail', tag: 'personal', address: PROVIDER_ADDRESS,
  user: '', secret: PW, mail: '1', calendar: '1', contacts: '1', imapHost: MAIL_HOST, smtpHost: SMTP_HOST, smtpPort: '465',
  calendarRoot: DAV_HOST, contactsRoot: DAV_HOST,
};
/** The details form of the stored account, password left empty. */
const CHANGE: Record<string, string> = { ...ADD, id: 'work-mail', create: '0', secret: '' };

interface Panel { h: Harness; b: Browser; auth: ReturnType<typeof newAuthenticator>; state: FakeState }

async function panel(o: { key?: boolean } = {}): Promise<Panel> {
  const clock = new FakeClock(Date.now());
  const state = new FakeState({ now: clock.now });
  const env: Partial<Env> = { STATE: stateNamespace(state), ...(o.key === false ? {} : { LINKED_TOKEN_KEY: PANEL_TOKEN_KEY }) };
  const h = harness({ env, state, clock });
  const b = new Browser(h);
  const auth = newAuthenticator();
  expect((await enrollOwner(b, auth)).status).toBe(200);
  return { h, b, auth, state };
}

const headRev = async (t: Panel): Promise<number> => (await t.state.settingsGet(-1)).rev;
const where = (r: Response): string => (r.headers.get('Location') ?? '').replace(ORIGIN, '');
const acctSecrets = (t: Panel): string[] => [...t.state.sealedSecrets.keys()].filter((k) => k.startsWith('acct:'));

/** Plans `fields` from `page` and confirms: a widening change with the passkey. */
async function apply(t: Panel, page: string, fields: Record<string, string>, secret?: string): Promise<{ plan: PlanPage; res: Response }> {
  const plan = await planChange(t.b, page, fields);
  expect(plan.res.status, plan.html.slice(0, 600)).toBe(200);
  const res = await confirmChange(t.b, plan, { ...(plan.direction === 'widen' ? { auth: t.auth } : {}), ...(secret !== undefined ? { secret } : {}) });
  return { plan, res };
}

async function withAccount(): Promise<Panel> {
  const t = await panel();
  const { res } = await apply(t, NEW_PAGE, ADD, PW);
  expect(where(res)).toBe(`${PAGE}&notice=settings-applied`);
  return t;
}

/** Nothing the owner was ever sent, no log line, no audit row and no stored revision holds `secret`. */
async function expectNowhere(t: Panel, secret: string): Promise<void> {
  expect(t.h.seen.join('\n')).not.toContain(secret);
  expect(t.h.logs.join('\n')).not.toContain(secret);
  expect(JSON.stringify(await t.state.listAudit(100))).not.toContain(secret);
  expect(JSON.stringify(t.state.settingsRevs)).not.toContain(secret);
  expect(JSON.stringify([...t.state.sealedSecrets])).not.toContain(secret);
}

describe('adding an account at another provider', () => {
  it('shows where the password goes, needs the passkey, and keeps the password out of everything', async () => {
    const t = await panel();
    const p = await planChange(t.b, NEW_PAGE, ADD);
    expect(p.res.status, p.html.slice(0, 600)).toBe(200);
    expect(p.direction).toBe('widen');
    expect(p.stepUp).not.toBeNull();
    expect(p.html).toContain(`${MAIL_HOST}, port 993`);
    expect(p.html).toContain(`${SMTP_HOST}, port 465`);
    expect(p.html).toContain(htmlEscape(`https://${DAV_HOST}/`));
    expect(p.html).toContain('id="plan-may"');
    expect(p.html).toContain('data-filter-state="off"');
    expect(JSON.stringify(p.fields)).not.toContain(PW);
    expect(p.fields.secretSet).toBe('1');
    expect(await headRev(t)).toBe(0);
    expect(where(await confirmChange(t.b, p, { auth: t.auth, secret: PW }))).toBe(`${PAGE}&notice=settings-applied`);
    expect(acctSecrets(t)).toHaveLength(1);
    const page = await ownerHtml(t.b, PAGE);
    expect(page).toContain('data-password="stored"');
    expect(page).toContain('id="check-form"');
    await ownerHtml(t.b, '/owner/accounts');
    const changes = await ownerHtml(t.b, '/owner/changes?rev=1');
    expect(changes).toContain('incoming mail server');
    await expectNowhere(t, PW);
  });

  it('saves nothing without the passkey, or with a second password that differs', async () => {
    const t = await panel();
    const p = await planChange(t.b, NEW_PAGE, ADD);
    const noKey = await confirmChange(t.b, p, { secret: PW });
    expect(await noKey.text()).toContain(htmlEscape(STEPUP_REQUIRED_MESSAGE));
    const q = await planChange(t.b, NEW_PAGE, ADD);
    const other = await confirmChange(t.b, q, { auth: t.auth, secret: 'fake-owner-password-2' });
    expect(other.status).toBe(409);
    expect(await other.text()).toContain(htmlEscape(PASSWORD_MISMATCH_MESSAGE));
    expect(await headRev(t)).toBe(0);
    expect(acctSecrets(t)).toEqual([]);
  });

  it('a refused form keeps what was typed, but not the password', async () => {
    const t = await panel();
    const p = await planChange(t.b, NEW_PAGE, { ...ADD, imapHost: 'localhost' });
    expect(p.res.status).toBe(422);
    expect(p.html).toContain('id="provider-refused"');
    expect(p.html).toContain('value="localhost"');
    expect(p.html).toContain('Incoming mail server:');
    expect(p.html).not.toContain(PW);
    expect(await headRev(t)).toBe(0);
  });

  it('counts the account everywhere an account id matters', async () => {
    const t = await withAccount();
    const accounts = await ownerHtml(t.b, '/owner/accounts');
    expect(accounts).toContain('data-manage="work-mail"');
    const filter = await ownerHtml(t.b, '/owner/mail-filter');
    expect(filter).toContain('id="providers-unfiltered"');
    expect(await t.b.get('/owner/account?id=work-mail').then((r) => [r.status, where(r)])).toEqual([303, PAGE]);
    // A sign-in account never takes its id.
    await apply(t, '/owner/apps', { edit: 'app-put', app: '', provider: 'google', label: 'Google', clientId: '123-abc.apps.googleusercontent.com', secret: 'fake-client-secret-1' }, 'fake-client-secret-1');
    const add = await planChange(t.b, '/owner/account?new=1', { edit: 'account-add', label: 'Work mail', app: 'google', loginHint: '', enabled: '1', read: '1', write: '1', send: '1' });
    expect(add.fields.account).toBe('work-mail-2');
  });
});

describe('when the passkey is asked', () => {
  it('not for switching off, lowering, renaming or removing; yes for switching on, raising, a server or a password', async () => {
    const t = await withAccount();
    const sw = { enabled: true, readOnly: false, draftOnly: false, mail: { read: true, write: true, send: true }, calendar: { read: true, write: true }, contacts: { read: true, write: true } };
    const off = await apply(t, PAGE, { edit: 'account-switches', account: 'work-mail', ...providerSwitchFields(sw, false) });
    expect(off.plan.direction).toBe('narrow');
    const on = await apply(t, PAGE, { edit: 'account-switches', account: 'work-mail', ...providerSwitchFields(sw, true) });
    expect(on.plan.direction).toBe('widen');
    expect((await apply(t, PAGE, { edit: 'caps-set', scope: 'work-mail', 'cap-send': '5' })).plan.direction).toBe('narrow');
    expect((await apply(t, PAGE, { edit: 'caps-set', scope: 'work-mail', 'cap-send': '10' })).plan.direction).toBe('widen');
    expect((await apply(t, PAGE, { edit: 'account-rename', account: 'work-mail', label: 'Renamed' })).plan.direction).toBe('narrow');
    expect((await apply(t, PAGE, { ...CHANGE, label: 'Renamed again' })).plan.direction).toBe('narrow');

    // A changed server needs the password again.
    const moved = await planChange(t.b, PAGE, { ...CHANGE, label: 'Renamed again', imapHost: 'imap.example.org' });
    expect(moved.res.status).toBe(422);
    expect(moved.html).toContain('Type the password');
    const again = await apply(t, PAGE, { ...CHANGE, label: 'Renamed again', imapHost: 'imap.example.org', secret: PW }, PW);
    expect(again.plan.direction).toBe('widen');
    expect(where(again.res)).toBe(`${PAGE}&notice=settings-applied`);

    const gone = await planChange(t.b, PAGE, { edit: 'provider-remove', account: 'work-mail' });
    expect(gone.direction).toBe('narrow');
    expect(gone.stepUp).toBeNull();
    expect(gone.html).toContain('stored password');
    const cleanup = await (await confirmChange(t.b, gone)).text();
    expect(cleanup).toContain('Delete the stored password and data');
    const done = await t.b.postForm('/owner/account/remove-cleanup', formFieldsFor(cleanup, '/owner/account/remove-cleanup'));
    expect(done.status).toBe(200);
    expect(acctSecrets(t)).toEqual([]);
    await expectNowhere(t, PW);
  });
});

describe('the clean-up never purges a live account', () => {
  async function rewriteHead(t: Panel, edit: (sections: Record<string, unknown>) => void): Promise<void> {
    const head = await t.state.settingsGet(-1);
    if ('unchanged' in head) throw new Error('no head');
    const doc = JSON.parse(head.doc) as { v: number; sections: Record<string, unknown> };
    edit(doc.sections);
    expect((await t.state.settingsApply(head.rev, canonicalJson(doc), 'seed', null)).ok).toBe(true);
    resetSettingsCache();
  }
  async function cleanup(t: Panel): Promise<Response> {
    const html = await ownerHtml(t.b, '/owner/accounts');
    return t.b.postForm('/owner/account/remove-cleanup', { csrf: csrfFrom(html), at: actionTokenFrom(html), account: 'work-mail' });
  }

  it('refuses while the account is stored', async () => {
    const t = await withAccount();
    expect((await cleanup(t)).status).toBe(409);
    expect(acctSecrets(t)).toHaveLength(1);
  });

  it('refuses while the providers section cannot be read, and offers no leftover then', async () => {
    const t = await withAccount();
    await rewriteHead(t, (s) => { (s.providers as { minReader: number }).minReader = 2; });
    expect(await ownerHtml(t.b, '/owner/accounts')).not.toContain('data-leftover="work-mail"');
    expect((await cleanup(t)).status).toBe(503);
    expect(acctSecrets(t)).toHaveLength(1);
  });

  it('refuses for a stored account this version drops', async () => {
    const t = await withAccount();
    await rewriteHead(t, (s) => { (s.providers as { items: { accounts: Record<string, { label: unknown }> } }).items.accounts['work-mail']!.label = 7; });
    const html = await ownerHtml(t.b, '/owner/accounts');
    expect(html).toContain('data-dropped="work-mail"');
    expect((await cleanup(t)).status).toBe(409);
    expect(acctSecrets(t)).toHaveLength(1);
  });
});

describe('the connection check', () => {
  const CHECK = '/owner/provider-account/check';

  it('contacts no server for a foreign or null origin, a bad token, no session, a spent form or an unsaved account', async () => {
    const t = await withAccount();
    const page = await ownerHtml(t.b, PAGE);
    const fields = formFieldsFor(page, CHECK);
    expect(fields.id).toBe('work-mail');
    t.h.egressCalls.length = 0;
    for (const origin of ['https://evil.example.com', 'null', null]) {
      expect((await t.b.postForm(CHECK, fields, { origin })).status, String(origin)).toBe(403);
    }
    expect((await t.b.postForm(CHECK, { ...fields, csrf: 'nonsense' })).status).toBe(403);
    expect((await t.b.postForm(CHECK, fields, { contentType: 'text/plain' })).status).toBe(400);
    const stranger = await new Browser(t.h).postForm(CHECK, fields);
    expect(stranger.status).toBe(303);
    // An unknown account: refused (and the form's one use is spent).
    const unknown = await t.b.postForm(CHECK, { ...fields, id: 'nobody' });
    expect(unknown.status).toBe(404);
    expect(await unknown.text()).toContain(htmlEscape(CHECK_REFUSED_MESSAGE));
    expect((await t.b.postForm(CHECK, fields)).status).toBe(409);
    expect((await t.b.get(CHECK)).status).toBe(405);
    expect(t.h.egressCalls).toEqual([]);
  });

  it('checks a switched-off account and escapes every name a server answers', async () => {
    const t = await withAccount();
    const sw = { enabled: true, readOnly: false, draftOnly: false, mail: { read: true, write: true, send: true }, calendar: { read: true, write: true }, contacts: { read: true, write: true } };
    await apply(t, PAGE, { edit: 'account-switches', account: 'work-mail', ...providerSwitchFields(sw, false) });
    const rev = await headRev(t);

    const imap = new ScriptedImapServer(providerSeed({ mailboxes: [...providerSeed().mailboxes, providerBox(HOSTILE_FOLDER, 90)] }));
    imap.setGreeting(PROVIDER_GREETING);
    imap.acceptOnly(PROVIDER_ADDRESS, PW);
    const smtp = new FakeSmtp({ user: PROVIDER_ADDRESS, password: PW });
    const dav = FakeDav.generic('radicale', { calHost: DAV_HOST, cardHost: DAV_HOST, user: PROVIDER_ADDRESS, password: PW });
    dav.addCalendar(`${dav.calendarHomePath}personal/`, { displayname: HOSTILE_CALENDAR });
    const connect: ConnectFn = (addr, opts) => (addr.port === 993 ? imap.connect(addr, opts) : smtp.open(opts.secureTransport === 'on'));
    t.h.deps.egress = createEgress(t.h.env, t.h.cfg, { connect, fetch: dav.fetch });

    const page = await ownerHtml(t.b, PAGE);
    const res = await t.b.postForm(CHECK, formFieldsFor(page, CHECK));
    const html = await res.text();
    expect(res.status, html.slice(0, 600)).toBe(200);
    for (const s of ['imap', 'smtp', 'caldav', 'carddav']) expect(html).toContain(`data-check="${s}" data-ok="1"`);
    expect(html).toContain(htmlEscape(HOSTILE_FOLDER));
    expect(html).toContain(htmlEscape(HOSTILE_CALENDAR));
    expect(html).not.toContain('<img src=x');
    expect(html).not.toContain(HOSTILE_CALENDAR);
    expect(smtp.mails).toHaveLength(0);
    expect(await headRev(t)).toBe(rev);
    await expectNowhere(t, PW);
  });
});

describe('owner-typed text', () => {
  it('is escaped on every page that shows the account', async () => {
    const t = await panel();
    const label = '"><img src=x onerror=1>';
    const { res } = await apply(t, NEW_PAGE, { ...ADD, label }, PW);
    const id = new URL(res.headers.get('Location') ?? '').searchParams.get('id') ?? '';
    for (const path of ['/owner', '/owner/accounts', `/owner/provider-account?id=${id}`, '/owner/changes', '/owner/changes?rev=1', '/owner/mail-filter', '/owner/policy']) {
      expect(await ownerHtml(t.b, path), path).not.toContain('<img src=x');
    }
  });
});

describe('the iCloud password', () => {
  const ICLOUD = '/owner/account?id=icloud';

  it('is set with the passkey and taken back with the passkey, and is shown nowhere', async () => {
    const t = await panel();
    expect(await ownerHtml(t.b, ICLOUD)).toContain('data-source="deployment"');
    const set = await apply(t, ICLOUD, { edit: 'icloud-password', secret: ICLOUD_PW }, ICLOUD_PW);
    expect(set.plan.direction).toBe('widen');
    expect(set.plan.html).not.toContain(htmlEscape(APPLE_SHAPE_WARNING));
    expect(set.plan.html).toContain('imap.mail.me.com');
    expect(where(set.res)).toBe(`${ICLOUD}&notice=settings-applied`);
    expect(await ownerHtml(t.b, ICLOUD)).toContain('data-source="panel"');
    const back = await apply(t, ICLOUD, { edit: 'icloud-password-back' });
    expect(back.plan.direction).toBe('widen');
    expect(await ownerHtml(t.b, ICLOUD)).toContain('data-source="deployment"');
    await expectNowhere(t, ICLOUD_PW);
  });

  it('warns when the text does not look like an app-specific password', async () => {
    const t = await panel();
    const p = await planChange(t.b, ICLOUD, { edit: 'icloud-password', secret: 'Not an app password 1' });
    expect(p.html).toContain(htmlEscape(APPLE_SHAPE_WARNING));
    expect(p.html).not.toContain('Not an app password 1');
  });
});

describe('without the deployment secret LINKED_TOKEN_KEY', () => {
  it('every kind of secret is refused in words and nothing is saved', async () => {
    const t = await panel({ key: false });
    const tool = blankForm(newWebToolId());
    const cases: [string, Record<string, string>, string, string][] = [
      ['/owner/apps', { edit: 'app-put', app: '', provider: 'google', label: 'Google', clientId: '123-abc.apps.googleusercontent.com', secret: 'fake-client-secret-1' }, CLIENT_SECRET_UNSTORABLE_MESSAGE, 'fake-client-secret-1'],
      ['/owner/web-tool?new=1', {
        edit: 'web-put', id: tool.id, create: '1', name: 'place_info', description: 'Looks up a place.', method: 'GET', effect: '',
        url: 'https://api.example.com/v1/places', body: '', auth: 'bearer', authUsername: '', authHeader: '', authQuery: '', dailyLimit: tool.dailyLimit,
        perMinute: tool.perMinute, maxChars: tool.maxChars, enabled: '1', secret: 'fake-web-key-12345',
      }, KEY_UNSTORABLE_MESSAGE, 'fake-web-key-12345'],
      [NEW_PAGE, ADD, PASSWORD_UNSTORABLE_MESSAGE, PW],
      ['/owner/account?id=icloud', { edit: 'icloud-password', secret: ICLOUD_PW }, PASSWORD_UNSTORABLE_MESSAGE, ICLOUD_PW],
    ];
    for (const [page, fields, message, secret] of cases) {
      const p = await planChange(t.b, page, fields);
      expect(p.res.status, page).toBe(422);
      expect(p.html, page).toContain(htmlEscape(message));
      expect(p.html, page).not.toContain(secret);
    }
    expect(await headRev(t)).toBe(0);
    expect(t.state.sealedSecrets.size).toBe(0);
  });
});
