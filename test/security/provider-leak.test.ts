// S5a, rule R12: an account's password and iCloud's app-specific password are in no log line (console included), audit row,
// owner page or response header, and in no row the storage object holds (FakeState: every table it keeps), across a saved
// account, a refused save, a save that loses against another change, a successful connection check, a refused sign-in and the
// iCloud password set and taken back. The servers are fakes behind the real egress.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createEgress, type ConnectFn } from '../../src/core/egress';
import { resetSettingsCache } from '../../src/settings/store';
import { FakeDav } from '../fakes/fake-dav';
import { DAV_HOST, FakeSmtp, MAIL_HOST, PROVIDER_ADDRESS, SMTP_HOST, providerSeed } from '../fakes/fake-providers';
import { FakeClock, FakeState } from '../fakes/fake-state';
import { PROVIDER_GREETING, ScriptedImapServer } from '../kit/scripted-imap-server';
import {
  Browser, PANEL_TOKEN_KEY, confirmChange, enrollOwner, formFieldsFor, harness, newAuthenticator, ownerHtml, planChange,
} from '../unit/auth/helpers';
import { stateNamespace } from '../unit/gateway/oauth/helpers';

const PROVIDER_PW = 'canary-provider-pw-Zq81-do-not-log';
const ICLOUD_PW = 'qzjx-wvkp-nbtr-mfgh';
const REFUSED_PW = 'canary-refused-pw-Lm42-do-not-log';
const CANARIES = [PROVIDER_PW, ICLOUD_PW, REFUSED_PW];

/** A secret as itself and in the encodings a sign-in or a header would carry it in. */
function forms(v: string): string[] {
  const std = btoa(v);
  const url = std.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const shifted = [1, 2].map((n) => btoa('x'.repeat(n) + v).slice(4).replace(/=+$/, '').slice(0, -2));
  return [...new Set([v, std, std.replace(/=+$/, ''), url, encodeURIComponent(v), ...shifted])];
}

function expectNoCanary(where: string, text: string): void {
  for (const p of CANARIES) for (const f of forms(p)) expect(text.includes(f), `${where} holds a form of "${p}"`).toBe(false);
}

/** Everything the state object keeps, as one text (maps and sets as their entries). The calls it recorded are included: they
 *  are what was handed to storage. */
function dump(state: FakeState): string {
  return JSON.stringify(state, (_k, v: unknown) => {
    if (v instanceof Map) return [...v.entries()];
    if (v instanceof Set) return [...v.values()];
    if (v instanceof ArrayBuffer) return new TextDecoder().decode(v);
    if (v instanceof Uint8Array) return new TextDecoder().decode(v);
    return v;
  });
}

const printed: string[] = [];
beforeEach(() => {
  resetSettingsCache();
  printed.length = 0;
  for (const m of ['log', 'info', 'warn', 'error', 'debug'] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => { printed.push(a.map(String).join(' ')); });
  }
});
afterEach(() => {
  vi.restoreAllMocks();
  resetSettingsCache();
});

const NEW_PAGE = '/owner/provider-account?new=1&choice=other';
const PAGE = '/owner/provider-account?id=work-mail';
const ADD: Record<string, string> = {
  edit: 'provider-put', id: '', create: '1', part: '', choice: 'other', label: 'Work mail', tag: 'personal', address: PROVIDER_ADDRESS,
  user: '', secret: PROVIDER_PW, mail: '1', calendar: '1', contacts: '1', imapHost: MAIL_HOST, smtpHost: SMTP_HOST, smtpPort: '465',
  calendarRoot: DAV_HOST, contactsRoot: DAV_HOST,
};

describe('account passwords', () => {
  it('are in no log line, audit row, page or storage row', async () => {
    const clock = new FakeClock(Date.now());
    const state = new FakeState({ now: clock.now });
    const h = harness({ env: { LINKED_TOKEN_KEY: PANEL_TOKEN_KEY, STATE: stateNamespace(state) }, state, clock });
    const b = new Browser(h);
    const auth = newAuthenticator();
    expect((await enrollOwner(b, auth)).status).toBe(200);

    // A refused save.
    const refused = await planChange(b, NEW_PAGE, { ...ADD, imapHost: 'localhost' });
    expect(refused.res.status).toBe(422);

    // A save that loses: two plans of the same revision, the second confirmed after the first landed.
    const late = await planChange(b, NEW_PAGE, ADD);
    const other = await planChange(b, '/owner/policy', { edit: 'caps-set', scope: 'global', 'cap-send': '5' });
    expect((await confirmChange(b, other)).status).toBe(303);
    const conflicted = await confirmChange(b, late, { auth, secret: PROVIDER_PW });
    expect(conflicted.status).toBe(200);
    expect(await conflicted.text()).toContain('id="plan-message"');

    // A save that lands.
    const p = await planChange(b, NEW_PAGE, ADD);
    expect((await confirmChange(b, p, { auth, secret: PROVIDER_PW })).status).toBe(303);

    // A successful check, then a refused sign-in.
    const run = async (accepted: string): Promise<string> => {
      const imap = new ScriptedImapServer(providerSeed());
      imap.setGreeting(PROVIDER_GREETING);
      imap.acceptOnly(PROVIDER_ADDRESS, accepted);
      const smtp = new FakeSmtp({ user: PROVIDER_ADDRESS, password: accepted });
      const dav = FakeDav.generic('radicale', { calHost: DAV_HOST, cardHost: DAV_HOST, user: PROVIDER_ADDRESS, password: accepted });
      const connect: ConnectFn = (addr, opts) => (addr.port === 993 ? imap.connect(addr, opts) : smtp.open(opts.secureTransport === 'on'));
      h.deps.egress = createEgress(h.env, h.cfg, { connect, fetch: dav.fetch });
      const page = await ownerHtml(b, PAGE);
      return (await b.postForm('/owner/provider-account/check', formFieldsFor(page, '/owner/provider-account/check'))).text();
    };
    expect(await run(PROVIDER_PW)).toContain('data-check="imap" data-ok="1"');
    expect(await run(REFUSED_PW)).toContain('data-check="imap" data-ok="0"');

    // iCloud's password, set and taken back.
    const set = await planChange(b, '/owner/account?id=icloud', { edit: 'icloud-password', secret: ICLOUD_PW });
    expect((await confirmChange(b, set, { auth, secret: ICLOUD_PW })).status).toBe(303);
    const back = await planChange(b, '/owner/account?id=icloud', { edit: 'icloud-password-back' });
    expect((await confirmChange(b, back, { auth })).status).toBe(303);

    for (const path of ['/owner', '/owner/accounts', PAGE, '/owner/account?id=icloud', '/owner/changes', '/owner/changes?rev=2', '/owner/changes?rev=3',
      '/owner/activity', '/owner/mail-filter', '/owner/policy', '/owner/apps', '/owner/security']) {
      await ownerHtml(b, path);
    }

    expectNoCanary('the log', h.logs.join('\n'));
    expectNoCanary('the console', printed.join('\n'));
    expectNoCanary('a response', h.seen.join('\n'));
    expectNoCanary('an audit row', JSON.stringify(await state.listAudit(100)));
    expectNoCanary('the storage', dump(state));
    // The passwords were really there, sealed.
    expect([...state.sealedSecrets.keys()].filter((k) => k.startsWith('acct:')).length).toBeGreaterThanOrEqual(2);
  });
});
