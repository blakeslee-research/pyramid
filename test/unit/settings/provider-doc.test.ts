// The `providers` section (Run 2, S5a; src/settings/provider-doc.ts): the validation of one account at another provider
// (servers, ports, names, lists), the login object a password is bound to, one mailbox = one account, and the lenient reading:
// one bad account is dropped alone and stays stored, an unreadable section means no provider account.
import { describe, expect, it } from 'vitest';
import { ICLOUD_SERVERS } from '../../../src/core/provider-endpoints';
import { FAIL_CLOSED, MAX_ALLOWLIST, isPlainLabel, type PanelDoc, type SettingsProblem } from '../../../src/settings/doc';
import {
  FAIL_CLOSED_PROVIDERS, MAX_PROVIDERS_SECTION_BYTES, MAX_PROVIDER_ACCOUNTS, MAX_PROVIDER_ALLOWLIST, isOwnIcloud, isProviderId, loginKeysOf,
  parseProvidersSection, passwordRefNames, providerOwner, providerProblem, storedProviderIds, type ProviderAccountDef,
} from '../../../src/settings/provider-doc';
import { droppedProviderAccounts, validateDoc } from '../../../src/settings/validate';
import { panelAccount, panelApps, panelDoc } from '../config/helpers';

const OWN = 'pyramid.example.org';
const HASH = '0123456789ab';
const CAL = 'k1.L2NhbC9hLw';

/** A full account at example servers; `over` replaces members. */
function def(over: Partial<Record<keyof ProviderAccountDef, unknown>> = {}, id = 'box'): ProviderAccountDef {
  return {
    label: 'Box', kind: 'standard', tag: 'personal', address: 'me@example.org', aliases: ['alias@example.org'], user: 'me@example.org', smtpUser: null,
    enabled: true, readOnly: false, draftOnly: false,
    mail: { imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', smtpPort: 465, ops: { read: true, write: true, send: true }, folders: { sent: 'Sent Items' }, serverSavesSent: false },
    calendar: { root: 'https://dav.example.net/', hosts: ['p1.example.net'], ops: { read: true, write: true }, shared: [CAL] },
    contacts: { root: 'https://dav.example.net/cards/', hosts: [], ops: { read: true, write: false }, book: null },
    passwordRef: `acct:${id}:${HASH}`, ...over,
  } as ProviderAccountDef;
}
const mail = (over: Record<string, unknown> = {}): Record<string, unknown> => ({ ...def().mail!, ...over });
const calendar = (over: Record<string, unknown> = {}): Record<string, unknown> => ({ ...def().calendar!, ...over });
const contacts = (over: Record<string, unknown> = {}): Record<string, unknown> => ({ ...def().contacts!, ...over });
const problem = (over: Partial<Record<keyof ProviderAccountDef, unknown>>): string | null => {
  const p = providerProblem(def(over), OWN);
  return p === null ? null : `${p.field}:${p.reason}`;
};
const apple = (over: Partial<Record<keyof ProviderAccountDef, unknown>> = {}, id = 'apple'): ProviderAccountDef => def({
  kind: 'icloud', address: 'second@icloud.com', aliases: [], user: 'second@icloud.com', mail: mail(ICLOUD_SERVERS.mail as unknown as Record<string, unknown>),
  calendar: calendar({ root: ICLOUD_SERVERS.calendar.root, hosts: [] }), contacts: null, ...over,
}, id);

describe('providerProblem', () => {
  it('a full account, each service alone, and a further Apple Account are good', () => {
    expect(providerProblem(def(), OWN)).toBeNull();
    expect(problem({ calendar: null, contacts: null })).toBeNull();
    expect(problem({ mail: null, address: null, aliases: [], user: 'reader', contacts: null })).toBeNull();
    expect(problem({ outboundAllowlist: [], dailyCaps: {} })).toBeNull();
    expect(problem({ outboundAllowlist: ['a@example.org'], dailyCaps: { send: 0, deletes: 5 } })).toBeNull();
    expect(problem({ smtpUser: 'sender', user: 'dom\\user name' })).toBeNull();
    expect(providerProblem(apple(), OWN)).toBeNull();
  });

  it('exactly the members of an account, each of its type', () => {
    for (const v of [null, 5, 'x', [], new Map()]) expect(providerProblem(v, OWN)).toEqual({ field: '', reason: 'shape' });
    for (const k of Object.keys(def()) as (keyof ProviderAccountDef)[]) {
      const d = def() as unknown as Record<string, unknown>;
      delete d[k];
      expect(providerProblem(d, OWN), k).toEqual({ field: k, reason: 'shape' });
    }
    expect(providerProblem({ ...def(), password: 'x' }, OWN)).toEqual({ field: '', reason: 'shape' });
    expect(providerProblem({ ...def(), outboundAllowlist: undefined }, OWN)).toEqual({ field: '', reason: 'shape' });
  });

  it.each([
    ['label', { label: '' }, 'label:shape'], ['label length', { label: 'x'.repeat(61) }, 'label:too_long'], ['label space', { label: ' x' }, 'label:character'],
    ['kind', { kind: 'gmail' }, 'kind:shape'], ['tag', { tag: 'other' }, 'tag:shape'],
    ['address form', { address: 'Me@Example.org' }, 'address:address_invalid'], ['mail needs an address', { address: null, aliases: [] }, 'address:address_required'],
    ['six aliases', { aliases: [1, 2, 3, 4, 5, 6].map((n) => `a${n}@example.org`) }, 'aliases:too_many'],
    ['alias = address', { aliases: ['me@example.org'] }, 'aliases:duplicate'], ['alias form', { aliases: ['x'] }, 'aliases:address_invalid'],
    ['user', { user: '' }, 'user:shape'], ['user length', { user: 'x'.repeat(255) }, 'user:too_long'], ['user control', { user: 'a\r\nb' }, 'user:character'],
    ['user space', { user: 'me ' }, 'user:character'], ['a colon ends an HTTP Basic user name', { user: 'a:b' }, 'user:character'],
    ['smtpUser', { smtpUser: 'a\u0000' }, 'smtpUser:character'], ['smtpUser without mail', { mail: null, smtpUser: 'x' }, 'smtpUser:shape'],
    ['switch', { enabled: 'yes' }, 'enabled:shape'], ['no service', { mail: null, calendar: null, contacts: null }, ':no_service'],
    ['list', { outboundAllowlist: ['nope'] }, 'outboundAllowlist:address_invalid'],
    ['list length', { outboundAllowlist: Array.from({ length: 201 }, (_, i) => `a${i}@example.org`) }, 'outboundAllowlist:too_many'],
    ['caps action', { dailyCaps: { nope: 1 } }, 'dailyCaps:shape'], ['caps range', { dailyCaps: { send: 501 } }, 'dailyCaps/send:out_of_range'],
    ['password reference', { passwordRef: 'acct:box' }, 'passwordRef:password_ref'],
  ] as const)('%s', (_name, over, want) => {
    expect(problem(over as never)).toBe(want);
  });

  it('a user name with a colon is good for an account with mail only (it is never sent as HTTP Basic)', () => {
    expect(problem({ user: 'a:b', calendar: null, contacts: null })).toBeNull();
  });

  it('mail: the host rule on both hosts, ports 465 and 587 only, known roles, plain folder names', () => {
    for (const [over, want] of [
      [{ imapHost: '127.0.0.1' }, 'mail/imapHost:host_invalid'], [{ imapHost: 'imap.mail.me.com' }, 'mail/imapHost:host_is_icloud'],
      [{ smtpHost: `x.${OWN}` }, 'mail/smtpHost:host_forbidden'], [{ smtpHost: 'outlook.office365.com' }, 'mail/smtpHost:host_denied'],
      [{ smtpPort: 25 }, 'mail/smtpPort:out_of_range'], [{ smtpPort: '465' }, 'mail/smtpPort:out_of_range'], [{ imapPort: 143 }, 'mail:shape'],
      [{ ops: { read: true, write: true } }, 'mail/ops:shape'], [{ folders: { outbox: 'x' } }, 'mail/folders:shape'], [{ folders: { sent: '' } }, 'mail/folders/sent:shape'],
      [{ folders: { sent: 'x'.repeat(201) } }, 'mail/folders/sent:too_long'], [{ folders: { sent: 'a\nb' } }, 'mail/folders/sent:character'],
      [{ serverSavesSent: 1 }, 'mail/serverSavesSent:shape'],
    ] as const) expect(problem({ mail: mail(over) }), want).toBe(want);
  });

  it('calendar and contacts: a clean https address, at most four other hosts, calendar ids, a book path', () => {
    for (const [over, want] of [
      [{ root: 'http://dav.example.net/' }, 'calendar/root:host_invalid'], [{ root: 'https://dav.example.net:8443/' }, 'calendar/root:host_invalid'],
      [{ root: 'https://caldav.icloud.com/' }, 'calendar/root:host_is_icloud'], [{ root: `https://dav.example.net/${'a'.repeat(1_024)}` }, 'calendar/root:too_long'],
      [{ hosts: ['a.example.net', 'b.example.net', 'c.example.net', 'd.example.net', 'e.example.net'] }, 'calendar/hosts:too_many'],
      [{ hosts: ['dav.example.net'] }, 'calendar/hosts/0:duplicate'], [{ hosts: ['p1.example.net', 'localhost'] }, 'calendar/hosts/1:host_forbidden'],
      [{ ops: { read: true, write: true, send: true } }, 'calendar/ops:shape'], [{ shared: ['k2.box.AAAA'] }, 'calendar/shared:shape'], [{ shared: [CAL, CAL] }, 'calendar/shared:duplicate'],
      [{ shared: Array.from({ length: 51 }, (_, i) => `k1.AAAA${i}`) }, 'calendar/shared:too_many'],
    ] as const) expect(problem({ calendar: calendar(over) }), want).toBe(want);
    for (const [over, want] of [
      [{ book: 'card/' }, 'contacts/book:character'], [{ book: '/a b/' }, 'contacts/book:character'], [{ book: 5 }, 'contacts/book:shape'], [{ shared: [] }, 'contacts:shape'],
    ] as const) expect(problem({ contacts: contacts(over) }), want).toBe(want);
    expect(problem({ contacts: contacts({ book: '/user/addressbook%201/' }) })).toBeNull();
  });

  it('kind icloud: Apple\'s servers and nothing else', () => {
    expect(providerProblem(apple({ mail: mail() }), OWN)).toEqual({ field: 'mail', reason: 'icloud_servers' });
    expect(providerProblem(apple({ mail: mail({ ...ICLOUD_SERVERS.mail, smtpPort: 465 }) }), OWN)).toEqual({ field: 'mail', reason: 'icloud_servers' });
    expect(providerProblem(apple({ calendar: calendar() }), OWN)).toEqual({ field: 'calendar', reason: 'icloud_servers' });
    expect(providerProblem(apple({ calendar: calendar({ root: ICLOUD_SERVERS.calendar.root, hosts: ['p1.example.net'] }) }), OWN)).toEqual({ field: 'calendar', reason: 'icloud_servers' });
  });

  it('labels and send lists follow the same rules as every other account', () => {
    expect(MAX_PROVIDER_ALLOWLIST).toBe(MAX_ALLOWLIST);
    for (const l of ['Work', '\u{dc}', 'x'.repeat(60), 'Family \u{1F468}\u200D\u{1F469}', '', ' lead', 'x'.repeat(61), 'a\u202Eb', 'a\nb', '\uD800', 5]) {
      expect(problem({ label: l }) === null, String(l)).toBe(isPlainLabel(l));
    }
  });

  it('no answer holds a value', () => {
    const canary = 'canary-value-91';
    for (const p of [providerProblem(def({ user: `${canary}\u0000` }), OWN), providerProblem(def({ mail: mail({ imapHost: `${canary}_` }) }), OWN)]) expect(JSON.stringify(p)).not.toContain(canary);
  });
});

describe('ids and references', () => {
  it('an id is an account id, never icloud', () => {
    for (const v of ['box', 'a1', 'my-box-2']) expect(isProviderId(v), v).toBe(true);
    for (const v of ['icloud', 'x', 'Box', '1box', 'a_b', 'constructor!', 'a'.repeat(32), 5, null]) expect(isProviderId(v), String(v)).toBe(false);
  });

  it('a password reference names its account', () => {
    expect(passwordRefNames(`acct:box:${HASH}`, 'box')).toBe(true);
    for (const v of [`acct:box2:${HASH}`, `acct:box:${HASH}0`, `app:box:${HASH}`, 'acct:box', null]) expect(passwordRefNames(v, 'box'), String(v)).toBe(false);
  });
});

describe('providerOwner and one mailbox = one account', () => {
  it('the login object holds exactly what decides where the password goes', () => {
    expect(providerOwner('box', def())).toEqual({ account: 'box', endpoints: {
      kind: 'standard', user: 'me@example.org', smtpUser: null, mail: { imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', smtpPort: 465 },
      calendar: { root: 'https://dav.example.net/', hosts: ['p1.example.net'] }, contacts: { root: 'https://dav.example.net/cards/', hosts: [] },
    } });
    expect(providerOwner('apple', apple()).endpoints).toMatchObject({ mail: ICLOUD_SERVERS.mail, calendar: ICLOUD_SERVERS.calendar, contacts: null });
  });

  const same = (a: ProviderAccountDef, b: ProviderAccountDef): boolean => { const k = new Set(loginKeysOf(a)); return loginKeysOf(b).some((x) => k.has(x)); };
  it('the same IMAP user (any letter case) or address at one server, or the same user at one DAV server', () => {
    const only = def({ calendar: null, contacts: null });
    expect(same(only, def({ calendar: null, contacts: null, user: 'ME@EXAMPLE.ORG', address: 'x@example.org' }))).toBe(true);
    expect(same(only, def({ calendar: null, contacts: null, user: 'me' }))).toBe(true);   // the same address
    expect(same(only, def({ calendar: null, contacts: null, user: 'you', address: 'you@example.org' }))).toBe(false);
    expect(same(only, def({ calendar: null, contacts: null, mail: mail({ imapHost: 'imap.example.com' }) }))).toBe(false);
    // Mail and calendar with different passwords are two accounts, which is allowed.
    expect(same(only, def({ mail: null }))).toBe(false);
    expect(same(def({ mail: null, contacts: null }), def({ mail: null, calendar: null }))).toBe(true);
    expect(same(def({ mail: null, contacts: null }), def({ mail: null, calendar: null, user: 'reader' }))).toBe(false);
  });

  it('one account\'s address is what another signs in with: one mailbox, whichever is named first', () => {
    const short = def({ calendar: null, contacts: null, user: 'alice', address: 'alice@example.org' });
    const full = def({ calendar: null, contacts: null, user: 'alice@example.org', address: 'al@example.org' });
    expect(same(short, full)).toBe(true);
    expect(same(full, short)).toBe(true);
    expect(same(short, def({ calendar: null, contacts: null, user: 'ALICE@example.org', address: null }))).toBe(true);
    expect(same(short, def({ calendar: null, contacts: null, user: 'al@example.org', address: 'al@example.org' }))).toBe(false);
  });

  it('an Apple Account under any of its spellings, and the deployment\'s own', () => {
    expect(same(apple(), apple({ user: 'Second', address: 'other@example.org' }))).toBe(true);
    expect(same(apple(), apple({ user: 'other@example.org', address: 'second@me.com' }))).toBe(true);
    expect(same(apple(), apple({ user: 'third@icloud.com', address: 'third@icloud.com' }))).toBe(false);
    expect(isOwnIcloud(apple(), ['Second@me.com'])).toBe(true);
    expect(isOwnIcloud(apple(), ['second', 'x@example.org'])).toBe(true);
    expect(isOwnIcloud(apple(), ['owner@icloud.com'])).toBe(false);
    expect(isOwnIcloud(def(), ['me@example.org'])).toBe(false);
  });
});

describe('the section', () => {
  const section = (accounts: unknown, icloudPassword: unknown = null, minReader = 1): Record<string, unknown> => ({ providers: { minReader, items: { accounts, icloudPassword } } });
  const read = (sections: Record<string, unknown>) => validateDoc({ v: 1, sections } as unknown as PanelDoc);

  it('missing: null. Readable: every valid account, switched-off ones too, by id, frozen', () => {
    expect(read({}).view.providers).toBeNull();
    const v = read(section({ zeta: def({ user: 'z', address: 'z@example.org', enabled: false }, 'zeta'), alpha: def({}, 'alpha') }, { ref: `acct:icloud:${HASH}` }));
    expect(v.problems).toEqual([]);
    expect(v.view.providers!.accounts.map((a) => a.id)).toEqual(['alpha', 'zeta']);
    expect(v.view.providers).toMatchObject({ icloudPassword: true, failClosed: false });
    expect(Object.isFrozen(v.view.providers!.accounts[0]!.mail!.ops)).toBe(true);
    expect(v.view.providers!.accounts[0]).toEqual({ id: 'alpha', ...def({}, 'alpha') });
    expect(read(section({})).view.providers).toEqual({ accounts: [], icloudPassword: false, failClosed: false });
  });

  it('unreadable: no provider account at all and one problem; the other sections stay', () => {
    const many = Object.fromEntries(Array.from({ length: MAX_PROVIDER_ACCOUNTS + 1 }, (_, i) => [`a${i}`, def({ user: `u${i}`, address: `u${i}@example.org` }, `a${i}`)]));
    const huge = { box: { ...def(), label: 'x'.repeat(MAX_PROVIDERS_SECTION_BYTES) } };
    for (const s of [section({}, null, 2), section([]), section({}, { ref: `acct:box:${HASH}` }), section({}, { ref: `acct:icloud:${HASH}`, x: 1 }),
      { providers: { minReader: 1, items: { accounts: {}, icloudPassword: null, extra: 1 } } }, { providers: 'x' }, section(many), section(huge)]) {
      const v = read({ ...s, icloud: { minReader: 1, items: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } } });
      expect(v.view.providers, JSON.stringify(s).slice(0, 80)).toEqual(FAIL_CLOSED_PROVIDERS);
      expect(v.problems).toEqual([{ code: 'settings_section_unreadable', section: 'providers' }]);
      expect(v.view.icloud!.ops.send).toBe(true);
    }
    expect(FAIL_CLOSED.providers).toBe(FAIL_CLOSED_PROVIDERS);
  });

  it('one bad account is dropped alone, with a code and no value, and stays stored', () => {
    const doc = section({ box: def(), bad: def({ user: 'b', address: 'b@example.org', mail: mail({ smtpPort: 25 }) }, 'bad'), wrong: def({ user: 'w', address: 'w@example.org' }, 'box'), 'Not an id': def() });
    const v = read(doc);
    expect(v.view.providers!.accounts.map((a) => a.id)).toEqual(['box']);
    expect(v.problems).toEqual([
      { code: 'provider_account_dropped', section: 'providers', field: 'id', reason: 'id_invalid' },
      { code: 'provider_account_dropped', section: 'providers', account: 'bad', field: 'mail/smtpPort', reason: 'out_of_range' },
      { code: 'provider_account_dropped', section: 'providers', account: 'wrong', field: 'passwordRef', reason: 'password_ref' },
    ]);
    expect(droppedProviderAccounts(v)).toEqual([{ id: 'bad', field: 'mail/smtpPort', reason: 'out_of_range' }, { id: 'wrong', field: 'passwordRef', reason: 'password_ref' }]);
    expect(Object.keys((v.doc!.sections.providers as { items: { accounts: object } }).items.accounts)).toContain('bad');
  });

  it('two accounts at one mailbox are both left out; an id a sign-in account has stays that account\'s, dropped or not', async () => {
    const twins = read(section({ box: def(), twin: def({ calendar: null, contacts: null }, 'twin'), other: def({ user: 'o', address: 'o@example.org' }, 'other') }));
    expect(twins.view.providers!.accounts.map((a) => a.id)).toEqual(['other']);
    expect(droppedProviderAccounts(twins)).toEqual([{ id: 'box', field: 'user', reason: 'same_mailbox' }, { id: 'twin', field: 'user', reason: 'same_mailbox' }]);
    for (const app of ['ms', 'gone']) {
      const v = validateDoc(panelDoc({ apps: await panelApps(), accounts: [panelAccount('box', app)], extra: section({ box: def() }) }));
      expect(v.view.providers!.accounts).toEqual([]);
      expect(droppedProviderAccounts(v)).toEqual([{ id: 'box', field: 'id', reason: 'id_taken' }]);
    }
  });

  it('parseProvidersSection raises no problem for a section it cannot read', () => {
    const problems: SettingsProblem[] = [];
    expect(parseProvidersSection({}, { accounts: 5, icloudPassword: null }, new Set(), problems)).toBeNull();
    expect(problems).toEqual([]);
  });

  it('storedProviderIds: every stored id, dropped ones included; null when the items cannot be read', () => {
    expect([...storedProviderIds({ accounts: { box: def(), bad: 5 }, icloudPassword: null })!]).toEqual(['box', 'bad']);
    for (const items of [undefined, null, {}, { accounts: [] }, { accounts: {}, icloudPassword: 'x' }]) expect(storedProviderIds(items), JSON.stringify(items)).toBeNull();
  });
});
