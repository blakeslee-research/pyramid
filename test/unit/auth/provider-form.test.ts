// The forms of password accounts (S5a, src/auth/provider-form.ts): the ready-made choices, how a form becomes the planner's
// edit, that the password is in no field the confirm page posts back, and what is refused.
import { describe, expect, it } from 'vitest';
import { deriveAccountId } from '../../../src/auth/owner';
import {
  APPLE_SHAPE_WARNING, PASSWORD_AGAIN_REASON, PASSWORD_FORM_REASON, PASSWORD_NEEDED_REASON, PROVIDER_CHOICES, appleShapeWarning,
  blankProviderForm, davRootOf, formOfAccount, parseProviderForm, passwordFits, providerChoice, type ProviderFormContext,
  type ProviderFormResult,
} from '../../../src/auth/provider-form';
import { checkProviderHost, checkProviderRoot } from '../../../src/core/owner-host';
import { ICLOUD_SERVERS } from '../../../src/core/provider-endpoints';
import { providerProblem, type ProviderAccount } from '../../../src/settings/provider-doc';

const PW = 'fake-form-password-1';

const EXISTING: ProviderAccount = {
  id: 'work-mail', label: 'Work mail', kind: 'standard', tag: 'work', address: 'alice@example.org', aliases: [], user: 'alice@example.org',
  smtpUser: null, enabled: false, readOnly: true, draftOnly: true,
  mail: {
    imapHost: 'mail.example.org', smtpHost: 'smtp.example.org', smtpPort: 587, ops: { read: true, write: false, send: false },
    folders: { sent: 'INBOX.Sent' }, serverSavesSent: false,
  },
  calendar: { root: 'https://dav.example.net/', hosts: [], ops: { read: true, write: false }, shared: [] },
  contacts: { root: 'https://dav.example.net/', hosts: [], ops: { read: true, write: true }, book: '/books/one/' },
  outboundAllowlist: ['friend@example.org'], dailyCaps: { send: 3 }, passwordRef: 'acct:work-mail:000000000000',
};

function ctx(o: Partial<ProviderFormContext> = {}): ProviderFormContext {
  return { stage: 'plan', accounts: [], takenIds: async () => new Set<string>(), deriveId: deriveAccountId, ...o };
}
const parse = (edit: string, fields: Record<string, string>, c: ProviderFormContext = ctx()): Promise<ProviderFormResult | null> =>
  parseProviderForm(edit, (n) => fields[n] ?? '', c);

async function ok(edit: string, fields: Record<string, string>, c?: ProviderFormContext): Promise<Extract<ProviderFormResult, { ok: true }>> {
  const r = await parse(edit, fields, c);
  if (r === null || !r.ok) throw new Error(`not accepted: ${JSON.stringify(r)}`);
  return r;
}
async function reasons(edit: string, fields: Record<string, string>, c?: ProviderFormContext): Promise<string[]> {
  const r = await parse(edit, fields, c);
  if (r === null || r.ok) throw new Error('accepted');
  return r.reasons;
}

const NEW: Record<string, string> = {
  id: '', create: '1', part: '', choice: 'fastmail', label: 'Work mail', tag: 'personal', address: 'Alice@Example.org', user: '',
  secret: PW, mail: '1', calendar: '1', contacts: '1', imapHost: 'IMAP.Fastmail.com', smtpHost: 'smtp.fastmail.com', smtpPort: '465',
  calendarRoot: 'caldav.fastmail.com', contactsRoot: 'https://carddav.fastmail.com',
};

describe('the ready-made choices', () => {
  it('prefill servers that pass the host rule, on the standard ports', () => {
    for (const c of PROVIDER_CHOICES) {
      const f = blankProviderForm(c);
      expect(f.isNew).toBe(true);
      expect(['465', '587']).toContain(f.smtpPort);
      if (c.kind === 'icloud' || c.key === 'other') continue;
      expect(checkProviderHost(c.imapHost, 'bridge.test'), c.key).toBeNull();
      expect(checkProviderHost(c.smtpHost, 'bridge.test'), c.key).toBeNull();
      for (const root of [c.calendarRoot, c.contactsRoot]) if (root !== '') expect(checkProviderRoot(root, 'bridge.test'), c.key).toBeNull();
    }
    expect(providerChoice('yahoo')?.services).toEqual({ mail: true, calendar: false, contacts: false });
    expect(providerChoice('icloud')?.imapHost).toBe(ICLOUD_SERVERS.mail.imapHost);
    expect(providerChoice('gmx')).toBeNull();
  });
});

describe('small rules', () => {
  it('a calendar or contacts address is written as the URL parser writes it', () => {
    expect(davRootOf('dav.example.net')).toBe('https://dav.example.net/');
    expect(davRootOf(' https://DAV.example.net:443/remote.php/dav ')).toBe('https://dav.example.net/remote.php/dav');
    for (const bad of ['', 'http://dav.example.net/', 'https://u:p@dav.example.net/', 'https://dav.example.net:8443/', 'dav.example.net/?a=1',
      'dav.example.net/#x', 'two words']) expect(davRootOf(bad), bad).toBeNull();
  });
  it('a password is 4 to 256 characters without a control character or an outer space', () => {
    expect(passwordFits('abcd')).toBe(true);
    expect(passwordFits('with spaces inside ünd more')).toBe(true);
    for (const bad of ['abc', ' abcd', 'abcd ', 'ab\ncd', 'x'.repeat(257)]) expect(passwordFits(bad)).toBe(false);
  });
  it('warns when an iCloud password does not look like Apple’s app passwords', () => {
    expect(appleShapeWarning('abcd-efgh-ijkl-mnop')).toBeNull();
    expect(appleShapeWarning(null)).toBeNull();
    expect(appleShapeWarning('My Apple Password 1')).toBe(APPLE_SHAPE_WARNING);
  });
});

describe('provider-put', () => {
  it('builds a new account, normalized, with everything on and the password outside the confirm fields', async () => {
    const r = await ok('provider-put', NEW);
    expect(r.secret).toBe(PW);
    expect(r.edit).toMatchObject({ kind: 'provider.put', id: 'work-mail', create: true, password: PW });
    if (r.edit.kind !== 'provider.put') throw new Error('kind');
    expect(r.edit.account).toMatchObject({
      label: 'Work mail', address: 'alice@example.org', user: 'alice@example.org', enabled: true, readOnly: false, draftOnly: false,
      mail: { imapHost: 'imap.fastmail.com', smtpPort: 465, ops: { read: true, write: true, send: true }, folders: {} },
      calendar: { root: 'https://caldav.fastmail.com/', ops: { read: true, write: true }, shared: [] },
      contacts: { root: 'https://carddav.fastmail.com/', book: null },
    });
    expect(providerProblem({ ...r.edit.account, passwordRef: 'acct:work-mail:000000000000' }, 'bridge.test')).toBeNull();
    expect(JSON.stringify(r.fields)).not.toContain(PW);
    expect(JSON.stringify(r.form)).not.toContain(PW);
    expect(r.fields).toMatchObject({ edit: 'provider-put', id: 'work-mail', create: '1', secretSet: '1' });
    expect(r.home).toBe('/owner/provider-account?id=work-mail');
  });

  it('the confirm form’s fields give the same edit again, with the password typed once more', async () => {
    const first = await ok('provider-put', NEW);
    const again = await ok('provider-put', { ...first.fields, secret: PW }, ctx({ stage: 'apply' }));
    expect(again.edit).toEqual(first.edit);
    expect(await reasons('provider-put', { ...first.fields }, ctx({ stage: 'apply' }))).toContain(PASSWORD_AGAIN_REASON);
  });

  it('refuses a new account without a password, with a bad one, or with no service', async () => {
    expect(await reasons('provider-put', { ...NEW, secret: '' })).toContain(PASSWORD_NEEDED_REASON);
    expect(await reasons('provider-put', { ...NEW, secret: 'abc' })).toContain(PASSWORD_FORM_REASON);
    expect((await reasons('provider-put', { ...NEW, mail: '', calendar: '', contacts: '' })).join(' ')).toContain('at least one');
    expect((await reasons('provider-put', { ...NEW, imapHost: 'imap.example.org:993' })).join(' ')).toContain('name only');
    const refused = await parse('provider-put', { ...NEW, address: 'nonsense' });
    expect(refused).toMatchObject({ ok: false });
    expect(JSON.stringify(refused)).not.toContain(PW);
  });

  it('writes Apple’s servers for iCloud, whatever was posted', async () => {
    const r = await ok('provider-put', { ...NEW, choice: 'icloud', imapHost: 'evil.example.com', calendarRoot: 'https://evil.example.com/', secret: 'abcd-efgh-ijkl-mnop' });
    if (r.edit.kind !== 'provider.put') throw new Error('kind');
    expect(r.edit.account.kind).toBe('icloud');
    expect(r.edit.account.mail).toMatchObject({ ...ICLOUD_SERVERS.mail });
    expect(r.edit.account.calendar?.root).toBe(ICLOUD_SERVERS.calendar.root);
    expect(JSON.stringify(r)).not.toContain('evil.example.com');
  });

  it('a change of an account keeps its switches, lists, limits, folders and book; no password keeps the stored one', async () => {
    const form = formOfAccount(EXISTING);
    const fields: Record<string, string> = {
      id: EXISTING.id, create: '0', part: '', choice: form.choice, label: 'Renamed', tag: 'work', address: form.address, user: form.user,
      mail: '1', calendar: '1', contacts: '1', imapHost: form.imapHost, smtpHost: form.smtpHost, smtpPort: form.smtpPort,
      calendarRoot: form.calendarRoot, contactsRoot: form.contactsRoot,
    };
    const r = await ok('provider-put', fields, ctx({ accounts: [EXISTING] }));
    expect(r.secret).toBeNull();
    const { id: _id, passwordRef: _ref, ...def } = EXISTING;
    expect(r.edit).toEqual({ kind: 'provider.put', id: 'work-mail', create: false, account: { ...def, label: 'Renamed' } });
    expect(await reasons('provider-put', { ...fields, id: 'gone' }, ctx({ accounts: [EXISTING] }))).toHaveLength(1);
  });

  it('keeps the shared calendars only while the calendar server and the user name stay the same', async () => {
    const cal = `k1.${'a'.repeat(16)}`;
    const account: ProviderAccount = { ...EXISTING, calendar: { ...EXISTING.calendar!, shared: [cal] } };
    const form = formOfAccount(account);
    const fields: Record<string, string> = {
      id: account.id, create: '0', part: '', choice: form.choice, label: account.label, tag: 'work', address: form.address, user: form.user,
      mail: '1', calendar: '1', contacts: '1', imapHost: form.imapHost, smtpHost: form.smtpHost, smtpPort: form.smtpPort,
      calendarRoot: form.calendarRoot, contactsRoot: form.contactsRoot,
    };
    const shared = async (over: Record<string, string>): Promise<readonly string[] | undefined> => {
      const r = await ok('provider-put', { ...fields, ...over }, ctx({ accounts: [account] }));
      return r.edit.kind === 'provider.put' ? r.edit.account.calendar?.shared : undefined;
    };
    expect(await shared({})).toEqual([cal]);
    expect(await shared({ label: 'Renamed', imapHost: 'imap.example.net' })).toEqual([cal]);
    expect(await shared({ calendarRoot: 'https://dav.example.com/' })).toEqual([]);
    expect(await shared({ calendarRoot: 'https://dav.example.net/other/' })).toEqual([]);
    expect(await shared({ user: 'bob@example.org' })).toEqual([]);
  });

  it('a new account never takes an id that is taken', async () => {
    const r = await ok('provider-put', NEW, ctx({ takenIds: async () => new Set(['work-mail']) }));
    expect(r.edit).toMatchObject({ id: 'work-mail-2' });
    expect(await parse('provider-put', { ...NEW, id: 'work-mail' }, ctx({ stage: 'apply', takenIds: async () => new Set(['work-mail']) })))
      .toMatchObject({ ok: false });
    expect(await parse('provider-put', NEW, ctx({ takenIds: async () => null }))).toMatchObject({ ok: false });
  });

  it('changes only the folders, or only the address book, of a saved account', async () => {
    const c = ctx({ accounts: [EXISTING] });
    const folders = await ok('provider-put', { id: 'work-mail', part: 'folders', 'has.sent': '1', 'folder.sent': '', 'has.trash': '1', 'folder.trash': 'Bin ', 'folder.junk': 'ignored' }, c);
    if (folders.edit.kind !== 'provider.put') throw new Error('kind');
    expect(folders.edit.account.mail?.folders).toEqual({ trash: 'Bin ' });
    expect(folders.edit.create).toBe(false);
    const book = await ok('provider-put', { id: 'work-mail', part: 'book', book: '' }, c);
    if (book.edit.kind !== 'provider.put') throw new Error('kind');
    expect(book.edit.account.contacts?.book).toBeNull();
    expect(await parse('provider-put', { id: 'work-mail', part: 'other' }, c)).toMatchObject({ ok: false });
  });
});

describe('the other forms', () => {
  const c = ctx({ accounts: [EXISTING] });
  it('switches: per service, only for the services the account has', async () => {
    const r = await ok('account-switches', { account: 'work-mail', enabled: '1', mailRead: '1', mailSend: '1', calendarRead: '1' }, c);
    expect(r.edit).toEqual({
      kind: 'provider.update', id: 'work-mail', patch: {
        enabled: true, readOnly: false, draftOnly: false,
        ops: { mail: { read: true, write: false, send: true }, calendar: { read: true, write: false }, contacts: { read: false, write: false } },
      },
    });
  });
  it('rename, remove and shared calendars', async () => {
    expect((await ok('account-rename', { account: 'work-mail', label: '  New   name ' }, c)).edit)
      .toEqual({ kind: 'provider.update', id: 'work-mail', patch: { label: 'New name' } });
    const gone = await ok('provider-remove', { account: 'work-mail' }, c);
    expect(gone).toMatchObject({ edit: { kind: 'provider.remove', id: 'work-mail' }, removed: 'work-mail' });
    // A stored account this version cannot apply is not in the list and can still be removed; iCloud never.
    expect((await ok('provider-remove', { account: 'dropped-one' }, c)).edit).toEqual({ kind: 'provider.remove', id: 'dropped-one' });
    expect(await parse('provider-remove', { account: 'icloud' }, c)).toMatchObject({ ok: false });
    const cal = `k1.${'a'.repeat(16)}`;
    expect(await parse('provider-shared', { account: 'work-mail', calendar: cal, on: '0' }, c)).toMatchObject({ ok: false });
    expect(await parse('provider-shared', { account: 'work-mail', calendar: 'not an id', on: '1' }, c)).toMatchObject({ ok: false });
  });
  it('a form about another kind of account is not read here', async () => {
    expect(await parse('account-rename', { account: 'google-one', label: 'x' }, c)).toBeNull();
    expect(await parse('account-switches', { account: 'google-one' }, c)).toBeNull();
  });
  it('the iCloud password: set with it typed twice, taken back with nothing', async () => {
    const set = await ok('icloud-password', { secret: 'abcd-efgh-ijkl-mnop' });
    expect(set.edit).toEqual({ kind: 'icloud.password', password: 'abcd-efgh-ijkl-mnop' });
    expect(set.fields).toEqual({ edit: 'icloud-password', secretSet: '1' });
    expect(await reasons('icloud-password', { secretSet: '1' }, ctx({ stage: 'apply' }))).toContain(PASSWORD_AGAIN_REASON);
    expect(await reasons('icloud-password', {})).toHaveLength(1);
    expect((await ok('icloud-password-back', {})).edit).toEqual({ kind: 'icloud.password', password: null });
  });
});
