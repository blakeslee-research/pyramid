// The forms of password accounts on the owner panel (S5a): an account at another provider, and the iCloud password. A form is
// turned into the planner's edit (provider.put, provider.update, provider.remove, icloud.password), which then decides whether
// the change needs the passkey. Nothing here decides that, and nothing here stores anything.
//
// Form fields (the confirm page posts the same fields again, normalized; the password is never among them, it is asked again
// in the field `secret`):
//   provider-put          id ('' = new), create ('1' | '0'), part ('' = the account's details), choice, label, tag, address,
//                         aliases, user, smtpUser, mail, calendar, contacts, imapHost, smtpHost, smtpPort, serverSavesSent,
//                         calendarRoot, calendarHosts, contactsRoot, contactsHosts, secret
//                         part=folders: id, folder.<role> ('' = found by itself); part=book: id, book ('' = found by itself)
//   provider-remove       account
//   provider-shared       account, calendar, on ('1' | '0')
//   account-switches      account, enabled, readOnly, draftOnly, mailRead, mailWrite, mailSend, calendarRead, calendarWrite,
//                         contactsRead, contactsWrite (for a password account; the other accounts have their own fields)
//   account-rename        account, label
//   icloud-password       secret
//   icloud-password-back  (nothing)
//
// What Pyramid sends a password to is decided by the settings code and the egress; the ready-made choices below only fill in
// the form's server names.
import { normalizeAddress } from '../core/address';
import { ICLOUD_SERVERS } from '../core/provider-endpoints';
import { ID_PATTERNS } from '../core/ids';
import { ICLOUD_ACCOUNT, isPlainLabel } from '../settings/doc';
import type { ProviderAccount, ProviderAccountDef } from '../settings/provider-doc';
import type { ProviderEdit } from '../settings/provider-plan';
import { isAccountId } from '../state/state-keys';
import type { ProviderChoiceKey, ProviderFormView } from './pages/types';

export const PROVIDER_ACCOUNT_PATH = '/owner/provider-account';
export const PROVIDER_CHECK_PATH = '/owner/provider-account/check';
export const providerAccountPath = (id: string): string => `${PROVIDER_ACCOUNT_PATH}?id=${encodeURIComponent(id)}`;
export const ICLOUD_PAGE_PATH = `/owner/account?id=${ICLOUD_ACCOUNT}`;

/** The folder roles the owner can choose a folder for (the inbox is always INBOX). */
export const FOLDER_ROLES = ['sent', 'drafts', 'trash', 'junk', 'archive'] as const;
export type FolderRole = (typeof FOLDER_ROLES)[number];

/** One ready-made choice of the first step: only prefilled text. */
export interface ProviderChoice {
  readonly key: ProviderChoiceKey;
  readonly name: string;
  /** What the choice is for, on the first step. */
  readonly about: string;
  readonly kind: 'standard' | 'icloud';
  /** Which services the form ticks at first, and which it offers. */
  readonly services: Readonly<{ mail: boolean; calendar: boolean; contacts: boolean }>;
  readonly imapHost: string;
  readonly smtpHost: string;
  readonly smtpPort: '465' | '587';
  readonly calendarRoot: string;
  readonly contactsRoot: string;
  /** Where to get an app password, in one or two sentences. */
  readonly passwordHint: string;
}

const ALL = Object.freeze({ mail: true, calendar: true, contacts: true });
const MAIL_ONLY = Object.freeze({ mail: true, calendar: false, contacts: false });

// Server names as each provider's own help pages give them (checked 2026-12-31).
export const PROVIDER_CHOICES: readonly ProviderChoice[] = Object.freeze([
  Object.freeze({
    key: 'fastmail' as const, name: 'Fastmail', about: 'Mail, calendars and contacts at Fastmail.', kind: 'standard' as const, services: ALL,
    imapHost: 'imap.fastmail.com', smtpHost: 'smtp.fastmail.com', smtpPort: '465' as const,
    calendarRoot: 'https://caldav.fastmail.com/', contactsRoot: 'https://carddav.fastmail.com/',
    passwordHint: 'Fastmail needs an app password; your normal password is refused. Create one in Fastmail’s settings under Privacy & Security. Fastmail’s Basic plan does not offer this access.',
  }),
  Object.freeze({
    key: 'mailbox' as const, name: 'mailbox.org', about: 'Mail, calendars and contacts at mailbox.org.', kind: 'standard' as const, services: ALL,
    imapHost: 'imap.mailbox.org', smtpHost: 'smtp.mailbox.org', smtpPort: '465' as const,
    calendarRoot: 'https://dav.mailbox.org/', contactsRoot: 'https://dav.mailbox.org/',
    passwordHint: 'mailbox.org asks for an app password in every external program: create one at mailbox.org and type that one, not your normal password.',
  }),
  Object.freeze({
    key: 'yahoo' as const, name: 'Yahoo (mail only)', about: 'Yahoo Mail. Pyramid offers no calendar or contacts for Yahoo.', kind: 'standard' as const,
    services: MAIL_ONLY, imapHost: 'imap.mail.yahoo.com', smtpHost: 'smtp.mail.yahoo.com', smtpPort: '465' as const,
    calendarRoot: '', contactsRoot: '',
    passwordHint: 'Yahoo needs an app password; create one in your Yahoo account’s security settings.',
  }),
  Object.freeze({
    key: 'icloud' as const, name: 'iCloud (another Apple Account)', about: 'A second Apple Account. Your own iCloud account is already there.',
    kind: 'icloud' as const, services: ALL, imapHost: ICLOUD_SERVERS.mail.imapHost, smtpHost: ICLOUD_SERVERS.mail.smtpHost, smtpPort: '587' as const,
    calendarRoot: ICLOUD_SERVERS.calendar.root, contactsRoot: ICLOUD_SERVERS.contacts.root,
    passwordHint: 'Type an app-specific password made for this Apple Account at account.apple.com. Never type the Apple Account password itself.',
  }),
  Object.freeze({
    key: 'other' as const, name: 'Other', about: 'Any provider that offers IMAP and SMTP, CalDAV or CardDAV on the standard secure ports.',
    kind: 'standard' as const, services: MAIL_ONLY, imapHost: '', smtpHost: '', smtpPort: '465' as const, calendarRoot: '', contactsRoot: '',
    passwordHint: 'Use an app password if your provider offers one.',
  }),
]);

export function providerChoice(key: string): ProviderChoice | null {
  return PROVIDER_CHOICES.find((c) => c.key === key) ?? null;
}

export const PASSWORD_FORM_REASON = 'A password is 4 to 256 characters. Copy it again exactly as the provider shows it.';
export const PASSWORD_NEEDED_REASON = 'Type the password: a new account needs it.';
export const ICLOUD_PASSWORD_NEEDED_REASON = 'Type the app-specific password.';
export const PASSWORD_AGAIN_REASON = 'Type the password once more to confirm the change. Nothing was saved.';
export const ACCOUNT_GONE_REASON = 'That account does not exist (any more).';
export const ID_TAKEN_REASON = 'This account’s id is in use now. Start again from Add an account.';
export const NAME_UNUSABLE_REASON = 'Choose a different name.';
export const IDS_UNKNOWN_REASON = 'Pyramid could not check which account names are free just now. Nothing was changed. Try again.';
const LABEL_REASON = 'Enter a name of 1 to 60 characters (letters, digits, spaces and punctuation).';
const FORM_REASON = 'That form was not filled in correctly.';

/** An app-specific password as Apple shows it: four groups of four lowercase letters. */
const APPLE_APP_PASSWORD_SHAPE_RE = /^[a-z]{4}-[a-z]{4}-[a-z]{4}-[a-z]{4}$/;
export const APPLE_SHAPE_WARNING = 'What you typed does not look like an app-specific password, which is four groups of four letters (xxxx-xxxx-xxxx-xxxx). If it is your Apple Account password, cancel now: that password must never be stored here. Make an app-specific password at account.apple.com instead.';

/** The warning about a typed iCloud password, or null when it has Apple's shape (or none was typed). */
export function appleShapeWarning(password: string | null): string | null {
  return password === null || APPLE_APP_PASSWORD_SHAPE_RE.test(password) ? null : APPLE_SHAPE_WARNING;
}

/** 4 to 256 characters without a control character or a space at either end. */
export function passwordFits(p: string): boolean {
  return p.length >= 4 && p.length <= 256 && p.trim() === p && !/\p{Cc}/u.test(p);
}

/**
 * A DAV address as the settings store it: a bare host or an https address, written the way the URL parser writes it. null: not
 * an https address on the standard port, or it holds a user name, a password, a query or a fragment.
 */
export function davRootOf(typed: string): string | null {
  const t = typed.trim();
  if (t === '' || /\s/.test(t)) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `https://${t}`;
  try {
    const u = new URL(withScheme);
    if (u.protocol !== 'https:' || u.username !== '' || u.password !== '' || u.port !== '' || u.search !== '' || u.hash !== '') return null;
    return u.href;
  } catch {
    return null;
  }
}

const words = (s: string): string[] => s.split(/[\s,;]+/).filter((x) => x.length > 0);
const b01 = (x: boolean): string => (x ? '1' : '');

/** The form of the first visit for a choice. */
export function blankProviderForm(c: ProviderChoice): ProviderFormView {
  return {
    id: '', isNew: true, choice: c.key, kind: c.kind, label: '', tag: 'personal', address: '', aliases: '', user: '', smtpUser: '',
    mail: c.services.mail, calendar: c.services.calendar, contacts: c.services.contacts, imapHost: c.imapHost, smtpHost: c.smtpHost,
    smtpPort: c.smtpPort, serverSavesSent: false, calendarRoot: c.calendarRoot, calendarHosts: '', contactsRoot: c.contactsRoot, contactsHosts: '',
  };
}

/** The ready-made choice a stored account looks like (only for the hints of its editor). */
export function choiceOfAccount(a: Pick<ProviderAccountDef, 'kind' | 'mail' | 'calendar' | 'contacts'>): ProviderChoiceKey {
  if (a.kind === 'icloud') return 'icloud';
  const found = PROVIDER_CHOICES.find((c) => c.kind === 'standard' && c.key !== 'other'
    && (a.mail === null ? c.calendarRoot !== '' && (a.calendar?.root === c.calendarRoot || a.contacts?.root === c.contactsRoot)
      : a.mail.imapHost === c.imapHost));
  return found?.key ?? 'other';
}

/** The stored account as its editor's form. */
export function formOfAccount(a: Readonly<ProviderAccount>): ProviderFormView {
  const choice = choiceOfAccount(a);
  const c = providerChoice(choice) as ProviderChoice;
  return {
    id: a.id, isNew: false, choice, kind: a.kind, label: a.label, tag: a.tag, address: a.address ?? '', aliases: a.aliases.join(' '),
    user: a.user, smtpUser: a.smtpUser ?? '', mail: a.mail !== null, calendar: a.calendar !== null, contacts: a.contacts !== null,
    imapHost: a.mail?.imapHost ?? c.imapHost, smtpHost: a.mail?.smtpHost ?? c.smtpHost,
    smtpPort: a.mail === null ? c.smtpPort : a.mail.smtpPort === 587 ? '587' : '465', serverSavesSent: a.mail?.serverSavesSent === true,
    calendarRoot: a.calendar?.root ?? c.calendarRoot, calendarHosts: (a.calendar?.hosts ?? []).join(' '),
    contactsRoot: a.contacts?.root ?? c.contactsRoot, contactsHosts: (a.contacts?.hosts ?? []).join(' '),
  };
}

/** The forms this module reads for every account. */
export const PROVIDER_EDITS = ['provider-put', 'provider-remove', 'provider-shared', 'icloud-password', 'icloud-password-back'] as const;
export function isProviderEditName(edit: string): boolean {
  return (PROVIDER_EDITS as readonly string[]).includes(edit);
}
/** The forms every account has; for a password account this module reads them. */
export const SHARED_ACCOUNT_EDITS: ReadonlySet<string> = new Set(['account-rename', 'account-switches', 'account-remove']);

export interface ProviderFormContext {
  readonly stage: 'plan' | 'apply';
  /** The password accounts of the settings as they are now. */
  readonly accounts: readonly Readonly<ProviderAccount>[];
  /** The ids a new account must not take; null: could not be checked. Asked only for a new account. */
  readonly takenIds: () => Promise<ReadonlySet<string> | null>;
  readonly deriveId: (label: string, taken: ReadonlySet<string>) => string | null;
}

export type ProviderFormResult =
  | {
    ok: true; edit: ProviderEdit; fields: Record<string, string>;
    /** The password this edit stores (write-only), or null. */
    secret: string | null;
    back: string; home: string;
    /** provider-put of an account's details: what was typed, so that a refusal of the planner can show the form again. */
    form?: ProviderFormView;
    /** provider-remove: the account, for the clean-up step. */
    removed?: string;
  }
  | { ok: false; reasons: string[]; back: string; form?: ProviderFormView };

const refused = (back: string, ...reasons: string[]): ProviderFormResult => ({ ok: false, reasons, back });

/** The password of a plan or confirm form. `error`: the confirm form of a change with a password came without it. */
function typedPassword(get: (n: string) => string, stage: 'plan' | 'apply'): { password: string; error: string | null } {
  let password = '';
  if (stage === 'plan') password = get('secret').trim();
  else if (get('secretSet') === '1') {
    password = get('secret').trim();
    if (password === '') return { password, error: PASSWORD_AGAIN_REASON };
  }
  return { password, error: password !== '' && !passwordFits(password) ? PASSWORD_FORM_REASON : null };
}

/** The account as an edit carries it (no password reference: the planner sets it). */
function withoutRef(a: Readonly<ProviderAccount>): Omit<ProviderAccountDef, 'passwordRef'> {
  const { id: _id, passwordRef: _ref, ...def } = a;
  return def;
}

async function putDetails(get: (n: string) => string, ctx: ProviderFormContext): Promise<ProviderFormResult> {
  const create = get('create') === '1';
  let id = get('id');
  const existing = create ? null : ctx.accounts.find((a) => a.id === id) ?? null;
  if (!create && existing === null) return refused('/owner/accounts', ACCOUNT_GONE_REASON);
  const choice = providerChoice(get('choice')) ?? providerChoice(existing === null ? 'other' : choiceOfAccount(existing)) as ProviderChoice;
  const kind = existing === null ? choice.kind : existing.kind;
  const icloud = kind === 'icloud';
  const back = existing === null ? `${PROVIDER_ACCOUNT_PATH}?new=1&choice=${choice.key}` : providerAccountPath(existing.id);
  const reasons: string[] = [];

  const label = get('label').replace(/\s+/g, ' ').trim();
  if (!isPlainLabel(label)) reasons.push(LABEL_REASON);
  const tag = get('tag') === 'work' ? 'work' : 'personal';
  const mail = get('mail') === '1';
  const calendar = get('calendar') === '1';
  const contacts = get('contacts') === '1';
  if (!mail && !calendar && !contacts) reasons.push('Tick at least one of Mail, Calendar and Contacts.');

  const addressTyped = get('address').trim();
  const address = addressTyped === '' ? null : normalizeAddress(addressTyped);
  if (addressTyped !== '' && address === null) reasons.push('The email address is not a valid address.');
  else if (mail && addressTyped === '') reasons.push('Enter the account’s email address.');
  const aliasList = words(get('aliases')).map((x) => ({ typed: x, address: normalizeAddress(x) }));
  if (aliasList.length > 5) reasons.push('Enter at most 5 further addresses of your own.');
  else if (aliasList.some((x) => x.address === null)) reasons.push('One of your further addresses is not a valid email address.');
  const aliases = [...new Set(aliasList.flatMap((x) => (x.address === null ? [] : [x.address])))];

  const userTyped = get('user').trim();
  const user = userTyped !== '' ? userTyped : address ?? '';
  if (user === '') reasons.push('Enter the user name you sign in with.');
  else if (user.length > 254 || /\p{Cc}/u.test(user)) reasons.push('The user name is not accepted.');
  const smtpTyped = icloud ? '' : get('smtpUser').trim();
  if (smtpTyped.length > 254 || /\p{Cc}/u.test(smtpTyped)) reasons.push('The user name for sending is not accepted.');

  // Apple's servers are written by code; the others are what the owner typed.
  const imapHost = icloud ? ICLOUD_SERVERS.mail.imapHost : get('imapHost').trim().toLowerCase();
  const smtpHost = icloud ? ICLOUD_SERVERS.mail.smtpHost : get('smtpHost').trim().toLowerCase();
  const smtpPort: 465 | 587 = icloud ? ICLOUD_SERVERS.mail.smtpPort : get('smtpPort') === '587' ? 587 : 465;
  const serverSavesSent = !icloud && get('serverSavesSent') === '1';
  if (mail && (imapHost === '' || smtpHost === '')) reasons.push('Enter the incoming (IMAP) and the outgoing (SMTP) server.');
  else if (mail && /[/:\s]/.test(`${imapHost}${smtpHost}`)) reasons.push('Write each mail server as its name only, such as imap.example.org: no https:// and no port.');

  const davService = (service: 'calendar' | 'contacts', on: boolean, what: string): { root: string; hosts: string[]; typedRoot: string; typedHosts: string } => {
    const fixed = service === 'calendar' ? ICLOUD_SERVERS.calendar : ICLOUD_SERVERS.contacts;
    const typedRoot = icloud ? fixed.root : get(`${service}Root`).trim();
    const typedHosts = icloud ? '' : get(`${service}Hosts`).trim();
    const root = davRootOf(typedRoot);
    const hosts = [...new Set(words(typedHosts.toLowerCase()))];
    if (on && root === null) {
      reasons.push(typedRoot === '' ? `Enter the ${what} server.` : `The ${what} server must be a name or an https address on the standard port (443), without a user name or a question mark.`);
    }
    if (on && hosts.length > 4) reasons.push(`Enter at most 4 further ${what} servers.`);
    return { root: root ?? '', hosts, typedRoot: root ?? typedRoot, typedHosts };
  };
  const cal = davService('calendar', calendar, 'calendar');
  const con = davService('contacts', contacts, 'contacts');

  const { password, error } = typedPassword(get, ctx.stage);
  if (error !== null) reasons.push(error);
  else if (create && password === '') reasons.push(PASSWORD_NEEDED_REASON);

  const form: ProviderFormView = {
    id: create ? '' : id, isNew: create, choice: choice.key, kind, label, tag, address: address ?? addressTyped, aliases: get('aliases').trim(),
    user: userTyped, smtpUser: smtpTyped, mail, calendar, contacts, imapHost, smtpHost, smtpPort: smtpPort === 587 ? '587' : '465',
    serverSavesSent, calendarRoot: cal.typedRoot, calendarHosts: cal.typedHosts, contactsRoot: con.typedRoot, contactsHosts: con.typedHosts,
  };
  const again = (...list: string[]): ProviderFormResult => ({ ok: false, reasons: list, back, form });
  if (reasons.length > 0) return again(...reasons);

  if (create) {
    const taken = await ctx.takenIds();
    if (taken === null) return again(IDS_UNKNOWN_REASON);
    const typed = id;
    if (typed === '' && ctx.stage === 'plan') id = ctx.deriveId(label, taken) ?? '';
    if (id === '' || !isAccountId(id) || id === ICLOUD_ACCOUNT || taken.has(id)) {
      return again(ctx.stage === 'plan' && typed === '' ? NAME_UNUSABLE_REASON : ID_TAKEN_REASON);
    }
  }

  // Switches, lists, limits, shared calendars, folder and address book choices stay as they are stored; a new service
  // starts with everything on.
  const account: Omit<ProviderAccountDef, 'passwordRef'> = {
    ...(existing === null ? { enabled: true, readOnly: false, draftOnly: false } : withoutRef(existing)),
    label, kind, tag, address, aliases, user, smtpUser: smtpTyped === '' ? null : smtpTyped,
    mail: !mail ? null : {
      imapHost, smtpHost, smtpPort, serverSavesSent,
      ops: existing?.mail?.ops ?? { read: true, write: true, send: true }, folders: existing?.mail?.folders ?? {},
    },
    calendar: !calendar ? null : {
      root: cal.root, hosts: cal.hosts, ops: existing?.calendar?.ops ?? { read: true, write: true },
      // Permission to change a shared calendar is for one path on one server as one user: the same path elsewhere is another calendar.
      shared: existing?.calendar?.root === cal.root && existing.user === user ? existing.calendar.shared : [],
    },
    contacts: !contacts ? null : {
      root: con.root, hosts: con.hosts, ops: existing?.contacts?.ops ?? { read: true, write: true },
      // Another server's address book path means nothing on this one.
      book: existing?.contacts?.root === con.root ? existing.contacts.book : null,
    },
  };
  const fields: Record<string, string> = {
    edit: 'provider-put', id, create: create ? '1' : '0', part: '', choice: choice.key, label, tag, address: address ?? '',
    aliases: aliases.join(' '), user: userTyped, smtpUser: smtpTyped, mail: b01(mail), calendar: b01(calendar), contacts: b01(contacts),
    ...(mail && !icloud ? { imapHost, smtpHost, smtpPort: String(smtpPort), serverSavesSent: b01(serverSavesSent) } : {}),
    ...(calendar && !icloud ? { calendarRoot: cal.root, calendarHosts: cal.hosts.join(' ') } : {}),
    ...(contacts && !icloud ? { contactsRoot: con.root, contactsHosts: con.hosts.join(' ') } : {}),
    secretSet: password !== '' ? '1' : '',
  };
  return {
    ok: true, edit: { kind: 'provider.put', id, create, account, ...(password !== '' ? { password } : {}) }, fields,
    secret: password !== '' ? password : null, back, home: providerAccountPath(id), form: { ...form, id: create ? '' : id },
  };
}

/** The folder or address book choice of a saved account (from the connection check). */
function putChoice(part: 'folders' | 'book', get: (n: string) => string, ctx: ProviderFormContext): ProviderFormResult {
  const id = get('id');
  const a = ctx.accounts.find((x) => x.id === id);
  if (a === undefined) return refused('/owner/accounts', ACCOUNT_GONE_REASON);
  const back = providerAccountPath(a.id);
  const def = withoutRef(a);
  const fields: Record<string, string> = { edit: 'provider-put', id: a.id, create: '0', part };
  let account: Omit<ProviderAccountDef, 'passwordRef'>;
  if (part === 'folders') {
    if (def.mail === null) return refused(back, 'This account has no mail.');
    // Only the roles the form sent change. A folder name is kept exactly as the server writes it.
    const folders: NonNullable<ProviderAccountDef['mail']>['folders'] = { ...def.mail.folders };
    for (const role of FOLDER_ROLES) {
      const name = get(`folder.${role}`);
      // A role the form did not send reads as '' too: the flag says which were sent.
      if (get(`has.${role}`) !== '1') continue;
      if (name.length > 512 || /\p{Cc}/u.test(name)) return refused(back, FORM_REASON);
      fields[`has.${role}`] = '1';
      fields[`folder.${role}`] = name;
      if (name === '') delete folders[role];
      else folders[role] = name;
    }
    account = { ...def, mail: { ...def.mail, folders } };
  } else {
    if (def.contacts === null) return refused(back, 'This account has no contacts.');
    const book = get('book');
    if (book.length > 1024 || /\p{Cc}/u.test(book)) return refused(back, FORM_REASON);
    fields.book = book;
    account = { ...def, contacts: { ...def.contacts, book: book === '' ? null : book } };
  }
  return { ok: true, edit: { kind: 'provider.put', id: a.id, create: false, account }, fields, secret: null, back, home: back };
}

type UpdatePatch = Extract<ProviderEdit, { kind: 'provider.update' }>['patch'];

function updateEdit(a: Readonly<ProviderAccount>, patch: UpdatePatch, fields: Record<string, string>, home?: string): ProviderFormResult {
  const back = providerAccountPath(a.id);
  return { ok: true, edit: { kind: 'provider.update', id: a.id, patch }, fields, secret: null, back, home: home ?? back };
}

/**
 * The edit of a form about a password account or the iCloud password; null when `edit` is none of them (an account-* form
 * only when its `account` is one of the password accounts). `get` reads one field (and notes a field sent twice).
 */
export async function parseProviderForm(edit: string, get: (n: string) => string, ctx: ProviderFormContext): Promise<ProviderFormResult | null> {
  if (edit === 'icloud-password') {
    const { password, error } = typedPassword(get, ctx.stage);
    if (error !== null) return refused(ICLOUD_PAGE_PATH, error);
    if (password === '') return refused(ICLOUD_PAGE_PATH, ICLOUD_PASSWORD_NEEDED_REASON);
    return {
      ok: true, edit: { kind: 'icloud.password', password }, fields: { edit, secretSet: '1' }, secret: password,
      back: ICLOUD_PAGE_PATH, home: ICLOUD_PAGE_PATH,
    };
  }
  if (edit === 'icloud-password-back') {
    return { ok: true, edit: { kind: 'icloud.password', password: null }, fields: { edit }, secret: null, back: ICLOUD_PAGE_PATH, home: ICLOUD_PAGE_PATH };
  }
  if (edit === 'provider-put') {
    const part = get('part');
    if (part === '') return putDetails(get, ctx);
    if (part === 'folders' || part === 'book') return putChoice(part, get, ctx);
    return refused('/owner/accounts', FORM_REASON);
  }
  const id = get('account');
  const a = ctx.accounts.find((x) => x.id === id);
  // A stored account this version cannot apply is not in the list, and can still be removed.
  if (edit === 'provider-remove' || (edit === 'account-remove' && a !== undefined)) {
    if (!isAccountId(id) || id === ICLOUD_ACCOUNT) return refused('/owner/accounts', ACCOUNT_GONE_REASON);
    return {
      ok: true, edit: { kind: 'provider.remove', id }, fields: { edit: 'provider-remove', account: id }, secret: null,
      back: a === undefined ? '/owner/accounts' : providerAccountPath(id), home: '/owner/accounts', removed: id,
    };
  }
  if (edit === 'provider-shared') {
    if (a === undefined || a.calendar === null) return refused('/owner/accounts', ACCOUNT_GONE_REASON);
    const back = providerAccountPath(a.id);
    const calendar = get('calendar').trim();
    const on = get('on');
    if (calendar.length > 1500 || !ID_PATTERNS.calendar.test(calendar) || (on !== '1' && on !== '0')) return refused(back, FORM_REASON);
    const cur = [...a.calendar.shared];
    if (on === '1' && cur.includes(calendar)) return refused(back, 'That calendar is already on the list.');
    if (on === '0' && !cur.includes(calendar)) return refused(back, 'That calendar is not on the list (any more).');
    const shared = on === '1' ? [...cur, calendar] : cur.filter((x) => x !== calendar);
    return updateEdit(a, { shared }, { edit, account: a.id, calendar, on });
  }
  if (a === undefined) return null;
  if (edit === 'account-rename') {
    const label = get('label').replace(/\s+/g, ' ').trim();
    return isPlainLabel(label) ? updateEdit(a, { label }, { edit, account: a.id, label }) : refused(providerAccountPath(a.id), LABEL_REASON);
  }
  if (edit === 'account-switches') {
    const flag = (n: string): boolean => get(n) === '1';
    const enabled = flag('enabled');
    const readOnly = flag('readOnly');
    const draftOnly = flag('draftOnly');
    const fields: Record<string, string> = { edit, account: a.id, enabled: b01(enabled), readOnly: b01(readOnly), draftOnly: b01(draftOnly) };
    const ops: NonNullable<UpdatePatch['ops']> = {
      ...(a.mail === null ? {} : { mail: { read: flag('mailRead'), write: flag('mailWrite'), send: flag('mailSend') } }),
      ...(a.calendar === null ? {} : { calendar: { read: flag('calendarRead'), write: flag('calendarWrite') } }),
      ...(a.contacts === null ? {} : { contacts: { read: flag('contactsRead'), write: flag('contactsWrite') } }),
    };
    for (const [service, o] of Object.entries(ops)) {
      for (const [op, on] of Object.entries(o as Record<string, boolean>)) fields[`${service}${op.charAt(0).toUpperCase()}${op.slice(1)}`] = b01(on);
    }
    return updateEdit(a, { enabled, readOnly, draftOnly, ops }, fields, '/owner/accounts');
  }
  return null;
}
