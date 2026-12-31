// The `providers` section of the settings document (Run 2, S5a): accounts at any provider that speaks the standard protocols
// (mail by IMAP and SMTP, calendars by CalDAV, contacts by CardDAV) or a further Apple Account, and the reference of the iCloud
// app-specific password when the owner set it on the panel. This module holds the section's types, every bound, the validation
// of one account (providerProblem) and the structural parse (parseProvidersSection). Pure: no I/O, no clock, nothing at load
// beyond constants.
//
// IMPORT RULE. Like ./web-doc: no other settings module apart from ./canonical (src/settings/doc.ts imports this one at load),
// nothing from src/gateway or src/mcp.
//
// STORED AS `sections.providers = { minReader: 1, items: ProviderItems }`; the minReader stays 1 forever. S4 and F1 know no
// such section: they ignore it when they read and keep it word for word when they save.
//
// WHAT A STORED SECTION MEANS:
//  - MISSING: no provider account; iCloud uses the Worker secret;
//  - PRESENT BUT UNREADABLE (the shell, a member of `items`, more than MAX_PROVIDER_ACCOUNTS accounts, more than
//    MAX_PROVIDERS_SECTION_BYTES, `minReader` > 1): FAIL_CLOSED_PROVIDERS, no provider account and the Worker secret for iCloud,
//    plus `settings_section_unreadable`;
//  - ONE BAD ACCOUNT (providerProblem, an id outside the grammar or one a sign-in account has, a password reference of another
//    account, the same mailbox twice) is dropped on its own (`provider_account_dropped`): it stays stored and can be changed or
//    removed on the panel.
//
// SECURITY. Every server is typed by the owner and passes checkProviderHost here and again in the egress. The password is never
// in the document, only its reference, which holds a hash of every host, port and user name (src/core/secrets.ts): a changed
// server needs the password again. One mailbox is one account: a second name for a mailbox would escape its mail filter.
import { normalizeAddress } from '../core/address';
import type { MailboxRole } from '../core/config';
import { ID_PATTERNS } from '../core/ids';
import { checkProviderHost, checkProviderRoot, type ProviderHostProblem } from '../core/owner-host';
import { ICLOUD_SERVERS, type DavServer, type PasswordOwner, type ProviderKind } from '../core/provider-endpoints';
import { AccountIdZ, QUOTA_ACTIONS, QUOTA_MAX_DAILY, type QuotaAction } from '../config/schema';
import { canonicalJson, utf8Bytes } from './canonical';
import type { SettingsProblem } from './doc';

// ---------------------------------------------------------------------------------------------
// Bounds

/** The `providers` section's minReader, forever. */
export const PROVIDERS_MIN_READER = 1;
/** UTF-8 bytes of the canonical JSON of the whole section: 96 KiB, also its budget (SECTION_BUDGETS). */
export const MAX_PROVIDERS_SECTION_BYTES = 98_304;
export const MAX_PROVIDER_ACCOUNTS = 16;
/** The owner's further own addresses at one account. */
export const MAX_PROVIDER_ALIASES = 5;
/** Extra host names of one DAV service. */
export const MAX_PROVIDER_HOSTS = 4;
/** Calendars shared by others that Claude may change. */
export const MAX_PROVIDER_SHARED = 50;
/** An account's own send list (MAX_ALLOWLIST of ./doc). */
export const MAX_PROVIDER_ALLOWLIST = 200;
export const MAX_PROVIDER_USER = 254;
export const MAX_PROVIDER_FOLDER = 200;
/** A DAV address, and an address book's path, in characters. */
export const MAX_PROVIDER_ROOT = 1_024;
/** The folder roles the owner may assign, in the order the panel shows them (MailboxRole of src/core/config.ts). */
export const PROVIDER_FOLDER_ROLES: readonly MailboxRole[] = Object.freeze(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const);

// ---------------------------------------------------------------------------------------------
// Types

export interface ProviderMail {
  /** A bare lowercase DNS name (checkProviderHost); port 993, TLS from the start. */
  imapHost: string;
  smtpHost: string;
  /** 465: TLS from the start; 587: STARTTLS. */
  smtpPort: 465 | 587;
  ops: { read: boolean; write: boolean; send: boolean };
  /** Role → exact folder name, for the roles the owner assigned; {}: every role as the server says it. */
  folders: Partial<Record<MailboxRole, string>>;
  /** The provider saves a sent message itself, so Pyramid saves no second copy. */
  serverSavesSent: boolean;
}
export interface ProviderCalendar {
  /** `https://host/` or `https://host/path` (checkProviderRoot). */
  root: string;
  /** 0 to 4 extra bare host names of this service, the root's own host not among them. */
  hosts: string[];
  ops: { read: boolean; write: boolean };
  /** 0 to 50 calendar ids (`k1.…`): calendars shared by others that Claude may change. */
  shared: string[];
}
export interface ProviderContacts {
  root: string;
  hosts: string[];
  ops: { read: boolean; write: boolean };
  /** The path of the address book the owner chose, or null for the server's main one. */
  book: string | null;
}

/** One account as stored under its id. At least one of mail, calendar and contacts. */
export interface ProviderAccountDef {
  /** 1 to 60 plain characters. */
  label: string;
  /** 'icloud': a further Apple Account; its servers and ports are ICLOUD_SERVERS, written by the planner. */
  kind: ProviderKind;
  tag: 'personal' | 'work';
  /** The owner's own address at this account, normalized; null only without mail. */
  address: string | null;
  /** 0 to 5 further own addresses, normalized, used only to recognise the owner in calendar invitations. */
  aliases: string[];
  /** The sign-in name of every service: 1 to 254 characters, no control character, no outer space; no colon with a DAV service. */
  user: string;
  /** The sign-in name for SMTP when it differs; null: `user`. */
  smtpUser: string | null;
  enabled: boolean;
  readOnly: boolean;
  draftOnly: boolean;
  mail: ProviderMail | null;
  calendar: ProviderCalendar | null;
  contacts: ProviderContacts | null;
  /** As PanelAccount: ≤ 200 normalized addresses; absent = no list of its own (the global list still applies). */
  outboundAllowlist?: string[];
  /** As PanelAccount: action → calls a UTC day; absent = no limit of its own. */
  dailyCaps?: Partial<Record<QuotaAction, number>>;
  /** The sealed password's name, `acct:<id>:<12 hex>` (accountPasswordRefOf). Only the planner sets it. */
  passwordRef: string;
}

/** An account with its id (AccountIdZ, never 'icloud', never changed by a rename). */
export interface ProviderAccount extends ProviderAccountDef { readonly id: string }

/** The section's items as stored. `icloudPassword`: the reference of the iCloud password set on the panel (the account is
 *  ICLOUD_PANEL_LOGIN), null: the Worker secret is used. */
export interface ProviderItems { accounts: Record<string, ProviderAccountDef>; icloudPassword: { ref: string } | null }

/**
 * The validated section (SettingsView.providers), deep-frozen. `accounts`: every valid account, switched-off ones INCLUDED,
 * sorted by id; dropped ones are not in it (droppedProviderAccounts in ./validate names them). `icloudPassword`: an iCloud
 * password is set on the panel, so ICLOUD_PANEL_LOGIN is iCloud's login. `failClosed`: the stored section could not be read, or
 * the store was unavailable.
 */
export interface ProviderView {
  readonly accounts: readonly ProviderAccount[];
  readonly icloudPassword: boolean;
  readonly failClosed: boolean;
}

/** The section's fail-closed default: no provider account; iCloud uses the Worker secret. */
export const FAIL_CLOSED_PROVIDERS: ProviderView = Object.freeze({
  accounts: Object.freeze([]) as readonly ProviderAccount[], icloudPassword: false, failClosed: true,
});

/** What a problem names: a member, a member of a service (`mail/imapHost`, `calendar/root`, `mail/folders/<role>`), one entry
 *  of a list of hosts (`calendar/hosts/<n>`, n from 0), `id`, `ops`, `shared`, or '' for the account as a whole. */
export type ProviderField = string;

/** Why an account is refused or dropped (a code, never a value). */
export type ProviderReason =
  /** Not the expected shape: a missing, extra or wrongly typed member. */
  | 'shape'
  | 'out_of_range' | 'too_many' | 'too_long' | 'duplicate'
  /** A control or format character, an outer space, or (user names of a DAV service) a colon. */
  | 'character'
  /** An address that is not a normalized e-mail address. */
  | 'address_invalid'
  /** Mail without an address. */
  | 'address_required'
  /** None of mail, calendar and contacts. */
  | 'no_service'
  /** checkProviderHost and checkProviderRoot. */
  | ProviderHostProblem
  /** Kind 'icloud' with other servers than Apple's. */
  | 'icloud_servers'
  /** `id`: outside the grammar, or 'icloud'. */
  | 'id_invalid'
  /** `id`: another account (a sign-in account, one of the config file) has it. */
  | 'id_taken'
  /** `user`: another stored account is the same mailbox, or the same user at the same calendar or contacts server. */
  | 'same_mailbox'
  /** `user`: it is the deployment's own iCloud account. */
  | 'own_icloud'
  /** `passwordRef` is not of the form, or names another account. */
  | 'password_ref';

export interface ProviderProblem { field: ProviderField; reason: ProviderReason }

// ---------------------------------------------------------------------------------------------
// The validation of one account

function isPlain(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/** Whether `o` has every member of `keys` (none undefined), perhaps some of `optional`, and nothing else. */
function exactKeys(o: Record<string, unknown>, keys: readonly string[], optional: readonly string[] = []): boolean {
  return keys.every((k) => Object.hasOwn(o, k)) && Object.keys(o).every((k) => o[k] !== undefined && (keys.includes(k) || optional.includes(k)));
}

function isBool(v: unknown): v is boolean { return typeof v === 'boolean'; }

/** Whether `v` is {read, write} (and `send`) of booleans, nothing else. */
function isOps(v: unknown, keys: readonly string[]): boolean {
  return isPlain(v) && exactKeys(v, keys) && keys.every((k) => isBool(v[k]));
}

/** Controls, format characters, lone surrogates, line and paragraph separators. */
const UNPRINTABLE_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
/** The same for a label, which may hold the zero-width joiner of an emoji sequence (isPlainLabel of ./doc, which this module
 *  must not import at load; a test holds the two together). */
const LABEL_UNPRINTABLE_RE = /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}]|(?!\u200D)\p{Cf}/u;
/** What a folder name may not hold (parseMailboxOverrides of src/core/config.ts), and no lone surrogate. */
const FOLDER_BAD_RE = /[\p{Cc}\p{Cs}]/u;
/** An address book's path: printable ASCII, from the root. */
const BOOK_RE = /^\/[\x21-\x7e]*$/;
const PASSWORD_REF_RE = /^acct:([a-z][a-z0-9-]{1,30}):[0-9a-f]{12}$/;

/** Whether `v` may be a provider account's id: AccountIdZ, never 'icloud'. */
export function isProviderId(v: unknown): v is string {
  return typeof v === 'string' && v !== 'icloud' && AccountIdZ.safeParse(v).success;
}

/** Whether `ref` has the form of an account password's name and names `account` (the hash part is checked where it is opened). */
export function passwordRefNames(ref: unknown, account: string): boolean {
  return typeof ref === 'string' && PASSWORD_REF_RE.exec(ref)?.[1] === account;
}

function isAddress(v: unknown): v is string {
  return typeof v === 'string' && normalizeAddress(v) === v;
}

function labelProblem(v: unknown): ProviderReason | null {
  if (typeof v !== 'string' || v.length === 0) return 'shape';
  if (v.length > 60) return 'too_long';
  return v.trim() !== v || LABEL_UNPRINTABLE_RE.test(v) ? 'character' : null;
}

/** `dav`: the name is also sent as HTTP Basic, where a colon ends it. */
function userProblem(v: unknown, dav: boolean): ProviderReason | null {
  if (typeof v !== 'string' || v.length === 0) return 'shape';
  if (v.length > MAX_PROVIDER_USER) return 'too_long';
  return v.trim() !== v || UNPRINTABLE_RE.test(v) || (dav && v.includes(':')) ? 'character' : null;
}

/** A list of distinct normalized addresses. */
function addressListProblem(v: unknown, max: number): ProviderReason | null {
  if (!Array.isArray(v)) return 'shape';
  const l = Array.from(v as unknown[]);
  if (l.length > max) return 'too_many';
  if (!l.every(isAddress)) return 'address_invalid';
  return new Set(l).size === l.length ? null : 'duplicate';
}

function mailProblem(v: unknown, kind: ProviderKind, hostname: string): ProviderProblem | null {
  if (!isPlain(v) || !exactKeys(v, ['imapHost', 'smtpHost', 'smtpPort', 'ops', 'folders', 'serverSavesSent'])) return { field: 'mail', reason: 'shape' };
  if (kind === 'icloud') {
    const own = ICLOUD_SERVERS.mail;
    if (v.imapHost !== own.imapHost || v.smtpHost !== own.smtpHost || v.smtpPort !== own.smtpPort) return { field: 'mail', reason: 'icloud_servers' };
  } else {
    for (const k of ['imapHost', 'smtpHost'] as const) {
      const why = checkProviderHost(v[k], hostname);
      if (why !== null) return { field: `mail/${k}`, reason: why };
    }
    if (v.smtpPort !== 465 && v.smtpPort !== 587) return { field: 'mail/smtpPort', reason: 'out_of_range' };
  }
  if (!isOps(v.ops, ['read', 'write', 'send'])) return { field: 'mail/ops', reason: 'shape' };
  if (!isPlain(v.folders)) return { field: 'mail/folders', reason: 'shape' };
  for (const role of Object.keys(v.folders)) {
    if (!(PROVIDER_FOLDER_ROLES as readonly string[]).includes(role)) return { field: 'mail/folders', reason: 'shape' };
    const name = v.folders[role];
    const field = `mail/folders/${role}`;
    if (typeof name !== 'string' || name.length === 0) return { field, reason: 'shape' };
    if (name.length > MAX_PROVIDER_FOLDER) return { field, reason: 'too_long' };
    if (FOLDER_BAD_RE.test(name)) return { field, reason: 'character' };
  }
  return isBool(v.serverSavesSent) ? null : { field: 'mail/serverSavesSent', reason: 'shape' };
}

/** The part calendar and contacts share: the address, the extra hosts and the two abilities. */
function davProblem(v: Record<string, unknown>, at: 'calendar' | 'contacts', kind: ProviderKind, hostname: string): ProviderProblem | null {
  if (!Array.isArray(v.hosts)) return { field: `${at}/hosts`, reason: 'shape' };
  const hosts = Array.from(v.hosts as unknown[]);
  if (kind === 'icloud') {
    if (v.root !== ICLOUD_SERVERS[at].root || hosts.length > 0) return { field: at, reason: 'icloud_servers' };
  } else {
    if (typeof v.root === 'string' && v.root.length > MAX_PROVIDER_ROOT) return { field: `${at}/root`, reason: 'too_long' };
    const why = checkProviderRoot(v.root, hostname);
    if (why !== null) return { field: `${at}/root`, reason: why };
    if (hosts.length > MAX_PROVIDER_HOSTS) return { field: `${at}/hosts`, reason: 'too_many' };
    const seen = new Set<unknown>([new URL(v.root as string).hostname]);
    for (let i = 0; i < hosts.length; i++) {
      const bad = checkProviderHost(hosts[i], hostname) ?? (seen.has(hosts[i]) ? 'duplicate' : null);
      if (bad !== null) return { field: `${at}/hosts/${i}`, reason: bad };
      seen.add(hosts[i]);
    }
  }
  return isOps(v.ops, ['read', 'write']) ? null : { field: `${at}/ops`, reason: 'shape' };
}

function calendarProblem(v: unknown, kind: ProviderKind, hostname: string): ProviderProblem | null {
  if (!isPlain(v) || !exactKeys(v, ['root', 'hosts', 'ops', 'shared'])) return { field: 'calendar', reason: 'shape' };
  const dav = davProblem(v, 'calendar', kind, hostname);
  if (dav !== null) return dav;
  if (!Array.isArray(v.shared)) return { field: 'calendar/shared', reason: 'shape' };
  const l = Array.from(v.shared as unknown[]);
  if (l.length > MAX_PROVIDER_SHARED) return { field: 'calendar/shared', reason: 'too_many' };
  if (!l.every((x) => typeof x === 'string' && x.length <= 1_500 && ID_PATTERNS.calendar.test(x))) return { field: 'calendar/shared', reason: 'shape' };
  return new Set(l).size === l.length ? null : { field: 'calendar/shared', reason: 'duplicate' };
}

function contactsProblem(v: unknown, kind: ProviderKind, hostname: string): ProviderProblem | null {
  if (!isPlain(v) || !exactKeys(v, ['root', 'hosts', 'ops', 'book'])) return { field: 'contacts', reason: 'shape' };
  const dav = davProblem(v, 'contacts', kind, hostname);
  if (dav !== null) return dav;
  if (v.book === null) return null;
  if (typeof v.book !== 'string') return { field: 'contacts/book', reason: 'shape' };
  if (v.book.length > MAX_PROVIDER_ROOT) return { field: 'contacts/book', reason: 'too_long' };
  return BOOK_RE.test(v.book) ? null : { field: 'contacts/book', reason: 'character' };
}

const DEF_KEYS: readonly (keyof ProviderAccountDef)[] = Object.freeze([
  'label', 'kind', 'tag', 'address', 'aliases', 'user', 'smtpUser', 'enabled', 'readOnly', 'draftOnly', 'mail', 'calendar', 'contacts',
  'passwordRef',
] as const);
const DEF_OPTIONAL: readonly (keyof ProviderAccountDef)[] = Object.freeze(['outboundAllowlist', 'dailyCaps'] as const);

/** Whether `k` is a member of ProviderAccountDef. */
export function isProviderMember(k: string): k is keyof ProviderAccountDef {
  return (DEF_KEYS as readonly string[]).includes(k) || (DEF_OPTIONAL as readonly string[]).includes(k);
}

/**
 * The first thing wrong with an account, or null when it may be stored and used. `publicHostname`: the gateway's own name
 * (Config.hostname), which no server may be; '' leaves that part out (the read-time validation). Not its business: the id,
 * other accounts (parseProvidersSection, applyProviderEdit) and whether the password reference names the account. Never throws
 * for JSON input; no value is in the answer.
 */
export function providerProblem(def: unknown, publicHostname: string): ProviderProblem | null {
  if (!isPlain(def)) return { field: '', reason: 'shape' };
  for (const k of DEF_KEYS) if (!Object.hasOwn(def, k) || def[k] === undefined) return { field: k, reason: 'shape' };
  if (!exactKeys(def, DEF_KEYS, DEF_OPTIONAL)) return { field: '', reason: 'shape' };
  const at = (field: ProviderField, reason: ProviderReason | null): ProviderProblem | null => (reason === null ? null : { field, reason });
  const label = labelProblem(def.label);
  if (label !== null) return at('label', label);
  if (def.kind !== 'standard' && def.kind !== 'icloud') return at('kind', 'shape');
  const kind = def.kind as ProviderKind;
  if (def.tag !== 'personal' && def.tag !== 'work') return at('tag', 'shape');
  if (def.address !== null && !isAddress(def.address)) return at('address', 'address_invalid');
  const aliases = addressListProblem(def.aliases, MAX_PROVIDER_ALIASES);
  if (aliases !== null) return at('aliases', aliases);
  if (def.address !== null && (def.aliases as string[]).includes(def.address as string)) return at('aliases', 'duplicate');
  const user = userProblem(def.user, def.calendar !== null || def.contacts !== null);
  if (user !== null) return at('user', user);
  const smtpUser = def.smtpUser === null ? null : def.mail === null ? 'shape' : userProblem(def.smtpUser, false);
  if (smtpUser !== null) return at('smtpUser', smtpUser);
  for (const k of ['enabled', 'readOnly', 'draftOnly'] as const) if (!isBool(def[k])) return at(k, 'shape');
  if (def.mail === null && def.calendar === null && def.contacts === null) return at('', 'no_service');
  if (def.mail !== null && def.address === null) return at('address', 'address_required');
  const service = (def.mail === null ? null : mailProblem(def.mail, kind, publicHostname))
    ?? (def.calendar === null ? null : calendarProblem(def.calendar, kind, publicHostname))
    ?? (def.contacts === null ? null : contactsProblem(def.contacts, kind, publicHostname));
  if (service !== null) return service;
  if (Object.hasOwn(def, 'outboundAllowlist')) {
    const list = addressListProblem(def.outboundAllowlist, MAX_PROVIDER_ALLOWLIST);
    if (list !== null) return at('outboundAllowlist', list);
  }
  if (Object.hasOwn(def, 'dailyCaps')) {
    if (!isPlain(def.dailyCaps)) return at('dailyCaps', 'shape');
    for (const a of Object.keys(def.dailyCaps)) {
      if (!(QUOTA_ACTIONS as readonly string[]).includes(a)) return at('dailyCaps', 'shape');
      const n = def.dailyCaps[a];
      if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > QUOTA_MAX_DAILY[a as QuotaAction]) return at(`dailyCaps/${a}`, 'out_of_range');
    }
  }
  return typeof def.passwordRef === 'string' && PASSWORD_REF_RE.test(def.passwordRef) ? null : at('passwordRef', 'password_ref');
}

// ---------------------------------------------------------------------------------------------
// The login object, and one mailbox = one account

/** The login object of a stored account: its id and everything that decides where its password goes. For kind 'icloud' the
 *  servers are Apple's, from the code. `def` passes providerProblem. */
export function providerOwner(id: string, def: Omit<ProviderAccountDef, 'passwordRef'>): PasswordOwner {
  const own = def.kind === 'icloud';
  const dav = (s: ProviderCalendar | ProviderContacts | null, fixed: DavServer): DavServer | null =>
    (s === null ? null : own ? fixed : { root: s.root, hosts: [...s.hosts] });
  return {
    account: id,
    endpoints: {
      kind: def.kind, user: def.user, smtpUser: def.smtpUser,
      mail: def.mail === null ? null : own ? ICLOUD_SERVERS.mail
        : { imapHost: def.mail.imapHost, smtpHost: def.mail.smtpHost, smtpPort: def.mail.smtpPort },
      calendar: dav(def.calendar, ICLOUD_SERVERS.calendar),
      contacts: dav(def.contacts, ICLOUD_SERVERS.contacts),
    },
  };
}

/** An Apple sign-in name as Apple reads it: `Name`, name@icloud.com, name@me.com and name@mac.com are one mailbox. */
function icloudUserKey(user: string): string {
  return user.trim().toLowerCase().replace(/@(?:icloud|me|mac)\.com$/, '');
}

/**
 * What an account signs in to, as comparable keys: two accounts with a key in common are the same mailbox, calendar or contacts
 * login. Mail: the IMAP host with the user name and with the address, in one form and letter case ignored (so `alice` with the
 * address `alice@example.org`, and another account that signs in as `alice@example.org`, are one mailbox). Calendar and
 * contacts: the root's host with the user name. Kind 'icloud': the Apple user name
 * and the address, whatever the service.
 */
export function loginKeysOf(def: Pick<ProviderAccountDef, 'kind' | 'user' | 'address' | 'mail' | 'calendar' | 'contacts'>): string[] {
  if (def.kind === 'icloud') {
    return [...new Set([def.user, ...(def.address !== null ? [def.address] : [])].map((u) => `icloud ${icloudUserKey(u)}`))];
  }
  const user = def.user.toLowerCase();
  const out: string[] = [];
  if (def.mail !== null) {
    // One key form for both: one account's address may be what another signs in with, and that is the same mailbox.
    out.push(`imap ${def.mail.imapHost} ${user}`);
    if (def.address !== null) out.push(`imap ${def.mail.imapHost} ${def.address.toLowerCase()}`);
  }
  for (const s of [def.calendar, def.contacts]) if (s !== null) out.push(`dav ${new URL(s.root).hostname} user ${user}`);
  return [...new Set(out)];
}

/** Whether an account of kind 'icloud' is the deployment's own iCloud account. `icloudUsers`: its address and user names. */
export function isOwnIcloud(def: Parameters<typeof loginKeysOf>[0], icloudUsers: readonly string[]): boolean {
  if (def.kind !== 'icloud') return false;
  const own = new Set(icloudUsers.map((u) => `icloud ${icloudUserKey(u)}`));
  return loginKeysOf(def).some((k) => own.has(k));
}

// ---------------------------------------------------------------------------------------------
// The section

/** The raw `items` as an object of accounts by id and the iCloud password's reference, or null when the section cannot be read
 *  at all. */
export function providerItemsShape(items: unknown): { accounts: Record<string, unknown>; icloudPassword: { ref: string } | null } | null {
  if (!isPlain(items) || !exactKeys(items, ['accounts', 'icloudPassword']) || !isPlain(items.accounts)) return null;
  const p = items.icloudPassword;
  if (p === null) return { accounts: items.accounts, icloudPassword: null };
  if (!isPlain(p) || !exactKeys(p, ['ref']) || !passwordRefNames(p.ref, 'icloud')) return null;
  return { accounts: items.accounts, icloudPassword: { ref: p.ref as string } };
}

/** Every id the stored section holds, dropped accounts included, from its raw `items`; null when they cannot be read (then no
 *  id can be said to be free). A missing section is the caller's business (no id). */
export function storedProviderIds(items: unknown): Set<string> | null {
  const raw = providerItemsShape(items);
  return raw === null ? null : new Set(Object.keys(raw.accounts));
}

function freezeDeep<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const k of Object.keys(v)) freezeDeep((v as Record<string, unknown>)[k]);
  }
  return v;
}

/** An id a problem may show: every id of the grammar, and any other short plain one (so its account can still be removed). */
const SHOWABLE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * A stored `providers` section (the whole shell `sec`, already known to have a readable shell, and its `items`): the view, or
 * null when unreadable (see the header). `taken`: the ids of the stored sign-in accounts, which keep theirs. Each account that
 * fails is left out with one `provider_account_dropped{section:'providers', account, field, reason}`; two that sign in to the
 * same mailbox are both left out, because either could be the one a filter does not cover. Problems are pushed only when the
 * section is readable.
 */
export function parseProvidersSection(sec: unknown, items: unknown, taken: ReadonlySet<string>, problems: SettingsProblem[]): ProviderView | null {
  const raw = providerItemsShape(items);
  if (raw === null) return null;
  const ids = Object.keys(raw.accounts).sort();
  if (ids.length > MAX_PROVIDER_ACCOUNTS || utf8Bytes(canonicalJson(sec)) > MAX_PROVIDERS_SECTION_BYTES) return null;
  const drop = (id: string, field: ProviderField, reason: ProviderReason): void => {
    problems.push({ code: 'provider_account_dropped', section: 'providers', ...(SHOWABLE_ID_RE.test(id) ? { account: id } : {}), field, reason });
  };
  const valid: ProviderAccount[] = [];
  for (const id of ids) {
    const e = raw.accounts[id];
    if (!isProviderId(id)) { drop(id, 'id', 'id_invalid'); continue; }
    const p = providerProblem(e, '');
    if (p !== null) { drop(id, p.field, p.reason); continue; }
    const def = e as ProviderAccountDef;
    if (!passwordRefNames(def.passwordRef, id)) { drop(id, 'passwordRef', 'password_ref'); continue; }
    if (taken.has(id)) { drop(id, 'id', 'id_taken'); continue; }
    valid.push({ id, ...(JSON.parse(canonicalJson(def)) as ProviderAccountDef) });
  }
  const count = new Map<string, number>();
  for (const a of valid) for (const k of loginKeysOf(a)) count.set(k, (count.get(k) ?? 0) + 1);
  const accounts = valid.filter((a) => {
    if (loginKeysOf(a).every((k) => count.get(k) === 1)) return true;
    drop(a.id, 'user', 'same_mailbox');
    return false;
  });
  return freezeDeep({ accounts, icloudPassword: raw.icloudPassword !== null, failClosed: false });
}
