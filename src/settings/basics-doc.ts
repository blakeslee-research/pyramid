// The `basics` section of the settings document (Run 2, S5b): the settings that before S5b lived only in the deployment's config
// file. The iCloud address and sign-in names, folder names, number of mail connections, the time zone, and the seven switches
// that hold for every account. This module holds the section's types, every bound, the validation (basicsProblem) and the
// lenient read (parseBasicsSection). Pure: no I/O, no clock, nothing at load beyond constants.
//
// IMPORT RULE. No other settings module apart from ./canonical as a value (src/settings/doc.ts imports this one at load), and
// nothing from src/gateway or src/mcp. src/core/config.ts may be imported as a value here; that module imports only TYPES from
// this one.
//
// STORED AS `sections.basics = { minReader: 1, items: BasicsItems }`; the minReader stays 1 forever. S5a, S4 and F1 know no
// such section: they ignore it when they read (the config file's values apply again) and keep it word for word when they save.
//
// WHAT A STORED SECTION MEANS:
//  - MISSING, or a member that is null, or a switch that is absent: as the config file says;
//  - A TIME ZONE THIS RUNTIME DOES NOT KNOW is dropped alone (`basics_dropped{field:'timeZone'}`): the file's zone applies;
//  - ANYTHING ELSE WRONG (the shell, any other member, more than MAX_BASICS_SECTION_BYTES, `minReader` > 1): unreadable,
//    FAIL_CLOSED_BASICS (all seven switches off for every account) plus `settings_section_unreadable`. Never a part of it: a
//    dropped switch could turn on what the owner switched off.
//
// THE SWITCHES ARE CEILINGS, AND THE FILE'S `false` WINS (R12, applied in src/core/config.ts applyBasics): a CAP_ variable that is
// present and not `true` is off whatever is stored here; `true` lets the panel take it away; absent lets the panel decide.
import { normalizeAddress } from '../core/address';
import { MAILBOX_ROLES, isValidTimeZone, type MailboxRole } from '../core/config';
import { canonicalJson, utf8Bytes } from './canonical';
import type { SettingsProblem } from './doc';

// ---------------------------------------------------------------------------------------------
// Bounds

/** The `basics` section's minReader, forever. */
export const BASICS_MIN_READER = 1;
/** UTF-8 bytes of the canonical JSON of the whole section. Counted in the budget group `settings` (SECTION_BUDGETS). */
export const MAX_BASICS_SECTION_BYTES = 8_192;
/** The owner's further own addresses at iCloud (as MAX_PROVIDER_ALIASES for other accounts). */
export const MAX_OWN_ADDRESSES = 5;
/** Characters of a folder name (parseMailboxOverrides of src/core/config.ts). */
const MAX_FOLDER = 200;
const MAX_ZONE = 64;

// ---------------------------------------------------------------------------------------------
// Types

/** The seven switches that hold for every account, in the order the panel shows them (the families of the CAP_ variables). */
export const BASICS_SWITCHES = Object.freeze([
  'mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read', 'contacts.write',
] as const);
export type BasicsSwitch = (typeof BASICS_SWITCHES)[number];

/** The iCloud identity: one object, so half of the file's is never mixed with half of the panel's. */
export interface BasicsIdentity {
  /** The address Claude sends from, normalized (MAIL_ADDRESS). */
  address: string;
  /** The sign-in name for mail (IMAP_USERNAME): a normalized address or its local part. null: the address. */
  mailUser: string | null;
  /** The sign-in name for calendars and contacts (DAV_USERNAME): a normalized address. null: the address. */
  calendarUser: string | null;
  /** 0 to 5 further own addresses, normalized, `address` not among them: recognised as the owner in calendar invitations. */
  aliases: string[];
}

/** The section's items as stored: exactly these five members. null, or an absent switch: as the config file says. */
export interface BasicsItems {
  icloud: BasicsIdentity | null;
  /** Role → exact folder name at iCloud (MAILBOX_OVERRIDES). {}: every role found by itself, whatever the file says. */
  folders: Partial<Record<MailboxRole, string>> | null;
  /** Mail connections at once (IMAP_MAX_CONNECTIONS). */
  connections: 1 | 2 | 3 | null;
  /** An IANA zone this runtime knows (OWNER_TIMEZONE). */
  timeZone: string | null;
  switches: Partial<Record<BasicsSwitch, boolean>>;
}

/** The validated section (SettingsView.basics), deep-frozen. A dropped time zone is null here. `failClosed`: the stored section
 *  could not be read, or the store was unavailable; then all seven switches are false and everything else is the file's. */
export interface BasicsView {
  readonly icloud: Readonly<{ address: string; mailUser: string | null; calendarUser: string | null; aliases: readonly string[] }> | null;
  readonly folders: Readonly<Partial<Record<MailboxRole, string>>> | null;
  readonly connections: 1 | 2 | 3 | null;
  readonly timeZone: string | null;
  readonly switches: Readonly<Partial<Record<BasicsSwitch, boolean>>>;
  readonly failClosed: boolean;
}

/** The section's fail-closed default (R14): nothing is read, changed or sent for any account. */
export const FAIL_CLOSED_BASICS: BasicsView = Object.freeze({
  icloud: null, folders: null, connections: null, timeZone: null,
  switches: Object.freeze({
    'mail.read': false, 'mail.write': false, 'mail.send': false, 'calendar.read': false, 'calendar.write': false,
    'contacts.read': false, 'contacts.write': false,
  }),
  failClosed: true,
});

/** What a problem names: a member of the items or of the identity, one folder role, one switch, or '' for the whole. */
export type BasicsField = '' | 'icloud' | 'address' | 'mailUser' | 'calendarUser' | 'aliases' | 'folders' | `folders/${MailboxRole}`
  | 'connections' | 'timeZone' | 'switches' | `switches/${BasicsSwitch}`;

/** Why a value is refused, or the section unreadable (a code, never a value). */
export type BasicsReason =
  /** Not the expected shape: a missing, extra or wrongly typed member. */
  | 'shape'
  /** `address`, `aliases`: not a normalized e-mail address. */
  | 'address_invalid'
  /** `mailUser`, `calendarUser`: not a sign-in name Apple can have. */
  | 'user_invalid'
  | 'too_many' | 'duplicate' | 'too_long'
  /** A folder name with a control character. */
  | 'character'
  /** `connections`: a number other than 1, 2 and 3. */
  | 'out_of_range'
  /** `timeZone`: not a zone this runtime knows. */
  | 'zone_unknown'
  /** `address`, `mailUser` or `calendarUser`: a stored second Apple Account signs in with it (R13; the planner only). */
  | 'same_mailbox'
  /** basics.copy: the panel already holds all the file could give (the planner only). */
  | 'nothing_to_copy';

// ---------------------------------------------------------------------------------------------
// Validation

function isPlain(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

function exactKeys(o: Record<string, unknown>, keys: readonly string[]): boolean {
  return keys.every((k) => Object.hasOwn(o, k)) && Object.keys(o).every((k) => keys.includes(k));
}

/** A bare sign-in name: the IMAP_USERNAME rule of parseConfig (src/core/config.ts); a test holds the two together. */
const LOCAL_PART_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
/** What a folder name may not hold (parseMailboxOverrides), and no lone surrogate. */
const FOLDER_BAD_RE = /[\p{Cc}\p{Cs}]/u;

function isAddress(v: unknown): v is string {
  return typeof v === 'string' && normalizeAddress(v) === v;
}

export function isBasicsSwitch(v: unknown): v is BasicsSwitch {
  return typeof v === 'string' && (BASICS_SWITCHES as readonly string[]).includes(v);
}

type Problem = { field: BasicsField; reason: BasicsReason };

function identityProblem(v: unknown): Problem | null {
  if (!isPlain(v) || !exactKeys(v, ['address', 'mailUser', 'calendarUser', 'aliases'])) return { field: 'icloud', reason: 'shape' };
  if (!isAddress(v.address)) return { field: 'address', reason: 'address_invalid' };
  if (v.mailUser !== null) {
    if (typeof v.mailUser !== 'string') return { field: 'mailUser', reason: 'shape' };
    if (!(v.mailUser.includes('@') ? isAddress(v.mailUser) : LOCAL_PART_RE.test(v.mailUser))) return { field: 'mailUser', reason: 'user_invalid' };
  }
  if (v.calendarUser !== null) {
    if (typeof v.calendarUser !== 'string') return { field: 'calendarUser', reason: 'shape' };
    if (!isAddress(v.calendarUser)) return { field: 'calendarUser', reason: 'user_invalid' };
  }
  if (!Array.isArray(v.aliases)) return { field: 'aliases', reason: 'shape' };
  const l = Array.from(v.aliases as unknown[]);
  if (l.length > MAX_OWN_ADDRESSES) return { field: 'aliases', reason: 'too_many' };
  if (!l.every(isAddress)) return { field: 'aliases', reason: 'address_invalid' };
  return new Set(l).size === l.length && !l.includes(v.address) ? null : { field: 'aliases', reason: 'duplicate' };
}

function foldersProblem(v: unknown): Problem | null {
  if (!isPlain(v)) return { field: 'folders', reason: 'shape' };
  for (const role of Object.keys(v)) {
    if (!MAILBOX_ROLES.has(role)) return { field: 'folders', reason: 'shape' };
    const field = `folders/${role as MailboxRole}` as const;
    const name = v[role];
    if (typeof name !== 'string' || name.length === 0) return { field, reason: 'shape' };
    if (name.length > MAX_FOLDER) return { field, reason: 'too_long' };
    if (FOLDER_BAD_RE.test(name)) return { field, reason: 'character' };
  }
  return null;
}

/**
 * The first thing wrong with the section's items, or null when they may be stored and used. Strict: exact members, every
 * address normalized. The time zone is judged LAST, so `zone_unknown` says that everything else is good. Never throws for JSON
 * input; no value is in the answer. Not its business: other accounts (applyBasicsEdit) and the section's bytes.
 */
export function basicsProblem(items: unknown): { field: BasicsField; reason: BasicsReason } | null {
  if (!isPlain(items) || !exactKeys(items, ['icloud', 'folders', 'connections', 'timeZone', 'switches'])) return { field: '', reason: 'shape' };
  const identity = items.icloud === null ? null : identityProblem(items.icloud);
  if (identity !== null) return identity;
  const folders = items.folders === null ? null : foldersProblem(items.folders);
  if (folders !== null) return folders;
  const n = items.connections;
  if (n !== null && n !== 1 && n !== 2 && n !== 3) return { field: 'connections', reason: typeof n === 'number' ? 'out_of_range' : 'shape' };
  if (!isPlain(items.switches)) return { field: 'switches', reason: 'shape' };
  for (const k of Object.keys(items.switches)) {
    if (!isBasicsSwitch(k)) return { field: 'switches', reason: 'shape' };
    if (typeof items.switches[k] !== 'boolean') return { field: `switches/${k}`, reason: 'shape' };
  }
  const tz = items.timeZone;
  if (tz === null) return null;
  if (typeof tz !== 'string') return { field: 'timeZone', reason: 'shape' };
  if (tz.length > MAX_ZONE) return { field: 'timeZone', reason: 'too_long' };
  return isValidTimeZone(tz) ? null : { field: 'timeZone', reason: 'zone_unknown' };
}

function freezeDeep<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const k of Object.keys(v)) freezeDeep((v as Record<string, unknown>)[k]);
  }
  return v;
}

/**
 * A stored `basics` section (the whole shell `sec`, already known to have a readable shell, and its `items`): the view, or null
 * when unreadable (see the header; the caller then takes FAIL_CLOSED_BASICS). A time zone this runtime does not know is left
 * out with one `basics_dropped{section:'basics', field:'timeZone', reason:'zone_unknown'}`. A problem is pushed only when the
 * section is readable.
 */
export function parseBasicsSection(sec: unknown, items: unknown, problems: SettingsProblem[]): BasicsView | null {
  const wrong = basicsProblem(items);
  if (wrong !== null && wrong.reason !== 'zone_unknown') return null;
  if (utf8Bytes(canonicalJson(sec)) > MAX_BASICS_SECTION_BYTES) return null;
  const copy = JSON.parse(canonicalJson(items)) as BasicsItems;
  if (wrong !== null) {
    problems.push({ code: 'basics_dropped', section: 'basics', field: 'timeZone', reason: 'zone_unknown' });
    copy.timeZone = null;
  }
  return freezeDeep({ ...copy, failClosed: false });
}
