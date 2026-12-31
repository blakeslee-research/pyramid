// Folder-role resolution (DESIGN §9.1 "Folder roles"). Pure, no I/O.
//
// For each role the first rule that matches wins:
//  1. MAILBOX_OVERRIDES — only if the named folder is in LIST and selectable. An override naming a missing folder
//     leaves the role unresolved (null → unsupported{reason:'folder_role_missing'}); it never falls back silently.
//  2. SPECIAL-USE flags (\Sent \Drafts \Trash \Junk \Archive; several candidates → the one also in the name table,
//     else the first in LIST order).
//  3. The name table: INBOX, Sent Messages / Sent, Drafts, Deleted Messages / Trash, Junk, Archive (exact names first,
//     then case-insensitive). INBOX always exists (RFC 3501), so the inbox role is INBOX unless overridden.
// S5a, the generic IMAP connector only (`wideNames`): after those three, a wider name table, matched without letter case on
// the LAST path segment (`INBOX.Sent`, `Mail/Gesendet`), exact names before segments. iCloud's connector never uses it.
// \Noselect and \NonExistent folders never receive a role and cannot be chosen by name.
import type { MailboxRole } from '../../core/config';
import { BridgeError } from '../../core/errors';

/** One LIST entry with its decoded (UTF-16) name and the attributes as received (e.g. '\\HasNoChildren'). */
export interface FolderEntry { readonly name: string; readonly delimiter: string | null; readonly flags: readonly string[] }

export type FolderRoles = Readonly<Record<MailboxRole, string | null>>;

export const MAILBOX_ROLES: readonly MailboxRole[] = Object.freeze(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const);

const SPECIAL_USE: Readonly<Record<Exclude<MailboxRole, 'inbox'>, string>> = {
  sent: '\\sent', drafts: '\\drafts', trash: '\\trash', junk: '\\junk', archive: '\\archive',
};

const NAME_TABLE: Readonly<Record<MailboxRole, readonly string[]>> = {
  inbox: ['INBOX'],
  sent: ['Sent Messages', 'Sent'],
  drafts: ['Drafts'],
  trash: ['Deleted Messages', 'Trash'],
  junk: ['Junk'],
  archive: ['Archive'],
};

/** The wider table, lower case: the usual English names, the names of older mail servers and programs, and the German ones. */
const WIDE_NAME_TABLE: Readonly<Record<Exclude<MailboxRole, 'inbox'>, readonly string[]>> = {
  sent: ['sent messages', 'sent', 'sent items', 'sent mail', 'gesendet', 'gesendete objekte', 'gesendete elemente'],
  drafts: ['drafts', 'draft', 'entwürfe'],
  trash: ['deleted messages', 'trash', 'deleted items', 'papierkorb', 'gelöschte objekte', 'gelöschte elemente', 'bin'],
  junk: ['junk', 'spam', 'junk e-mail', 'junk email', 'junk mail', 'bulk mail', 'bulk', 'spamverdacht'],
  archive: ['archive', 'archives', 'archiv'],
};

/** The last path segment of a folder's name. */
function lastSegment(e: FolderEntry): string {
  return e.delimiter === null || e.delimiter === '' ? e.name : e.name.slice(e.name.lastIndexOf(e.delimiter) + e.delimiter.length);
}

const folded = (s: string): string => s.normalize('NFC').toLowerCase();

/**
 * S5a: the role a folder's NAME stands for in the wider table (its last path segment, letter case ignored), or null. The generic
 * IMAP connector uses it for the role hints too, so a folder named like Drafts or Sent is a protected destination even when
 * another folder holds the role.
 */
export function wideNameRole(e: FolderEntry): Exclude<MailboxRole, 'inbox'> | null {
  const last = folded(lastSegment(e));
  for (const role of ['sent', 'drafts', 'trash', 'junk', 'archive'] as const) if (WIDE_NAME_TABLE[role].includes(last)) return role;
  return null;
}

/** RFC 6154 and RFC 8457 flags of a mailbox that is a VIEW: it lists messages that are kept in other mailboxes. */
const VIEW_FLAGS: readonly string[] = ['\\all', '\\flagged', '\\important'];

/** S5a: whether `flags` (as received, any letter case) mark a view: `\All`, `\Flagged` or `\Important`. The mail filter must know,
 *  because a message listed from a view does not say which folder holds it. */
export function isViewFlagged(flags: Iterable<string>): boolean {
  for (const f of flags) if (VIEW_FLAGS.includes(f.toLowerCase())) return true;
  return false;
}

/** Most folders a cached list may hold. */
export const MAX_FOLDERS = 10_000;
/** Largest cache value written (the DO cache accepts 524,288 chars). */
const MAX_CACHE_CHARS = 500_000;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;

/** INBOX is case-insensitive (RFC 3501); every other name is compared exactly. */
export function isInbox(name: string): boolean {
  return name.toUpperCase() === 'INBOX';
}

export function sameFolder(a: string, b: string): boolean {
  return a === b || (isInbox(a) && isInbox(b));
}

/** False for folders flagged \Noselect or \NonExistent. */
export function isSelectable(e: FolderEntry): boolean {
  return !e.flags.some((f) => {
    const l = f.toLowerCase();
    return l === '\\noselect' || l === '\\nonexistent';
  });
}

function byName(role: MailboxRole, entries: readonly FolderEntry[]): FolderEntry | undefined {
  const names = NAME_TABLE[role];
  for (const n of names) {
    const hit = entries.find((e) => sameFolder(e.name, n));
    if (hit !== undefined) return hit;
  }
  for (const n of names) {
    const lower = n.toLowerCase();
    const hit = entries.find((e) => e.name.toLowerCase() === lower);
    if (hit !== undefined) return hit;
  }
  return undefined;
}

function bySpecialUse(role: Exclude<MailboxRole, 'inbox'>, entries: readonly FolderEntry[]): FolderEntry | undefined {
  const flag = SPECIAL_USE[role];
  const candidates = entries.filter((e) => e.flags.some((f) => f.toLowerCase() === flag));
  if (candidates.length <= 1) return candidates[0];
  return byName(role, candidates) ?? candidates[0];
}

/** The folder the wider table gives `role`: by its order, a whole name before a last segment. A view never gets a role so. */
function byWideName(role: Exclude<MailboxRole, 'inbox'>, entries: readonly FolderEntry[]): FolderEntry | undefined {
  const own = entries.filter((e) => !isViewFlagged(e.flags));
  for (const n of WIDE_NAME_TABLE[role]) {
    const hit = own.find((e) => folded(e.name) === n) ?? own.find((e) => folded(lastSegment(e)) === n);
    if (hit !== undefined) return hit;
  }
  return undefined;
}

/** Resolves every role to a LIST name, or null when unresolved. `wideNames` (S5a): the generic IMAP connector's last step. */
export function resolveRoles(entries: readonly FolderEntry[], overrides: Readonly<Partial<Record<MailboxRole, string>>>,
  o: { readonly wideNames?: boolean } = {}): FolderRoles {
  const selectable = entries.filter(isSelectable);
  const out = {} as Record<MailboxRole, string | null>;
  for (const role of MAILBOX_ROLES) {
    const override = overrides[role];
    if (override !== undefined) {
      out[role] = selectable.find((e) => sameFolder(e.name, override))?.name ?? null;
      continue;
    }
    if (role === 'inbox') {
      out[role] = selectable.find((e) => isInbox(e.name))?.name ?? 'INBOX';
      continue;
    }
    out[role] = (bySpecialUse(role, selectable) ?? byName(role, selectable) ?? (o.wideNames === true ? byWideName(role, selectable) : undefined))?.name ?? null;
  }
  return Object.freeze(out);
}

/** The role a folder holds (the first in MAILBOX_ROLES order), or null. */
export function roleOf(name: string, roles: FolderRoles): MailboxRole | null {
  for (const role of MAILBOX_ROLES) {
    const r = roles[role];
    if (r !== null && sameFolder(r, name)) return role;
  }
  return null;
}

/** The folder for a role; unresolved → unsupported{reason:'folder_role_missing'}. */
export function requireRole(roles: FolderRoles, role: MailboxRole): string {
  const name = roles[role];
  if (name === null || name === undefined) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
  return name;
}

/**
 * A user-supplied folder: a role keyword (case-insensitive) → that role's folder (unresolved →
 * unsupported{reason:'folder_role_missing'}); otherwise an exact, selectable LIST name; else not_found{field}.
 */
export function resolveFolder(input: string, entries: readonly FolderEntry[], roles: FolderRoles, field = 'folder'): string {
  if (typeof input !== 'string' || input.length === 0) throw new BridgeError('invalid_input', { field });
  const key = input.toLowerCase();
  if ((MAILBOX_ROLES as readonly string[]).includes(key)) return requireRole(roles, key as MailboxRole);
  const hit = entries.find((e) => isSelectable(e) && sameFolder(e.name, input));
  if (hit === undefined) throw new BridgeError('not_found', { field });
  return isInbox(hit.name) ? 'INBOX' : hit.name;
}

// ----- Cache (`mail:folders`): the LIST entries only; roles are re-derived with the current overrides. -----

/** The cache value for `entries`, or null when it would exceed the cache size limit (then do not cache). */
export function encodeFolderCache(entries: readonly FolderEntry[]): string | null {
  if (entries.length > MAX_FOLDERS) return null;
  const s = JSON.stringify({ v: 1, f: entries.map((e) => [e.name, e.delimiter, e.flags]) });
  return s.length > MAX_CACHE_CHARS ? null : s;
}

function validName(n: unknown): n is string {
  return typeof n === 'string' && n.length > 0 && n.length <= 1000 && !CONTROL_RE.test(n);
}

/** Parses and re-validates a cache value; anything unexpected → null (list again). */
export function decodeFolderCache(s: string | null): FolderEntry[] | null {
  if (typeof s !== 'string' || s.length > MAX_CACHE_CHARS) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(s);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || (parsed as { v?: unknown }).v !== 1) return null;
  const f = (parsed as { f?: unknown }).f;
  if (!Array.isArray(f) || f.length > MAX_FOLDERS) return null;
  const out: FolderEntry[] = [];
  for (const item of f) {
    if (!Array.isArray(item) || item.length !== 3) return null;
    const [name, delimiter, flags] = item as unknown[];
    if (!validName(name)) return null;
    if (delimiter !== null && (typeof delimiter !== 'string' || delimiter.length !== 1 || CONTROL_RE.test(delimiter))) return null;
    if (!Array.isArray(flags) || flags.length > 64) return null;
    for (const fl of flags) if (typeof fl !== 'string' || fl.length === 0 || fl.length > 128 || CONTROL_RE.test(fl)) return null;
    out.push({ name, delimiter, flags: [...(flags as string[])] });
  }
  return out;
}
