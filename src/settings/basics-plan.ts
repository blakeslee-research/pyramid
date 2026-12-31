// Planning a change of the `basics` section (src/settings/basics-doc.ts; Run 2, S5b): the owner's edits and their applier, the
// section's change paths, and the section's half of the PASSKEY RULE (basicsNarrower). Used only by src/settings/plan.ts. Pure.
//
// THE PASSKEY RULE FOR THIS SECTION (judged on the stored documents, so an undo is judged the same way):
//   needs the passkey: any change of the iCloud address, names or further addresses, the config file's again included; folder
//     names; mail connections; a switch on, or an off switch back to the file's value; "Move these settings to the panel"
//     (basics.copy, by rule in planChange, whatever it changes);
//   needs none: a switch off; the time zone.
// A switch is ordered false < absent < true: absent is the file's value, which may be on.
//
// Summaries name what changed and the time zone, never an address or a name; change paths carry member names, never a value.
import { normalizeAddress } from '../core/address';
import type { FileBasics, MailboxRole } from '../core/config';
import {
  BASICS_SWITCHES, basicsProblem, isBasicsSwitch,
  type BasicsField, type BasicsIdentity, type BasicsItems, type BasicsReason, type BasicsSwitch,
} from './basics-doc';
import { canonicalJson } from './canonical';
import type { PanelDoc, SettingsProblem, SettingsView } from './doc';
import { isOwnIcloud, type ProviderAccount } from './provider-doc';

/** The owner's edits of the basics section. null always means: use the config file's value again. */
export type BasicsEdit =
  /** The whole iCloud identity. Addresses are normalized; a name equal to the address is stored as null; repeated further
   *  addresses, and the address itself among them, are left out. */
  | { kind: 'basics.icloud'; identity: BasicsIdentity | null }
  /** All folder names at once: a role left out is found by itself; {}: every role is. */
  | { kind: 'basics.folders'; folders: Partial<Record<MailboxRole, string>> | null }
  | { kind: 'basics.connections'; connections: 1 | 2 | 3 | null }
  | { kind: 'basics.timeZone'; timeZone: string | null }
  /** One switch for every account. `on: true` where the config file says anything but `true` is stored and has no effect. */
  | { kind: 'basics.switch'; name: BasicsSwitch; on: boolean | null }
  /** "Move these settings to the panel": writes what the config file says now into every member the panel does not hold yet, all
   *  seven switches included; what the panel already holds stays. The identity is left out when the file has none (no valid
   *  address, or no valid calendar name). Refused with `nothing_to_copy` when nothing would change. */
  | { kind: 'basics.copy' };

export function isBasicsEdit(e: { kind: string }): e is BasicsEdit {
  return typeof e.kind === 'string' && e.kind.startsWith('basics.');
}

/** One side of a change: the document as stored and its validated view (a ValidatedDoc). */
export interface BasicsSide { readonly doc: PanelDoc | null; readonly view: Pick<SettingsView, 'basics'> }

/** What the planner knows beyond the section. */
export interface BasicsContext {
  /** What the config file says (fileBasicsOf of the deployment Config). */
  readonly file: FileBasics;
  /** The config file's own iCloud address and names, a file without a whole identity included (icloudUsersOf in ./plan). */
  readonly fileUsers: readonly string[];
  /** The stored further Apple Accounts (kind 'icloud'), dropped ones that are good in themselves included. */
  readonly appleAccounts: readonly ProviderAccount[];
}

/** What an edit gives: the section's next items as plain JSON (null: the section is removed, or stays missing) and the log's
 *  summary. */
export type BasicsEdited = { items: BasicsItems | null; summary: string } | { refused: SettingsProblem };

const EDIT_KEYS: Readonly<Record<BasicsEdit['kind'], readonly string[]>> = Object.freeze({
  'basics.icloud': ['identity'], 'basics.folders': ['folders'], 'basics.connections': ['connections'], 'basics.timeZone': ['timeZone'],
  'basics.switch': ['name', 'on'], 'basics.copy': [],
});
const SWITCH_WORDS: Readonly<Record<BasicsSwitch, string>> = Object.freeze({
  'mail.read': 'read mail', 'mail.write': 'change mail', 'mail.send': 'send mail', 'calendar.read': 'read calendars',
  'calendar.write': 'change calendars', 'contacts.read': 'read contacts', 'contacts.write': 'change contacts',
});

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function emptyItems(): BasicsItems {
  return { icloud: null, folders: null, connections: null, timeZone: null, switches: {} };
}

/** The stored items (a copy; empty ones when there is no section), or null when they cannot be read. A stored time zone this
 *  runtime does not know stays as it is stored: planChange carries its problem along. */
function storedItems(doc: PanelDoc | null): BasicsItems | null {
  if (doc === null || !Object.hasOwn(doc.sections, 'basics')) return emptyItems();
  const sec: unknown = doc.sections.basics;
  if (!isObject(sec)) return null;
  const wrong = basicsProblem(sec.items);
  if (wrong !== null && wrong.reason !== 'zone_unknown') return null;
  return JSON.parse(canonicalJson(sec.items)) as BasicsItems;
}

/** The section's next items: null when nothing is left to say, so the section goes. */
function itemsOf(i: BasicsItems): BasicsItems | null {
  if (i.icloud === null && i.folders === null && i.connections === null && i.timeZone === null && Object.keys(i.switches).length === 0) return null;
  return JSON.parse(canonicalJson(i)) as BasicsItems;
}

const norm = (v: unknown): unknown => (typeof v === 'string' ? normalizeAddress(v) ?? v : v);

/** The identity as it will be stored, from what the edit holds. Whatever is wrong stays wrong for basicsProblem. */
function canonicalIdentity(raw: Record<string, unknown>): Record<string, unknown> {
  const d = JSON.parse(canonicalJson(raw)) as Record<string, unknown>;
  d.address = norm(d.address);
  if (typeof d.mailUser === 'string' && d.mailUser.includes('@')) d.mailUser = norm(d.mailUser);
  d.calendarUser = norm(d.calendarUser);
  for (const k of ['mailUser', 'calendarUser'] as const) if (typeof d[k] === 'string' && d[k] === d.address) d[k] = null;
  if (Array.isArray(d.aliases)) d.aliases = [...new Set(Array.from(d.aliases as unknown[], norm))].filter((a) => a !== d.address);
  return d;
}

/** Which of the names is a stored further Apple Account's (R13: one mailbox is one account, or its filter would not cover it). */
function takenBy(names: readonly { field: BasicsField; user: string }[], accounts: readonly ProviderAccount[]): BasicsField | null {
  for (const n of names) if (accounts.some((a) => isOwnIcloud(a, [n.user]))) return n.field;
  return null;
}

/** The names an identity signs in and sends with (never the further addresses: they sign in nowhere). */
function namesOf(i: BasicsIdentity): { field: BasicsField; user: string }[] {
  return [
    { field: 'address', user: i.address },
    ...(i.mailUser !== null ? [{ field: 'mailUser' as const, user: i.mailUser }] : []),
    ...(i.calendarUser !== null ? [{ field: 'calendarUser' as const, user: i.calendarUser }] : []),
  ];
}

/**
 * Applies `edit` to the stored section of `cur`. Never called with an unreadable section. Refuses with
 * `basics_invalid{section, field, reason}` or `edit_invalid`.
 */
export function applyBasicsEdit(cur: BasicsSide, edit: BasicsEdit, ctx: BasicsContext): BasicsEdited {
  const e = edit as unknown as Record<string, unknown>;
  const allowed = Object.hasOwn(EDIT_KEYS, edit.kind) ? EDIT_KEYS[edit.kind] : undefined;
  if (allowed === undefined || !allowed.every((k) => Object.hasOwn(e, k) && e[k] !== undefined)) return { refused: { code: 'edit_invalid' } };
  for (const k of Object.keys(e)) if (k !== 'kind' && !allowed.includes(k)) return { refused: { code: 'edit_invalid' } };
  const items = storedItems(cur.doc);
  if (items === null) return { refused: { code: 'settings_section_unreadable', section: 'basics' } };
  const refused = (field: BasicsField, reason: BasicsReason): BasicsEdited => ({ refused: { code: 'basics_invalid', section: 'basics', field, reason } });
  /** The result, judged as a whole. A stored zone this runtime does not know is no reason to refuse an edit of another member. */
  const done = (summary: string, zoneEdited = false): BasicsEdited => {
    const wrong = basicsProblem(items);
    if (wrong !== null && (wrong.reason !== 'zone_unknown' || zoneEdited)) return refused(wrong.field, wrong.reason);
    return { items: itemsOf(items), summary };
  };

  switch (edit.kind) {
    case 'basics.icloud': {
      if (edit.identity === null) {
        const taken = takenBy(ctx.fileUsers.map((user) => ({ field: 'address' as const, user })), ctx.appleAccounts);
        if (taken !== null) return refused(taken, 'same_mailbox');
        items.icloud = null;
        return done("iCloud: the config file's address and sign-in names are used again");
      }
      if (!isObject(edit.identity)) return refused('icloud', 'shape');
      items.icloud = canonicalIdentity(edit.identity) as unknown as BasicsIdentity;
      const r = done('iCloud: address and sign-in names set on the panel');
      if ('refused' in r) return r;
      const taken = takenBy(namesOf(items.icloud), ctx.appleAccounts);
      return taken !== null ? refused(taken, 'same_mailbox') : r;
    }
    case 'basics.folders': {
      items.folders = edit.folders === null ? null : isObject(edit.folders) ? { ...edit.folders } : edit.folders;
      return done(edit.folders === null ? "iCloud: the config file's folder names are used again" : 'iCloud: folder names set on the panel');
    }
    case 'basics.connections': {
      items.connections = edit.connections;
      return done(edit.connections === null ? "iCloud: the config file's number of mail connections is used again"
        : `iCloud: mail connections at once set to ${String(edit.connections)}`);
    }
    case 'basics.timeZone': {
      items.timeZone = typeof edit.timeZone === 'string' ? edit.timeZone.trim() : edit.timeZone;
      return done(items.timeZone === null ? "The config file's time zone is used again" : `Time zone set to ${String(items.timeZone)}`, true);
    }
    case 'basics.switch': {
      if (!isBasicsSwitch(edit.name)) return refused('switches', 'shape');
      if (edit.on === null) delete items.switches[edit.name];
      else items.switches[edit.name] = edit.on;
      const what = SWITCH_WORDS[edit.name];
      return done(edit.on === null ? `For every account: ${what} is as the config file says again` : `For every account: ${what} switched ${edit.on ? 'on' : 'off'}`);
    }
    case 'basics.copy': {
      const before = canonicalJson(items);
      const f = ctx.file;
      if (items.icloud === null && f.icloud !== null) {
        items.icloud = canonicalIdentity(f.icloud as unknown as Record<string, unknown>) as unknown as BasicsIdentity;
        const taken = basicsProblem(items) === null ? takenBy(namesOf(items.icloud), ctx.appleAccounts) : null;
        if (taken !== null) return refused(taken, 'same_mailbox');
      }
      items.folders ??= { ...(f.folders ?? {}) };
      items.connections ??= f.connections;
      items.timeZone ??= f.timeZone;
      // A switch the panel does not hold: as it applies now (the file's `true`; absent or anything else is off).
      for (const s of BASICS_SWITCHES) items.switches[s] ??= f.switches[s] === true;
      if (canonicalJson(items) === before) return refused('', 'nothing_to_copy');
      return done('Move the settings of the config file to the panel');
    }
    default:
      return { refused: { code: 'edit_invalid' } };
  }
}

// ---------------------------------------------------------------------------------------------
// Change paths

/**
 * The section's items flattened to path → canonical JSON: `basics/icloud/<member>` (all four, a null name included),
 * `basics/folders/<role>`, `basics/connections`, `basics/timeZone`, `basics/switches/<name>`. WHAT IS NOT SET HAS NO PATH (a null
 * member, an absent switch): the config file's value applies, which the panel fills in. An empty folder set, which is something
 * else, is the one path `basics/folders` = {}. Null when the items cannot be read: the caller then keeps them as one opaque
 * path. A time zone this runtime does not know is shown as stored.
 */
export function flattenBasicsItems(items: unknown): Map<string, string> | null {
  const wrong = basicsProblem(items);
  if (wrong !== null && wrong.reason !== 'zone_unknown') return null;
  const i = items as BasicsItems;
  const out = new Map<string, string>();
  if (i.icloud !== null) {
    for (const k of ['address', 'mailUser', 'calendarUser', 'aliases'] as const) out.set(`basics/icloud/${k}`, canonicalJson(i.icloud[k]));
  }
  if (i.folders !== null) {
    const roles = Object.keys(i.folders) as MailboxRole[];
    if (roles.length === 0) out.set('basics/folders', '{}');
    for (const role of roles) out.set(`basics/folders/${role}`, canonicalJson(i.folders[role]));
  }
  if (i.connections !== null) out.set('basics/connections', canonicalJson(i.connections));
  if (i.timeZone !== null) out.set('basics/timeZone', canonicalJson(i.timeZone));
  for (const s of BASICS_SWITCHES) if (Object.hasOwn(i.switches, s)) out.set(`basics/switches/${s}`, canonicalJson(i.switches[s]));
  return out;
}

// ---------------------------------------------------------------------------------------------
// The passkey rule

/** false < absent < true. */
function rank(s: Readonly<Partial<Record<BasicsSwitch, boolean>>>, name: BasicsSwitch): 0 | 1 | 2 {
  return !Object.hasOwn(s, name) ? 1 : s[name] === true ? 2 : 0;
}

/**
 * THE BASICS SECTION'S HALF OF THE PASSKEY RULE. True when the stored sections are the same (or both missing), or ALL of: both
 * can be read (two unreadable sections look the same to this code, and an unreadable one holds every switch off); the iCloud
 * identity, the folder names and the connections are the same; no switch ranks higher than it did (rank). The time zone is
 * free: Claude can reach nothing more by it. src/settings/plan.ts also judges the change on the effective and the latent model.
 */
export function basicsNarrower(cur: BasicsSide, next: BasicsSide): boolean {
  if (cur.doc === null || next.doc === null) return false;
  const section = (d: PanelDoc): string | null => (Object.hasOwn(d.sections, 'basics') ? canonicalJson(d.sections.basics) : null);
  if (section(cur.doc) === section(next.doc)) return true;
  if (cur.view.basics?.failClosed === true || next.view.basics?.failClosed === true) return false;
  const a = storedItems(cur.doc);
  const b = storedItems(next.doc);
  if (a === null || b === null) return false;
  for (const k of ['icloud', 'folders', 'connections'] as const) if (canonicalJson(a[k]) !== canonicalJson(b[k])) return false;
  return BASICS_SWITCHES.every((s) => rank(b.switches, s) <= rank(a.switches, s));
}
