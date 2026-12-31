// Planning a change of the provider accounts and of iCloud's panel password (the `providers` section,
// src/settings/provider-doc.ts; Run 2, S5a): the owner's edits and their applier, the section's change paths, and the provider
// accounts' half of the PASSKEY RULE (providersNarrower). Used only by src/settings/plan.ts. Pure apart from hashing (the
// password reference).
//
// Edits work on the STORED items (src/settings/plan.ts refuses every one of them while the section cannot be read), so an
// account the read-time parse dropped stays as it is until the owner changes or removes it. Summaries name an account and its
// id, never a user name or a password; change paths carry ids and member names, never a value.
import { ACCOUNT_PASSWORD_RE, accountPasswordRefOf } from '../core/secrets';
import { normalizeAddress } from '../core/address';
import { ICLOUD_PANEL_LOGIN, ICLOUD_SERVERS } from '../core/provider-endpoints';
import { canonicalJson } from './canonical';
import type { PanelDoc, SettingsProblem, SettingsView } from './doc';
import {
  MAX_PROVIDER_ACCOUNTS, isOwnIcloud, isProviderId, isProviderMember, loginKeysOf, providerItemsShape, providerOwner, providerProblem,
  type ProviderAccountDef, type ProviderField, type ProviderItems, type ProviderReason,
} from './provider-doc';

/** The owner's edits of the provider accounts. */
export type ProviderEdit =
  /**
   * Creates the account `id` (create: true; the panel derives the id from the label) or replaces the whole definition of a
   * stored one (create: false; a dropped one too). `account` is the definition without its passwordRef, which the planner
   * sets; for kind 'icloud' the servers it holds are replaced by Apple's. `password`: as typed; needed for a new account and
   * whenever a server, port or user name changed, else `provider_password_required`; left out, the stored one stays.
   */
  | { kind: 'provider.put'; id: string; create: boolean; account: Omit<ProviderAccountDef, 'passwordRef'>; password?: string }
  /**
   * Changes a valid account's name, switches, lists and limits; never a server, a user or an address. A member left out stays;
   * `outboundAllowlist` or `dailyCaps` present as undefined removes the account's own list or limits. `ops`: per service the
   * account has. `shared`: the calendars shared by others that Claude may change. Not for a dropped account
   * (`provider_unknown`).
   */
  | {
    kind: 'provider.update'; id: string;
    patch: Partial<Pick<ProviderAccountDef, 'label' | 'enabled' | 'readOnly' | 'draftOnly' | 'outboundAllowlist' | 'dailyCaps'>> & {
      ops?: {
        mail?: { read: boolean; write: boolean; send: boolean };
        calendar?: { read: boolean; write: boolean };
        contacts?: { read: boolean; write: boolean };
      };
      shared?: string[];
    };
  }
  /** Removes a stored account, a dropped one included. Its sealed password stays until the clean-up or "forget unused secrets". */
  | { kind: 'provider.remove'; id: string }
  /** Sets iCloud's app-specific password on the panel; null: the deployment's Worker secret is used again. */
  | { kind: 'icloud.password'; password: string | null };

export function isProviderEdit(e: { kind: string }): e is ProviderEdit {
  return typeof e.kind === 'string' && (e.kind.startsWith('provider.') || e.kind === 'icloud.password');
}

/** One side of a change: the document as stored and its validated view (a ValidatedDoc). */
export interface ProviderSide { readonly doc: PanelDoc | null; readonly view: Pick<SettingsView, 'providers'> }

/** What the planner knows beyond the section. */
export interface ProviderContext {
  /** The gateway's own name (Config.hostname), which no server may be. */
  readonly publicHostname: string;
  /** The deployment's own iCloud address and user names. */
  readonly icloudUsers: readonly string[];
  /** Every id another account has: the stored sign-in accounts and the accounts of the deployment (never a provider account). */
  readonly takenIds: ReadonlySet<string>;
}

/** What an edit gives: the section's next items as plain JSON (null: the section is removed, or stays missing), the log's
 *  summary, and the password to seal under its reference (at most one; the caller never logs or renders it). */
export type ProviderEdited =
  | { items: ProviderItems | null; summary: string; secretPuts: { name: string; plain: string }[] }
  | { refused: SettingsProblem };

/** The keys each edit may have (another key is `edit_invalid`). */
const EDIT_KEYS: Readonly<Record<ProviderEdit['kind'], readonly string[]>> = Object.freeze({
  'provider.put': ['id', 'create', 'account', 'password'], 'provider.update': ['id', 'patch'], 'provider.remove': ['id'],
  'icloud.password': ['password'],
});
const PATCH_KEYS: readonly string[] = Object.freeze([
  'label', 'enabled', 'readOnly', 'draftOnly', 'outboundAllowlist', 'dailyCaps', 'ops', 'shared',
]);
const SERVICES = ['mail', 'calendar', 'contacts'] as const;

/** The words the change log uses for a changed member (the owner reads the log; the member names are not for them). */
const FIELD_WORDS: Readonly<Record<string, string>> = Object.freeze({
  label: 'name', kind: 'kind of account', tag: 'personal or work', address: 'address', aliases: 'own addresses', user: 'user name',
  smtpUser: 'user name for sending', enabled: 'on or off', readOnly: 'read-only', draftOnly: 'draft-only', mail: 'mail settings',
  calendar: 'calendar settings', contacts: 'contacts settings', outboundAllowlist: 'send list', dailyCaps: 'daily limits',
  ops: 'what Claude may do', shared: 'shared calendars',
});

type Entries = Record<string, unknown>;

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** The raw items of the stored section; empty ones when there is none; null when they cannot be read. */
function storedItems(doc: PanelDoc | null): { accounts: Entries; icloudPassword: { ref: string } | null } | null {
  if (doc === null || !Object.hasOwn(doc.sections, 'providers')) return { accounts: {}, icloudPassword: null };
  const sec: unknown = doc.sections.providers;
  return isObject(sec) ? providerItemsShape(sec.items) : null;
}

/** The section's next items: null when nothing is left to say (no account, no iCloud password), so the section goes. */
function itemsOf(accounts: Entries, icloudPassword: { ref: string } | null): ProviderItems | null {
  if (Object.keys(accounts).length === 0 && icloudPassword === null) return null;
  return JSON.parse(canonicalJson({ accounts, icloudPassword })) as ProviderItems;
}

/** How a stored account is named in a summary: its label when it has one, and its id. */
function named(entry: unknown, id: string): string {
  return isObject(entry) && typeof entry.label === 'string' ? `${entry.label.slice(0, 60)} (${id})` : id;
}

/** Normalized addresses without repeats; an entry that is no address stays as it is, for providerProblem to refuse. */
function normalizeAll(v: unknown): unknown {
  if (!Array.isArray(v)) return v;
  return [...new Set(Array.from(v as unknown[], (x) => (typeof x === 'string' ? normalizeAddress(x) ?? x : x)))];
}

/** Extra hosts without repeats and without the root's own host. */
function tidyHosts(s: Record<string, unknown>): Record<string, unknown> {
  if (!Array.isArray(s.hosts) || typeof s.root !== 'string') return s;
  const own = /^https:\/\/([^/?#]*)/.exec(s.root)?.[1];
  return { ...s, hosts: [...new Set(s.hosts as unknown[])].filter((h) => h !== own) };
}

/**
 * The definition as it will be stored, from what the edit holds: a copy as plain JSON, addresses normalized, an SMTP user name
 * equal to the user name left out, Apple's servers written in for kind 'icloud'. Whatever is wrong stays wrong for
 * providerProblem.
 */
function canonicalDraft(account: Record<string, unknown>): Record<string, unknown> {
  const d = JSON.parse(canonicalJson(account)) as Record<string, unknown>;
  if (typeof d.address === 'string') d.address = normalizeAddress(d.address) ?? d.address;
  const aliases = normalizeAll(d.aliases);
  d.aliases = Array.isArray(aliases) ? (aliases as unknown[]).filter((a) => a !== d.address) : aliases;
  if (Object.hasOwn(d, 'outboundAllowlist')) d.outboundAllowlist = normalizeAll(d.outboundAllowlist);
  if (d.smtpUser === d.user || d.mail === null) d.smtpUser = null;
  const icloud = d.kind === 'icloud';
  if (icloud && isObject(d.mail)) d.mail = { ...d.mail, ...ICLOUD_SERVERS.mail };
  for (const k of ['calendar', 'contacts'] as const) {
    const s = d[k];
    if (isObject(s)) d[k] = icloud ? { ...s, root: ICLOUD_SERVERS[k].root, hosts: [] } : tidyHosts(s);
  }
  return d;
}

/** The words of the members in which two definitions differ, sorted. */
function changedWords(a: Record<string, unknown>, b: Record<string, unknown>): string[] {
  const out = new Set<string>();
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
    // A bad stored account may hold any member: only known ones are named.
    const word = Object.hasOwn(FIELD_WORDS, k) ? FIELD_WORDS[k] : undefined;
    if (word !== undefined && canonicalJson(a[k] ?? null) !== canonicalJson(b[k] ?? null)) out.add(word);
  }
  return [...out].sort();
}

/**
 * Applies `edit` to the stored section of `cur`. Never called with an unreadable section. Refuses with `provider_invalid`,
 * `provider_unknown`, `provider_duplicate`, `provider_password_required`, `provider_password_invalid`, `too_many` or
 * `edit_invalid` (each described at SETTINGS_PROBLEM_CODES in ./doc).
 */
export async function applyProviderEdit(cur: ProviderSide, edit: ProviderEdit, ctx: ProviderContext): Promise<ProviderEdited> {
  const e = edit as unknown as Record<string, unknown>;
  const allowed = Object.hasOwn(EDIT_KEYS, edit.kind) ? EDIT_KEYS[edit.kind] : undefined;
  if (allowed === undefined) return { refused: { code: 'edit_invalid' } };
  for (const k of Object.keys(e)) if (k !== 'kind' && !allowed.includes(k)) return { refused: { code: 'edit_invalid' } };
  const stored = storedItems(cur.doc);
  if (stored === null) return { refused: { code: 'settings_section_unreadable', section: 'providers' } };
  const accounts: Entries = { ...stored.accounts };

  if (edit.kind === 'icloud.password') {
    if (edit.password === null) {
      return { items: itemsOf(accounts, null), summary: 'iCloud: the password of the deployment is used again', secretPuts: [] };
    }
    if (typeof edit.password !== 'string' || !ACCOUNT_PASSWORD_RE.test(edit.password)) {
      return { refused: { code: 'provider_password_invalid', section: 'providers', account: ICLOUD_PANEL_LOGIN.account } };
    }
    const ref = await accountPasswordRefOf(ICLOUD_PANEL_LOGIN);
    return {
      items: itemsOf(accounts, { ref }), summary: 'iCloud: app-specific password set on the panel', secretPuts: [{ name: ref, plain: edit.password }],
    };
  }

  const done = (summary: string, secretPuts: { name: string; plain: string }[] = []): ProviderEdited =>
    ({ items: itemsOf(accounts, stored.icloudPassword), summary, secretPuts });
  const id: unknown = edit.id;
  const has = typeof id === 'string' && Object.hasOwn(accounts, id);
  if (edit.kind === 'provider.remove') {
    if (!has) return { refused: { code: 'provider_unknown', section: 'providers' } };
    const words = isProviderId(id) ? named(accounts[id], id) : 'with a bad id';
    delete accounts[id];
    return done(`Remove account ${words}`);
  }
  if (!isProviderId(id)) return { refused: { code: 'provider_invalid', section: 'providers', field: 'id', reason: 'id_invalid' } };
  const refused = (code: 'provider_invalid' | 'provider_duplicate', field: ProviderField, reason: ProviderReason): ProviderEdited =>
    ({ refused: { code, section: 'providers', account: id, field, reason } });

  if (edit.kind === 'provider.update') {
    if (!has || cur.view.providers?.accounts.some((a) => a.id === id) !== true) {
      return { refused: { code: 'provider_unknown', section: 'providers', account: id } };
    }
    const patch: unknown = edit.patch;
    if (!isObject(patch)) return refused('provider_invalid', '', 'shape');
    const old = accounts[id] as Record<string, unknown>;
    const next: Record<string, unknown> = { ...old };
    for (const k of Object.keys(patch)) {
      if (!PATCH_KEYS.includes(k)) return refused('provider_invalid', '', 'shape');
      const v = patch[k];
      if (k === 'ops') {
        if (v === undefined) continue;
        if (!isObject(v)) return refused('provider_invalid', 'ops', 'shape');
        for (const s of Object.keys(v)) {
          if (v[s] === undefined) continue;
          const service = (SERVICES as readonly string[]).includes(s) ? next[s] : undefined;
          if (!isObject(service) || !isObject(v[s])) return refused('provider_invalid', 'ops', 'shape');
          next[s] = { ...service, ops: v[s] };
        }
      } else if (k === 'shared') {
        if (v === undefined) continue;
        if (!isObject(next.calendar)) return refused('provider_invalid', 'shared', 'shape');
        next.calendar = { ...next.calendar, shared: Array.isArray(v) ? [...new Set(v as unknown[])] : v };
      } else if (k === 'outboundAllowlist' || k === 'dailyCaps') {
        if (v === undefined) delete next[k];
        else next[k] = k === 'dailyCaps' ? v : normalizeAll(v);
      } else if (v !== undefined) next[k] = v;
    }
    const clean = JSON.parse(canonicalJson(next)) as Record<string, unknown>;
    // Without the own-hostname part: an account whose server is refused only for that can still be switched off (the egress
    // checks the host again before anything is sent).
    const wrong = providerProblem(clean, '');
    if (wrong !== null) return refused('provider_invalid', wrong.field, wrong.reason);
    accounts[id] = clean;
    const fields = Object.keys(patch).map((k) => FIELD_WORDS[k] ?? k).sort().join(', ');
    return done(`Change account ${named(clean, id)}: ${fields}`);
  }

  // provider.put
  if (typeof edit.create !== 'boolean') return refused('provider_invalid', '', 'shape');
  if (!edit.create && !has) return { refused: { code: 'provider_unknown', section: 'providers', account: id } };
  if ((edit.create && has) || ctx.takenIds.has(id)) return refused('provider_duplicate', 'id', 'id_taken');
  if (!has && Object.keys(accounts).length >= MAX_PROVIDER_ACCOUNTS) return { refused: { code: 'too_many', section: 'providers' } };
  const given: unknown = edit.account;
  if (!isObject(given) || Object.hasOwn(given, 'passwordRef')) return refused('provider_invalid', '', 'shape');
  const draft = canonicalDraft(given);
  // Everything but the password reference first: it is computed from the servers, so they must be good. A stand-in of the right
  // form is judged with the rest.
  const wrong = providerProblem({ ...draft, passwordRef: `acct:${id}:${'0'.repeat(12)}` }, ctx.publicHostname);
  if (wrong !== null) return refused('provider_invalid', wrong.field, wrong.reason);
  const def = draft as unknown as Omit<ProviderAccountDef, 'passwordRef'>;
  if (isOwnIcloud(def, ctx.icloudUsers)) return refused('provider_duplicate', 'user', 'own_icloud');
  const keys = new Set(loginKeysOf(def));
  for (const other of Object.keys(accounts)) {
    if (other === id || providerProblem(accounts[other], '') !== null) continue;
    if (loginKeysOf(accounts[other] as ProviderAccountDef).some((k) => keys.has(k))) return refused('provider_duplicate', 'user', 'same_mailbox');
  }

  const old = has ? accounts[id] : undefined;
  const passwordRef = await accountPasswordRefOf(providerOwner(id, def));
  const secretPuts: { name: string; plain: string }[] = [];
  if (edit.password !== undefined) {
    if (typeof edit.password !== 'string' || !ACCOUNT_PASSWORD_RE.test(edit.password)) {
      return { refused: { code: 'provider_password_invalid', section: 'providers', account: id } };
    }
    secretPuts.push({ name: passwordRef, plain: edit.password });
  } else if (!(isObject(old) && old.passwordRef === passwordRef)) {
    return { refused: { code: 'provider_password_required', section: 'providers', account: id } };
  }
  accounts[id] = { ...def, passwordRef };
  if (old === undefined) {
    const services = SERVICES.filter((s) => def[s] !== null).join(', ');
    return done(`Add account ${def.label} (${id}) at ${def.kind === 'icloud' ? 'iCloud' : 'another provider'}: ${services}`, secretPuts);
  }
  const words = [...(isObject(old) ? changedWords(old, draft) : []), ...(secretPuts.length > 0 ? ['new password'] : [])];
  return done(`Change account ${def.label} (${id})${words.length > 0 ? `: ${words.join(', ')}` : ''}`, secretPuts);
}

// ---------------------------------------------------------------------------------------------
// Change paths

/** A member name inside a service or the limits that may stand in a path. */
const PATH_KEY_RE = /^[A-Za-z-]{1,32}$/;

/**
 * The section's items flattened to path → canonical JSON: `providers/icloudPassword`, `providers/accounts/<id>/<member>`, and
 * one level deeper for a service (`…/mail/imapHost`, `…/calendar/shared`), its abilities (`…/mail/ops/send`) and the limits
 * (`…/dailyCaps/<action>`); a service the account has not is `…/mail` = null. Null when the items cannot be read or an id or
 * member is not of the grammar: the caller then keeps them as one opaque path, so no unchecked key ever becomes a path.
 */
export function flattenProviderItems(items: unknown): Map<string, string> | null {
  const raw = providerItemsShape(items);
  if (raw === null) return null;
  const out = new Map<string, string>([['providers/icloudPassword', canonicalJson(raw.icloudPassword)]]);
  const nested = (prefix: string, v: unknown, deeper: readonly string[]): boolean => {
    if (!isObject(v) || Object.keys(v).length === 0) { out.set(prefix, canonicalJson(v)); return true; }
    for (const k of Object.keys(v)) {
      if (!PATH_KEY_RE.test(k)) return false;
      if (deeper.includes(k)) { if (!nested(`${prefix}/${k}`, v[k], [])) return false; } else out.set(`${prefix}/${k}`, canonicalJson(v[k]));
    }
    return true;
  };
  for (const id of Object.keys(raw.accounts)) {
    const entry = raw.accounts[id];
    if (!isProviderId(id) || !isObject(entry)) return null;
    for (const k of Object.keys(entry)) {
      if (!isProviderMember(k)) return null;
      const path = `providers/accounts/${id}/${k}`;
      const service = (SERVICES as readonly string[]).includes(k);
      if (!service && k !== 'dailyCaps') out.set(path, canonicalJson(entry[k]));
      else if (!nested(path, entry[k], service ? ['ops'] : [])) return null;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// The passkey rule

/** Whether the abilities `b` (next) are all in `a` (cur). */
function opsNarrower(a: Readonly<Record<string, boolean>>, b: Readonly<Record<string, boolean>>): boolean {
  return Object.keys(b).every((k) => b[k] !== true || a[k] === true);
}

function isSubset(b: readonly string[], a: readonly string[]): boolean {
  return b.every((x) => a.includes(x));
}

/**
 * Whether the stored account `b` (next) is `a` (cur) itself, or differs from it only by a new name, by being switched off, by
 * read-only or draft-only switched on, by an ability switched off, by a shorter own send list (a first one included: it only
 * restricts further) or list of shared calendars, or by a lower or first limit. An account this code cannot apply must be the
 * same as it was.
 */
function accountNarrower(a: unknown, b: unknown): boolean {
  if (canonicalJson(a) === canonicalJson(b)) return true;
  if (providerProblem(a, '') !== null || providerProblem(b, '') !== null) return false;
  const x = a as ProviderAccountDef;
  const y = b as ProviderAccountDef;
  if ((y.enabled && !x.enabled) || (x.readOnly && !y.readOnly) || (x.draftOnly && !y.draftOnly)) return false;
  for (const s of SERVICES) {
    const m = x[s];
    const n = y[s];
    if (m !== null && n !== null && !opsNarrower(m.ops, n.ops)) return false;
  }
  if (x.calendar !== null && y.calendar !== null && !isSubset(y.calendar.shared, x.calendar.shared)) return false;
  if (x.outboundAllowlist !== undefined && (y.outboundAllowlist === undefined || !isSubset(y.outboundAllowlist, x.outboundAllowlist))) return false;
  const before: Readonly<Partial<Record<string, number>>> = x.dailyCaps ?? {};
  const after: Readonly<Partial<Record<string, number>>> = y.dailyCaps ?? {};
  for (const k of Object.keys(before)) {
    if ((after[k] ?? Number.POSITIVE_INFINITY) > (before[k] ?? Number.POSITIVE_INFINITY)) return false;
  }
  // Everything else is the same: servers, user names, addresses, tag, kind, folder roles, the address book, the password.
  const core = (t: ProviderAccountDef): string => canonicalJson({
    ...t, label: null, enabled: null, readOnly: null, draftOnly: null, outboundAllowlist: null, dailyCaps: null,
    mail: t.mail === null ? null : { ...t.mail, ops: null },
    calendar: t.calendar === null ? null : { ...t.calendar, ops: null, shared: null },
    contacts: t.contacts === null ? null : { ...t.contacts, ops: null },
  });
  return core(x) === core(y);
}

/** The ids of the accounts this code applies, switched-off ones included. */
function validIds(side: ProviderSide): Set<string> {
  return new Set((side.view.providers?.accounts ?? []).map((a) => a.id));
}

/**
 * THE PROVIDER ACCOUNTS' HALF OF THE PASSKEY RULE, judged on the stored documents and the validated views: whether `next` gives
 * Claude no account, ability, list entry or limit that `cur` does not, and sends no password anywhere else.
 *  1. No account becomes VALID that was not, switched-off ones included, and even when the providers section itself is
 *     unchanged: removing a sign-in account frees its id, and removing one of two accounts at one mailbox frees the other, so
 *     either can wake an account that was left out.
 *  2. The stored sections are the same (or both missing), or ALL of: both can be read (two unreadable sections look the same to
 *     this code and may not be the same to another version of it); every stored account of `next`, dropped ones included, is in
 *     `cur` under the same id, the same or narrower (accountNarrower); iCloud's password reference is the same (setting it and
 *     taking it back both change which password signs in).
 * A typed password is always 'widen' (planChange: any change that stores a secret is). src/settings/plan.ts also judges the
 * same change on the effective and the latent model, like every other account.
 */
export function providersNarrower(cur: ProviderSide, next: ProviderSide): boolean {
  if (cur.doc === null || next.doc === null) return false;
  const before = validIds(cur);
  for (const id of validIds(next)) if (!before.has(id)) return false;
  const section = (d: PanelDoc): string | null => (Object.hasOwn(d.sections, 'providers') ? canonicalJson(d.sections.providers) : null);
  if (section(cur.doc) === section(next.doc)) return true;
  if (cur.view.providers?.failClosed === true || next.view.providers?.failClosed === true) return false;
  const a = storedItems(cur.doc);
  const b = storedItems(next.doc);
  if (a === null || b === null) return false;
  if (canonicalJson(a.icloudPassword) !== canonicalJson(b.icloudPassword)) return false;
  for (const id of Object.keys(b.accounts)) {
    if (!Object.hasOwn(a.accounts, id) || !accountNarrower(a.accounts[id], b.accounts[id])) return false;
  }
  return true;
}
