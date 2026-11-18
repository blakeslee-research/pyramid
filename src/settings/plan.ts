// Planning a settings change (Run 2, S2). Pure apart from hashing: planChange turns the current snapshot and one owner
// edit into the next document, a summary, the changed paths, the hash the change is confirmed under and its DIRECTION.
//
// THE CLASSIFIER IS THE PASSKEY BOUNDARY. A change is 'narrow' (session, CSRF and action token suffice) only when it is
// PROVABLY narrower on the production effective model; everything else is 'widen' and needs a passkey step-up bound to
// the hash. Both documents are projected through the production overlay (withSettings, getGatewayConfigFor, i.e.
// buildGatewayConfig, policyForBinding and visibleBindings with the grant '*') into the effective model: per binding the
// effective ops, read-only, draft-only, outbound allowlist and daily caps (per scope and action, absent = unlimited) and
// the binding's identity (connector, logins, secret, the account's app with provider, client id, authority and secret
// ref); globally the effective allowlist, the writable shared calendars, the app ids and each app's identity, and the
// model's issues. 'narrow' iff ALL of:
//  - no binding in `next` that is absent in `cur`, and every binding's identity is unchanged;
//  - every op false in `cur` stays false, both after policy and the legacy family (visibleBindings) and as configured on
//    the binding (what per-call abilities start from); read-only and draft-only only go false → true;
//  - each effective allowlist (per binding, also as it would be with draft-only off, so draft-only never hides a wider
//    list; and global) and the writable shared calendars of `next` ⊆ `cur`;
//  - each cap of `next` ≤ the one in `cur`;
//  - no app added, every app present in both identical apart from its label;
//  - no issue raised by the overlay of `next` that `cur` did not have;
//  - at the document level, nothing changed outside the fields above and labels: an added account or app, a changed
//    login hint, app reference, client id, authority, secret ref, minReader or unknown section is 'widen'.
// A changed client secret (an app.put with `secret`) is always 'widen'. Any exception, or a model that is invalid on
// either side, is 'widen'. An undo is classified the same way against the current head.
//
// THE LATENT MODEL (S2 fix pass, A-1). A change lets agents do more if it would do so under ANY deployment setting and
// ANY on/off state, so every condition above must ALSO hold on the latent model: both documents projected the same way,
// but with every panel account's `enabled` and iCloud's `enabled` forced on (a switched-off account's abilities, lists
// and limits are judged as if it were on), and on the deployment Config with every ceiling lifted (liftedConfig: every
// CAP_* switch on, no OUTBOUND_ALLOWLIST or CALENDAR_WRITE_SHARED ceiling, no LIMIT_* cap, LINKED_TOKEN_KEY counted as
// strong; in declared mode the legacy layer is left out of the policies). A missing policy section is projected as the
// deployment's lists as they apply now (what the first policy change copies in), never as "nobody". Both models also
// compare, per account and globally, each level's OWN policy as configured (read-only, draft-only, its own allowlist as a
// list in its own right, not only after intersection with the global list, and its own caps), and the panel's iCloud
// switches as stored (a missing section = everything on). So a panel entry a deployment ceiling keeps out is 'widen'.
import { normalizeAddress } from '../core/address';
import { baseConfigOf, FAMILIES, withSettings, type Config, type Family } from '../core/config';
import type { Env } from '../core/env';
import { policyForBinding } from '../core/policy';
import type { SettingsRevision } from '../core/state';
import { getGatewayConfigFor } from '../config/load';
import { isPanelOAuthApp, type GatewayConfig, type GatewayOAuthApp, type GatewayPolicy } from '../config/schema';
import { visibleBindings } from '../gateway/accounts';
import {
  AccountSwitchesZ, AppIdZ, DEFAULT_SWITCHES, ICLOUD_ACCOUNT, MAX_ACCOUNTS, MAX_APPS, MAX_DOC_BYTES, MAX_SUMMARY, PANEL_SECRET_RE,
  PanelAccountZ, PanelPolicyZ, SECTION_MIN_READER, SECTION_NAMES,
  canonicalJson, changeHash, emptyDoc, isMicrosoftAuthority, isPlainLabel, plainText, secretDigest, secretRefOf, utf8Bytes,
  type AccountId, type AccountSwitches, type AppId, type PanelAccount, type PanelApp, type PanelDoc, type PanelPolicy,
  type SectionName, type SettingsProblem, type SettingsProblemCode, type SettingsSnapshot,
} from './doc';
import { isPlainObject, validateDoc, type ValidatedDoc } from './validate';

export type SettingsEdit =
  | { kind: 'app.put'; id: AppId; app: Omit<PanelApp, 'secretRef'>; secret?: string }       // secret write-only
  | { kind: 'app.remove'; id: AppId }
  | { kind: 'account.add'; account: PanelAccount }                                            // defaults: everything on
  | { kind: 'account.update'; id: AccountId; patch: Partial<Omit<PanelAccount, 'id'>> }
  | { kind: 'account.remove'; id: AccountId }
  | { kind: 'icloud.set'; switches: AccountSwitches }
  | { kind: 'policy.set'; patch: Partial<PanelPolicy> }
  | { kind: 'undo'; rev: number };                                                            // apply the doc as it was before rev

export interface PlannedChange {
  base: number; next: PanelDoc; summary: string; direction: 'narrow' | 'widen';
  changedPaths: readonly string[]; hash: string; secretPuts: readonly { name: string; plain: string }[]; undoOf: number | null;
  /** The edit this plan was made from (applyChange re-plans it from fresh state). Holds an app.put's secret: never log or render it. */
  edit: SettingsEdit;
}

type Refused = { refused: readonly SettingsProblem[] };

function refuse(code: SettingsProblemCode, f: Omit<SettingsProblem, 'code'> = {}): Refused {
  return { refused: Object.freeze([{ code, ...f }]) };
}

/** A mutable deep copy of a JSON document (keys sorted; prototype-free values only). */
function cloneDoc(d: PanelDoc): PanelDoc {
  return JSON.parse(canonicalJson(d)) as PanelDoc;
}

function setSection(doc: PanelDoc, name: SectionName, items: unknown): void {
  Object.defineProperty(doc.sections, name, {
    value: { minReader: SECTION_MIN_READER[name], items }, enumerable: true, writable: true, configurable: true,
  });
}

/** Whether section `name` is present and readable in `v` (an unreadable section must never be overwritten by an edit). */
function sectionState(v: ValidatedDoc, name: SectionName): 'missing' | 'readable' | 'unreadable' {
  if (!v.present.has(name)) return 'missing';
  return v.problems.some((p) => p.code === 'settings_section_unreadable' && p.section === name) ? 'unreadable' : 'readable';
}

function label(s: string): string {
  return plainText(s, 60);
}

/** The words the change log uses for a changed field (the owner reads the log; the field names are not for them). */
const ACCOUNT_FIELD_WORDS: Readonly<Record<string, string>> = {
  label: 'name', app: 'app', enabled: 'on or off', ops: 'what Claude may do', readOnly: 'read-only', draftOnly: 'draft-only',
  loginHint: 'sign-in address hint', outboundAllowlist: 'send list', dailyCaps: 'daily limits',
};
const POLICY_FIELD_WORDS: Readonly<Record<string, string>> = {
  outboundAllowlist: 'send allowlist', dailyCaps: 'daily limits', writableSharedCalendars: 'shared calendars',
};

function sameJson(a: unknown, b: unknown): boolean {
  return canonicalJson(a) === canonicalJson(b);
}

/** Normalized, de-duplicated addresses, or null when any entry is not an address. */
function normalizeList(raw: unknown): string[] | null {
  if (!Array.isArray(raw)) return null;
  const out: string[] = [];
  for (const x of Array.from(raw as unknown[])) {
    const a = typeof x === 'string' ? normalizeAddress(x) : null;
    if (a === null) return null;
    if (!out.includes(a)) out.push(a);
  }
  return out;
}

function dedupe(raw: unknown): string[] | null {
  if (!Array.isArray(raw) || !Array.from(raw as unknown[]).every((x) => typeof x === 'string')) return null;
  return [...new Set(raw as string[])];
}

// ---------------------------------------------------------------------------------------------
// The edits

interface Edited { next: PanelDoc; touched: Set<SectionName>; summary: string; secretPuts: { name: string; plain: string }[]; undoOf: number | null }

async function applyEdit(cur: ValidatedDoc, curDoc: PanelDoc, curRev: number, edit: SettingsEdit, base: Config,
  prior: SettingsRevision | undefined): Promise<Edited | Refused> {
  const next = cloneDoc(curDoc);
  const touched = new Set<SectionName>();
  const need = (name: SectionName): Refused | null =>
    (sectionState(cur, name) === 'unreadable' ? refuse('settings_section_unreadable', { section: name }) : null);
  const apps = (): Record<string, PanelApp> => ({ ...(cur.view.apps ?? {}) });
  const accounts = (): PanelAccount[] => (cur.view.accounts ?? []).map((a) => ({ ...a }));

  switch (edit.kind) {
    case 'app.put': {
      const blocked = need('apps') ?? need('accounts');
      if (blocked !== null) return blocked;
      if (!AppIdZ.safeParse(edit.id).success || !isPlainObject(edit.app)) return refuse('app_invalid');
      const a = edit.app;
      const provider = a.provider;
      if (provider !== 'google' && provider !== 'microsoft') return refuse('app_invalid', { app: edit.id });
      const authority = provider === 'google' ? 'google' : typeof a.authority === 'string' ? a.authority.trim().toLowerCase() : '';
      if (provider === 'microsoft' && !isMicrosoftAuthority(authority)) return refuse('app_invalid', { app: edit.id });
      if (typeof a.clientId !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(a.clientId)) return refuse('app_invalid', { app: edit.id });
      if (!isPlainLabel(a.label)) return refuse('app_invalid', { app: edit.id });
      const all = apps();
      const existing = Object.hasOwn(all, edit.id) ? all[edit.id] : undefined;
      if (existing === undefined && Object.keys(all).length >= MAX_APPS) return refuse('too_many', { section: 'apps' });
      if (existing !== undefined && existing.provider !== provider && accounts().some((x) => x.app === edit.id)) {
        return refuse('app_provider_changed', { app: edit.id });
      }
      const secretRef = await secretRefOf({ id: edit.id, clientId: a.clientId });
      const secretPuts: { name: string; plain: string }[] = [];
      if (edit.secret !== undefined) {
        if (typeof edit.secret !== 'string' || !PANEL_SECRET_RE.test(edit.secret)) return refuse('secret_invalid', { app: edit.id });
        secretPuts.push({ name: secretRef, plain: edit.secret });
      } else if (existing === undefined || existing.secretRef !== secretRef) {
        return refuse('secret_required', { app: edit.id });
      }
      all[edit.id] = { provider, label: a.label, clientId: a.clientId, authority, secretRef };
      setSection(next, 'apps', all);
      touched.add('apps');
      const verb = existing === undefined ? 'Add provider app' : 'Change provider app';
      const tail = secretPuts.length > 0 ? (existing === undefined ? '' : ', new client secret') : '';
      return { next, touched, summary: `${verb} ${label(String(a.label))} (${edit.id})${tail}`, secretPuts, undoOf: null };
    }
    case 'app.remove': {
      const blocked = need('apps') ?? need('accounts');
      if (blocked !== null) return blocked;
      const all = apps();
      if (!Object.hasOwn(all, edit.id)) return refuse('app_unknown');
      if (accounts().some((x) => x.app === edit.id)) return refuse('app_in_use', { app: edit.id });
      const old = all[edit.id];
      delete all[edit.id];
      setSection(next, 'apps', all);
      touched.add('apps');
      return { next, touched, summary: `Remove provider app ${label(old?.label ?? edit.id)} (${edit.id})`, secretPuts: [], undoOf: null };
    }
    case 'account.add': {
      const blocked = need('accounts') ?? need('apps');
      if (blocked !== null) return blocked;
      if (!isPlainObject(edit.account)) return refuse('account_invalid');
      const raw = edit.account as unknown as Record<string, unknown>;
      if (raw.id === ICLOUD_ACCOUNT) return refuse('account_reserved');
      const merged: Record<string, unknown> = { ...DEFAULT_SWITCHES, ops: { ...DEFAULT_SWITCHES.ops }, ...stripUndefined(raw) };
      if (isPlainObject(raw.ops)) merged.ops = { ...DEFAULT_SWITCHES.ops, ...stripUndefined(raw.ops) };
      if (Array.isArray(raw.outboundAllowlist)) {
        const l = normalizeList(raw.outboundAllowlist);
        if (l === null) return refuse('account_invalid');
        merged.outboundAllowlist = l;
      }
      const r = PanelAccountZ.safeParse(merged);
      if (!r.success) return refuse('account_invalid');
      const acct = r.data as PanelAccount;
      const list = accounts();
      if (list.some((x) => x.id === acct.id)) return refuse('account_duplicate', { account: acct.id });
      if (list.length >= MAX_ACCOUNTS) return refuse('too_many', { section: 'accounts' });
      if (!Object.hasOwn(cur.view.apps ?? {}, acct.app)) return refuse('account_app_unknown', { account: acct.id, app: acct.app });
      list.push(acct);
      setSection(next, 'accounts', list);
      touched.add('accounts');
      return { next, touched, summary: `Add account ${label(acct.label)} (${acct.id})`, secretPuts: [], undoOf: null };
    }
    case 'account.update': {
      const blocked = need('accounts') ?? need('apps');
      if (blocked !== null) return blocked;
      const list = accounts();
      const i = list.findIndex((x) => x.id === edit.id);
      const old = i >= 0 ? list[i] : undefined;
      if (old === undefined) return refuse('account_unknown');
      if (!isPlainObject(edit.patch)) return refuse('account_invalid', { account: edit.id });
      const patch = edit.patch as unknown as Record<string, unknown>;
      const merged: Record<string, unknown> = { ...old, ...stripUndefined(patch), id: old.id };
      for (const k of ['loginHint', 'outboundAllowlist', 'dailyCaps']) if (Object.hasOwn(patch, k) && patch[k] === undefined) delete merged[k];
      if (isPlainObject(patch.ops)) merged.ops = { ...old.ops, ...stripUndefined(patch.ops) };
      if (Array.isArray(patch.outboundAllowlist)) {
        const l = normalizeList(patch.outboundAllowlist);
        if (l === null) return refuse('account_invalid', { account: edit.id });
        merged.outboundAllowlist = l;
      }
      const r = PanelAccountZ.safeParse(merged);
      if (!r.success) return refuse('account_invalid', { account: edit.id });
      const acct = r.data as PanelAccount;
      if (!Object.hasOwn(cur.view.apps ?? {}, acct.app)) return refuse('account_app_unknown', { account: acct.id, app: acct.app });
      list[i] = acct;
      setSection(next, 'accounts', list);
      touched.add('accounts');
      const fields = Object.keys(patch).filter((k) => k !== 'id').map((k) => (Object.hasOwn(ACCOUNT_FIELD_WORDS, k) ? ACCOUNT_FIELD_WORDS[k]! : k)).sort().join(', ');
      return { next, touched, summary: plainText(`Change account ${label(acct.label)} (${acct.id}): ${fields}`), secretPuts: [], undoOf: null };
    }
    case 'account.remove': {
      const blocked = need('accounts');
      if (blocked !== null) return blocked;
      const list = accounts();
      const old = list.find((x) => x.id === edit.id);
      if (old === undefined) return refuse('account_unknown');
      setSection(next, 'accounts', list.filter((x) => x.id !== edit.id));
      touched.add('accounts');
      return { next, touched, summary: `Remove account ${label(old.label)} (${old.id})`, secretPuts: [], undoOf: null };
    }
    case 'icloud.set': {
      const blocked = need('icloud');
      if (blocked !== null) return blocked;
      const r = AccountSwitchesZ.safeParse(edit.switches);
      if (!r.success) return refuse('icloud_invalid');
      setSection(next, 'icloud', r.data);
      touched.add('icloud');
      return { next, touched, summary: 'Change the iCloud switches', secretPuts: [], undoOf: null };
    }
    case 'policy.set': {
      const blocked = need('policy');
      if (blocked !== null) return blocked;
      if (!isPlainObject(edit.patch)) return refuse('policy_invalid');
      const patch = edit.patch as unknown as Record<string, unknown>;
      // A first policy section starts from what the deployment applies now, so a partial patch changes only what it names.
      const start: PanelPolicy = cur.view.policy !== null
        ? { outboundAllowlist: [...cur.view.policy.outboundAllowlist], dailyCaps: { ...cur.view.policy.dailyCaps },
          writableSharedCalendars: [...cur.view.policy.writableSharedCalendars] }
        : { outboundAllowlist: [...base.allowlist], dailyCaps: {}, writableSharedCalendars: [...base.calendarWriteShared] };
      const merged: Record<string, unknown> = { ...start };
      if (patch.outboundAllowlist !== undefined) {
        const l = normalizeList(patch.outboundAllowlist);
        if (l === null) return refuse('policy_invalid', { section: 'policy' });
        merged.outboundAllowlist = l;
      }
      if (patch.writableSharedCalendars !== undefined) {
        const l = dedupe(patch.writableSharedCalendars);
        if (l === null) return refuse('policy_invalid', { section: 'policy' });
        merged.writableSharedCalendars = l;
      }
      if (patch.dailyCaps !== undefined) {
        if (!isPlainObject(patch.dailyCaps)) return refuse('policy_invalid', { section: 'policy' });
        merged.dailyCaps = stripUndefined(patch.dailyCaps);
      }
      for (const k of Object.keys(patch)) {
        if (k !== 'outboundAllowlist' && k !== 'writableSharedCalendars' && k !== 'dailyCaps') return refuse('policy_invalid', { section: 'policy' });
      }
      const r = PanelPolicyZ.safeParse(merged);
      if (!r.success) return refuse('policy_invalid', { section: 'policy' });
      setSection(next, 'policy', r.data);
      touched.add('policy');
      const fields = Object.keys(patch).map((k) => (Object.hasOwn(POLICY_FIELD_WORDS, k) ? POLICY_FIELD_WORDS[k]! : k)).sort().join(', ');
      return { next, touched, summary: plainText(`Change the policy: ${fields}`), secretPuts: [], undoOf: null };
    }
    case 'undo': {
      const rev = edit.rev;
      if (typeof rev !== 'number' || !Number.isInteger(rev) || rev < 1 || rev > curRev) return refuse('undo_unavailable');
      let restored: PanelDoc;
      if (rev === 1) {
        restored = emptyDoc();
      } else {
        // Never an undo of the oldest kept revision: its predecessor is gone (prior missing or not rev - 1).
        if (prior === undefined || prior === null || prior.rev !== rev - 1 || typeof prior.doc !== 'string') return refuse('undo_unavailable');
        let raw: unknown;
        try {
          raw = prior.doc === '' ? emptyDoc() : JSON.parse(prior.doc);
        } catch {
          return refuse('undo_unavailable');
        }
        const v = validateDoc(raw);
        if (v.doc === null) return refuse('undo_unavailable');
        restored = cloneDoc(v.doc);
      }
      return { next: restored, touched, summary: 'Undo an earlier change', secretPuts: [], undoOf: rev };
    }
    default:
      return refuse('edit_invalid');
  }
}

function stripUndefined(o: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined) out[k] = v;
  return out;
}

// ---------------------------------------------------------------------------------------------
// Document paths

const KNOWN: ReadonlySet<string> = new Set(SECTION_NAMES);

/** The document flattened to path → canonical value (accounts keyed by id; ops and daily caps one path per key). */
export function flattenDoc(doc: PanelDoc): Map<string, string> {
  const out = new Map<string, string>();
  const put = (p: string, v: unknown): void => { out.set(p, canonicalJson(v)); };
  const nested = (prefix: string, obj: Record<string, unknown>): void => {
    for (const [k, v] of Object.entries(obj)) {
      if ((k === 'ops' || k === 'dailyCaps') && isPlainObject(v)) for (const [kk, vv] of Object.entries(v)) put(`${prefix}/${k}/${kk}`, vv);
      else put(`${prefix}/${k}`, v);
    }
  };
  for (const [name, sec] of Object.entries(doc.sections)) {
    if (!KNOWN.has(name) || !isPlainObject(sec) || !Object.hasOwn(sec, 'items')) { put(name, sec); continue; }
    for (const k of Object.keys(sec)) if (k !== 'items') put(`${name}/${k}`, sec[k]);
    const items = sec.items;
    if (name === 'apps' && isPlainObject(items)) {
      for (const [id, app] of Object.entries(items)) {
        if (isPlainObject(app)) for (const [k, v] of Object.entries(app)) put(`apps/${id}/${k}`, v);
        else put(`apps/${id}`, app);
      }
    } else if (name === 'accounts' && Array.isArray(items)) {
      const ids = new Set<string>();
      for (const a of Array.from(items as unknown[])) {
        const id = isPlainObject(a) && typeof a.id === 'string' ? a.id : null;
        if (id === null || ids.has(id)) { put('accounts/#malformed', items); continue; }
        ids.add(id);
        nested(`accounts/${id}`, a as Record<string, unknown>);
      }
    } else if ((name === 'icloud' || name === 'policy') && isPlainObject(items)) {
      nested(name, items);
    } else {
      put(`${name}/items`, items);
    }
  }
  return out;
}

/** The paths whose value differs between the two flattened documents, sorted. */
export function changedPathsOf(a: ReadonlyMap<string, string>, b: ReadonlyMap<string, string>): string[] {
  const out = new Set<string>();
  for (const [k, v] of a) if (b.get(k) !== v) out.add(k);
  for (const k of b.keys()) if (!a.has(k)) out.add(k);
  return [...out].sort();
}

const NARROW_ACCOUNT_FIELD = /^(label|enabled|readOnly|draftOnly|ops\/(read|write|send)|outboundAllowlist|dailyCaps\/[a-z-]+)$/;
const NARROW_ICLOUD_FIELD = /^(enabled|readOnly|draftOnly|ops\/(read|write|send))$/;
const NARROW_POLICY_FIELD = /^(outboundAllowlist|writableSharedCalendars|dailyCaps\/[a-z-]+)$/;

function entities(m: ReadonlyMap<string, string>, section: 'apps' | 'accounts'): Set<string> {
  const out = new Set<string>();
  for (const k of m.keys()) {
    const parts = k.split('/');
    if (parts[0] === section && parts.length >= 3) out.add(parts[1] ?? '');
  }
  return out;
}

/** The document-level half of the classifier: every changed path is one the model judges, a label, or a removal. */
function pathsAllowNarrow(a: ReadonlyMap<string, string>, b: ReadonlyMap<string, string>): boolean {
  const appsA = entities(a, 'apps');
  const appsB = entities(b, 'apps');
  const acctA = entities(a, 'accounts');
  const acctB = entities(b, 'accounts');
  for (const p of changedPathsOf(a, b)) {
    const parts = p.split('/');
    const section = parts[0];
    if (parts.length === 2 && parts[1] === 'minReader' && KNOWN.has(section ?? '')) {
      // A section added or removed as a whole (the model judges what that does); a changed minReader is not narrowing.
      if (a.has(p) && b.has(p)) return false;
      continue;
    }
    if ((section === 'apps' || section === 'accounts') && parts.length >= 3) {
      const id = parts[1] ?? '';
      const inA = section === 'apps' ? appsA.has(id) : acctA.has(id);
      const inB = section === 'apps' ? appsB.has(id) : acctB.has(id);
      if (inA && !inB) continue;          // removed as a whole
      if (!inA) return false;             // added
      const field = parts.slice(2).join('/');
      if (section === 'apps' ? field !== 'label' : !NARROW_ACCOUNT_FIELD.test(field)) return false;
      continue;
    }
    if (section === 'icloud' && parts.length >= 2 && NARROW_ICLOUD_FIELD.test(parts.slice(1).join('/'))) continue;
    if (section === 'policy' && parts.length >= 2 && NARROW_POLICY_FIELD.test(parts.slice(1).join('/'))) continue;
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------------------------
// The effective model and the classifier

interface BindingModel {
  /** After policy and the legacy family (visibleBindings). */
  ops: Readonly<Record<'read' | 'write' | 'send', boolean>>;
  /** As configured on the binding (what per-call abilities start from): judged too, so a switch never widens unseen. */
  configured: Readonly<Record<'read' | 'write' | 'send', boolean>>;
  readOnly: boolean;
  draftOnly: boolean;
  allowlist: ReadonlySet<string>;
  /** The allowlist with every draft-only switch off: draft-only empties `allowlist`, and must not hide a wider list behind it. */
  latentAllowlist: ReadonlySet<string>;
  caps: ReadonlyMap<string, number>;
  identity: string;
  writableShared: readonly string[];
}
/** One policy level as configured (an account's own, or the global one), before it meets any other level. */
interface OwnPolicy {
  readOnly: boolean;
  draftOnly: boolean;
  /** null: no list at this level (no restriction here). An invalid list is empty. */
  allowlist: ReadonlySet<string> | null;
  /** action → limit; absent = no cap at this level. */
  caps: ReadonlyMap<string, number>;
}
/** The production effective model of one document (see the header). */
export interface EffectiveModel {
  bindings: ReadonlyMap<string, BindingModel>;
  accounts: ReadonlySet<string>;
  allowlist: ReadonlySet<string>;
  calendars: ReadonlySet<string>;
  apps: ReadonlyMap<string, string>;
  issues: ReadonlySet<string>;
  /** Each account's own policy level, and the global one under the key '' (GLOBAL_LEVEL). */
  own: ReadonlyMap<string, OwnPolicy>;
  /** The panel's iCloud switches as stored; a missing section is everything on (the switches only restrict). */
  icloud: Readonly<AccountSwitches>;
}
const GLOBAL_LEVEL = '';

function ownOf(p: GatewayPolicy): OwnPolicy {
  const caps = new Map<string, number>();
  for (const [k, n] of Object.entries(p.dailyCaps)) if (typeof n === 'number') caps.set(k, n);
  return {
    readOnly: p.readOnly, draftOnly: p.draftOnly,
    allowlist: p.outboundAllowlist === null ? null : p.outboundAllowlistInvalid ? new Set() : new Set(p.outboundAllowlist), caps,
  };
}

function appIdentity(app: GatewayOAuthApp | undefined): string {
  if (app === undefined) return 'none';
  if (isPanelOAuthApp(app)) {
    return canonicalJson({ source: 'panel', provider: app.provider, authority: app.authority, clientId: app.clientId, secretRef: app.secretRef });
  }
  return canonicalJson(app);
}

/** `model` with draft-only off at every policy level (to read the allowlist draft-only would otherwise empty). */
function withoutDraftOnly(model: GatewayConfig): GatewayConfig {
  const off = (p: GatewayPolicy): GatewayPolicy => ({ ...p, draftOnly: false });
  const tags: Record<string, { description: string | null; policy: GatewayPolicy | null }> = {};
  for (const [t, v] of Object.entries(model.tags)) tags[t] = { ...v, policy: v.policy === null ? null : off(v.policy) };
  return { ...model, tags, global: { ...model.global, policy: off(model.global.policy) },
    accounts: model.accounts.map((a) => ({ ...a, policy: off(a.policy) })) };
}

/** Deployment Config → the same Config with every ceiling lifted (one object per Config, so the memos downstream work). */
const LIFTED = new WeakMap<Config, Config>();

/**
 * The deployment Config `base` with every deployment ceiling lifted (the latent model, see the header): every CAP_* switch
 * on (each family effective wherever its identity and password are configured), no OUTBOUND_ALLOWLIST and no
 * CALENDAR_WRITE_SHARED (neither as a list nor as a ceiling), no LIMIT_* cap, LINKED_TOKEN_KEY counted as strong, no panel.
 * Everything else (identities, hosts, the password's presence) is the deployment's own. Pure; memoized per Config.
 */
export function liftedConfig(base: Config): Config {
  const hit = LIFTED.get(base);
  if (hit !== undefined) return hit;
  const flags = {} as Record<Family, boolean>;
  const effective = {} as Record<Family, boolean>;
  const mailOk = base.mail !== null && base.hasApplePassword;
  const davOk = base.dav !== null && base.hasApplePassword;
  for (const f of FAMILIES) {
    // The two REST mail families have no deployment switch: withSettings derives them from the panel's accounts.
    const rest = f === 'm365.mail.read' || f === 'gmail.mail.read';
    flags[f] = !rest;
    effective[f] = !rest && (f.startsWith('mail.') ? mailOk : davOk);
  }
  const limits = { ...base.limits };
  for (const k of Object.keys(limits) as (keyof Config['limits'])[]) limits[k] = null;
  const out: Config = Object.freeze({
    ...base,
    flags: Object.freeze(flags), effective: Object.freeze(effective),
    allowlist: new Set<string>(), calendarWriteShared: new Set<string>(),
    limits: Object.freeze(limits),
    legacyCeilings: Object.freeze({ outboundAllowlist: null, writableSharedCalendars: null }),
    linkedTokenKeyStrong: true,
    panel: null,
  });
  LIFTED.set(base, out);
  return out;
}

/**
 * The latent document of `v` (see the header): every panel account and iCloud switched on, and a missing policy section
 * replaced by the deployment's lists as they apply now under `base` (no caps of its own).
 */
export function latentDoc(v: ValidatedDoc, base: Config): ValidatedDoc {
  const view = v.view;
  const policy: PanelPolicy = view.policy !== null
    ? { outboundAllowlist: [...view.policy.outboundAllowlist], dailyCaps: { ...view.policy.dailyCaps },
      writableSharedCalendars: [...view.policy.writableSharedCalendars] }
    : { outboundAllowlist: [...base.allowlist], dailyCaps: {}, writableSharedCalendars: [...base.calendarWriteShared] };
  return {
    ...v,
    view: {
      apps: view.apps,
      accounts: view.accounts === null ? null : view.accounts.map((a) => ({ ...a, enabled: true })),
      icloud: view.icloud === null ? null : { ...view.icloud, enabled: true },
      policy,
    },
  };
}

/**
 * The effective model of the validated document `v` overlaid on the deployment Config `base`, through the production
 * functions. null when the model is not usable (invalid, or a visible binding without a policy). May throw. `latent`:
 * the policies are read with the legacy layer left out (declared mode's restricting variables are ceilings too); the
 * caller passes liftedConfig(base) and latentDoc(v) for the latent model.
 */
export function effectiveModel(env: Env, base: Config, v: ValidatedDoc, latent = false): EffectiveModel | null {
  const snap: SettingsSnapshot = { rev: 0, doc: v.doc, problems: v.problems, source: 'store', view: v.view, at: 0 };
  const cfg = withSettings(base, snap);
  const produced = getGatewayConfigFor(env, cfg);
  if (produced.mode !== 'synthesized' && produced.mode !== 'declared') return null;
  const model: GatewayConfig = latent && produced.legacy !== null ? { ...produced, legacy: null } : produced;
  const noDraft = withoutDraftOnly(model);
  const bindings = new Map<string, BindingModel>();
  for (const vb of visibleBindings({ env, cfg }, { tags: '*' })) {
    const policy = policyForBinding(model, vb.account, vb.category);
    const latentPolicy = policyForBinding(noDraft, vb.account, vb.category);
    if (policy === null || latentPolicy === null) return null;
    const acct = model.accounts.find((a) => a.id === vb.account);
    const app = acct !== undefined && acct.auth.kind === 'oauth2' && Object.hasOwn(model.oauthApps, acct.auth.app)
      ? model.oauthApps[acct.auth.app] : undefined;
    const settings = { ...vb.binding.settings };
    const shared = Array.isArray(settings.writableShared) ? (settings.writableShared as unknown[]).map(String) : [];
    delete settings.writableShared;
    const caps = new Map<string, number>();
    for (const c of policy.caps) caps.set(`${c.scope} ${c.action}`, c.limit);
    bindings.set(`${vb.account}/${vb.category}`, {
      ops: { read: vb.ops.read === true, write: vb.ops.write === true, send: vb.ops.send === true },
      configured: { read: vb.binding.ops.read === true, write: vb.binding.ops.write === true, send: vb.binding.ops.send === true },
      readOnly: vb.readOnly === true || policy.readOnly, draftOnly: vb.draftOnly === true || policy.draftOnly,
      allowlist: policy.allowlist.invalid ? new Set() : new Set(policy.allowlist.set),
      latentAllowlist: latentPolicy.allowlist.invalid ? new Set() : new Set(latentPolicy.allowlist.set),
      caps,
      identity: canonicalJson({ connector: vb.binding.connector, username: vb.binding.username, smtp: vb.binding.smtpUsername,
        secret: vb.binding.secret, settings, app: appIdentity(app) }),
      writableShared: shared,
    });
  }
  const apps = new Map<string, string>();
  for (const [id, app] of Object.entries(model.oauthApps)) apps.set(id, appIdentity(app));
  const own = new Map<string, OwnPolicy>();
  own.set(GLOBAL_LEVEL, ownOf(model.global.policy));
  for (const a of model.accounts) own.set(a.id, ownOf(a.policy));
  const ic = v.view.icloud;
  const icloud: AccountSwitches = ic === null ? { ...DEFAULT_SWITCHES, ops: { ...DEFAULT_SWITCHES.ops } }
    : { enabled: ic.enabled === true, ops: { read: ic.ops.read === true, write: ic.ops.write === true, send: ic.ops.send === true },
      readOnly: ic.readOnly !== false, draftOnly: ic.draftOnly !== false };
  return {
    bindings, accounts: new Set(model.accounts.map((a) => a.id)),
    allowlist: new Set(cfg.allowlist), calendars: new Set(cfg.calendarWriteShared), apps,
    issues: new Set(model.issues.map((i) => canonicalJson(i))),
    own, icloud,
  };
}

function subset<T>(b: Iterable<T>, a: ReadonlySet<T>): boolean {
  for (const x of b) if (!a.has(x)) return false;
  return true;
}

/** Whether the policy level `b` (next) is no wider than `a` (cur) as configured. */
function ownNarrower(a: OwnPolicy, b: OwnPolicy): boolean {
  if (a.readOnly && !b.readOnly) return false;
  if (a.draftOnly && !b.draftOnly) return false;
  if (a.allowlist !== null && (b.allowlist === null || !subset(b.allowlist, a.allowlist))) return false;
  for (const k of new Set([...a.caps.keys(), ...b.caps.keys()])) {
    if ((b.caps.get(k) ?? Number.POSITIVE_INFINITY) > (a.caps.get(k) ?? Number.POSITIVE_INFINITY)) return false;
  }
  return true;
}

/** Whether the iCloud switches `b` (next) allow nothing that `a` (cur) does not, whatever the deployment allows. */
function switchesNarrower(a: Readonly<AccountSwitches>, b: Readonly<AccountSwitches>): boolean {
  if (b.enabled && !a.enabled) return false;
  for (const op of ['read', 'write', 'send'] as const) if (b.ops[op] && !a.ops[op]) return false;
  if (a.readOnly && !b.readOnly) return false;
  if (a.draftOnly && !b.draftOnly) return false;
  return true;
}

/** Whether `b` (next) is provably no wider than `a` (cur) on every judged dimension. */
export function modelNarrower(a: EffectiveModel, b: EffectiveModel): boolean {
  for (const [key, nb] of b.bindings) {
    const na = a.bindings.get(key);
    if (na === undefined) return false;
    for (const op of ['read', 'write', 'send'] as const) {
      if (nb.ops[op] && !na.ops[op]) return false;
      if (nb.configured[op] && !na.configured[op]) return false;
    }
    if (na.readOnly && !nb.readOnly) return false;
    if (na.draftOnly && !nb.draftOnly) return false;
    if (!subset(nb.allowlist, na.allowlist)) return false;
    if (!subset(nb.latentAllowlist, na.latentAllowlist)) return false;
    for (const k of new Set([...na.caps.keys(), ...nb.caps.keys()])) {
      const lb = nb.caps.get(k) ?? Number.POSITIVE_INFINITY;
      const la = na.caps.get(k) ?? Number.POSITIVE_INFINITY;
      if (lb > la) return false;
    }
    if (nb.identity !== na.identity) return false;
    if (!subset(nb.writableShared, new Set(na.writableShared))) return false;
  }
  if (!subset(b.accounts, a.accounts)) return false;
  if (!subset(b.allowlist, a.allowlist)) return false;
  if (!subset(b.calendars, a.calendars)) return false;
  for (const [id, identity] of b.apps) if (a.apps.get(id) !== identity) return false;
  if (!subset(b.issues, a.issues)) return false;
  for (const [id, ob] of b.own) {
    const oa = a.own.get(id);
    if (oa === undefined) return false;
    if (!ownNarrower(oa, ob)) return false;
  }
  if (!switchesNarrower(a.icloud, b.icloud)) return false;
  return true;
}

/**
 * The classifier (see the header): 'narrow' only when provably narrower on the effective model AND on the latent model
 * (every account and iCloud switched on, every deployment ceiling lifted); any doubt or failure is 'widen'.
 */
export function classifyChange(env: Env, base: Config, cur: ValidatedDoc, next: ValidatedDoc): 'narrow' | 'widen' {
  try {
    if (cur.doc === null || next.doc === null) return 'widen';
    if (!pathsAllowNarrow(flattenDoc(cur.doc), flattenDoc(next.doc))) return 'widen';
    const known = new Set(cur.problems.map((p) => canonicalJson(p)));
    if (next.problems.some((p) => !known.has(canonicalJson(p)))) return 'widen';
    const a = effectiveModel(env, base, cur);
    const b = effectiveModel(env, base, next);
    if (a === null || b === null) return 'widen';
    if (!modelNarrower(a, b)) return 'widen';
    const lifted = liftedConfig(base);
    const la = effectiveModel(env, lifted, latentDoc(cur, base), true);
    const lb = effectiveModel(env, lifted, latentDoc(next, base), true);
    if (la === null || lb === null) return 'widen';
    return modelNarrower(la, lb) ? 'narrow' : 'widen';
  } catch {
    return 'widen';
  }
}

// ---------------------------------------------------------------------------------------------
// planChange

/**
 * Plans `edit` on the snapshot `cur`. `cfg` is the deployment Config (an overlay is reduced to its deployment Config);
 * `prior` is the revision before an undo's target (undoPrior in store.ts), unused otherwise. Refuses (never throws):
 * PANEL_SETTINGS off or an unavailable store; an edit of a section this code cannot read; an edit whose result fails
 * validation in the sections it touched; a document over 1,048,576 bytes; a change that changes nothing.
 */
export async function planChange(cur: SettingsSnapshot, edit: SettingsEdit, env: Env, cfg: Config, prior?: SettingsRevision):
  Promise<PlannedChange | Refused> {
  try {
    if (cur === null || typeof cur !== 'object') return refuse('settings_unavailable');
    if (cur.source === 'off') return refuse('settings_off');
    if (cur.source !== 'store') return refuse('settings_unavailable');
    if (edit === null || typeof edit !== 'object') return refuse('edit_invalid');
    const base = baseConfigOf(cfg);
    let curDoc: PanelDoc | null = cur.doc;
    if (curDoc === null && cur.rev === 0) curDoc = emptyDoc();
    if (curDoc === null) {
      // The stored head is not a version-1 document: only an undo can replace it, and its classification is 'widen'.
      if (edit.kind !== 'undo') return refuse('settings_doc_invalid');
    }
    const curValid = validateDoc(curDoc ?? emptyDoc());
    const curForEdit = curDoc === null ? { ...curValid, doc: null } : curValid;
    const edited = await applyEdit(curValid, curDoc ?? emptyDoc(), cur.rev, edit, base, prior);
    if ('refused' in edited) return edited;
    const nextValid = validateDoc(edited.next);
    if (nextValid.doc === null) return refuse('settings_doc_invalid');
    const problems = nextValid.problems.filter((p) => (p.section !== undefined && edited.touched.has(p.section))
      || (p.code === 'account_app_unknown' && (edited.touched.has('apps') || edited.touched.has('accounts'))));
    if (problems.length > 0) return { refused: Object.freeze(problems) };

    const text = canonicalJson(edited.next);
    if (utf8Bytes(text) > MAX_DOC_BYTES) return refuse('settings_too_large');
    const curFlat = flattenDoc(curDoc ?? emptyDoc());
    const nextFlat = flattenDoc(edited.next);
    if (curDoc !== null && text === canonicalJson(curDoc) && edited.secretPuts.length === 0) return refuse('settings_no_change');

    const changedPaths = changedPathsOf(curFlat, nextFlat);
    for (const s of edited.secretPuts) {
      const app = s.name.split(':')[1] ?? '';
      if (!changedPaths.includes(`apps/${app}/secret`)) changedPaths.push(`apps/${app}/secret`);
    }
    changedPaths.sort();
    const direction = edited.secretPuts.length > 0 ? 'widen' : classifyChange(env, base, curForEdit, nextValid);
    const digests: Record<string, string> = {};
    for (const s of edited.secretPuts) digests[s.name] = await secretDigest(s.plain);
    const hash = await changeHash(cur.rev, edited.next, digests);
    return {
      base: cur.rev, next: edited.next, summary: plainText(edited.summary, MAX_SUMMARY, 'Change settings'), direction,
      changedPaths: Object.freeze(changedPaths), hash, secretPuts: Object.freeze(edited.secretPuts), undoOf: edited.undoOf, edit,
    };
  } catch {
    return refuse('edit_invalid');
  }
}

/** Whether `same` holds for two documents (canonical equality); exported for the panel's diff. */
export function sameDoc(a: PanelDoc | null, b: PanelDoc | null): boolean {
  return sameJson(a ?? emptyDoc(), b ?? emptyDoc());
}
