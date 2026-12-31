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
//
// THE TOOLS SECTION (S3). The edits tool.set, preset.put and preset.remove. The planner normalises (an override equal to
// the default becomes absent, an empty override entry is deleted, a section with nothing left is removed, `blocked` is
// sorted), keeps formerNames (a renamed tool's or preset's previous current name, unless it was the built-in default;
// the newest 4; a name chosen again is taken out of every list) and checks every bound of src/settings/tools-doc.ts, the
// name rules, the owner-text screen and presetProblem (src/gateway/tool-catalog.ts). Summaries name identifiers only,
// never a description. The classifier adds the tool model (toolsNarrower): restricting is only hiding, removing a preset
// and restoring a default; everything else in the section needs the passkey. Every edit except an undo is also held to
// the section byte budgets (SECTION_BUDGETS) when it makes a group grow.
// S3 fix pass: entries the read-time parse DROPPED (a preset that no longer fits, owner text the screen refuses, a name
// that is a member of Object.prototype) are carried over verbatim by every tools edit and their names stay reserved
// (A-3); preset.remove also removes a dropped preset (C-1); a tool.set of a built-in whose text was dropped replaces that
// text. The classifier also requires the stored tool content this code does not apply to be kept (droppedContentKept,
// A-1): an unreadable section may not change at all, and every entry `next` drops must be stored in `cur` verbatim.
//
// THE MAIL FILTER. The `mf.*` edits (src/settings/mail-filter-plan.ts applies them). The classifier adds mailFilterNarrower:
// a change that only hides more mail is narrow, one that could show mail that was hidden needs the passkey, judged on the
// stored documents for every account, switched-off and future ones included. Two different stored filters of which either
// cannot be read are never narrow.
// THE WEB TOOLS (S4). The `web.*` edits (src/settings/web-plan.ts applies them on the stored items; dropped entries stay as
// they are). A web tool may not take the name of any other tool (reservedToolNames), nor a built-in or preset that of a stored
// web tool, a dropped one included (webNamesOf). The classifier adds webNarrower: only switching off, removing and lowering a
// limit are narrow, and never a change after which a web tool is live that was not (also when only the tools section changed: a
// removed preset or a restored name can wake a web tool dropped for its name). A new key is 'widen' like every secret.
// ACCOUNTS AT OTHER PROVIDERS (S5a). The `provider.*` edits and `icloud.password` (src/settings/provider-plan.ts applies them on the
// stored items; dropped accounts stay as they are). An id belongs to one account: a provider account may not take one a sign-in
// account or the deployment has, nor a new sign-in account one a stored provider account has, a dropped one included. The
// classifier judges them twice: on the effective and latent model like every account (the overlay turns them into gateway
// accounts), and by providersNarrower on the stored section, which also catches an account that wakes because another one was
// removed. EVERY CHANGE WITH A SECRET (S2's client secret, S4's key, S5a's passwords) is refused in planChange with
// `sealing_key_missing` when LINKED_TOKEN_KEY is missing or too weak: nothing is saved, and the owner is told in words.
// THE BASICS SECTION (S5b). The `basics.*` edits (src/settings/basics-plan.ts applies them). The classifier judges them three times:
// basicsNarrower on the stored section (only a switch off and the time zone are narrow), and the effective and the latent model
// (both start from applyBasics; the latent document forgets the stored switches, so what lies behind a switched-off switch is
// still judged). basics.copy is 'widen' by rule. One mailbox stays one account: a new iCloud identity may not be a stored second
// Apple Account's, nor a new second Apple Account the identity in use (R13).
// A RESTORE (S5b). The edit `restore` holds a settings file (src/settings/transfer.ts reads it and builds the document; it must not
// import this module). It is ONE planned change like any other: one hash, one revision, undoable, and 'widen' by rule whatever it
// changes (R6). Whatever a single edit refuses, a restore refuses, the whole file or nothing (R4): see applyRestore for the order.
// The passkey classifier's verdict per section is partVerdicts (for the check page; it never decides whether the passkey is asked).
// The only gateway modules this file imports are src/gateway/accounts.ts (visibleBindings) and
// src/gateway/tool-catalog.ts (catalogTool and presetProblem, called at plan time, never at load).
import { normalizeAddress } from '../core/address';
import { applyBasics, baseConfigOf, FAMILIES, fileBasicsOf, withSettings, type Config, type Family } from '../core/config';
import type { Env } from '../core/env';
import { policyForBinding } from '../core/policy';
import type { SettingsRevision } from '../core/state';
import { getGatewayConfigFor } from '../config/load';
import { isPanelOAuthApp, type GatewayConfig, type GatewayOAuthApp, type GatewayPolicy } from '../config/schema';
import { visibleBindings } from '../gateway/accounts';
import { catalogTool, presetProblem } from '../gateway/tool-catalog';
import { BASICS_MIN_READER, type BasicsSwitch } from './basics-doc';
import { applyBasicsEdit, basicsNarrower, flattenBasicsItems, isBasicsEdit, type BasicsEdit } from './basics-plan';
import {
  ALL_SECTION_NAMES, AccountSwitchesZ, AppIdZ, DEFAULT_SWITCHES, ICLOUD_ACCOUNT, MAX_ACCOUNTS, MAX_APPS, MAX_DOC_BYTES, MAX_SUMMARY,
  PANEL_SECRET_RE, PanelAccountZ, PanelPolicyZ, SECTION_BUDGETS, SECTION_MIN_READER,
  canonicalJson, changeHash, emptyDoc, isMicrosoftAuthority, isPlainLabel, plainText, secretDigest, secretRefOf, utf8Bytes,
  type AccountId, type AccountSwitches, type AppId, type PanelAccount, type PanelApp, type PanelDoc, type PanelPolicy,
  type SectionName, type SettingsProblem, type SettingsProblemCode, type SettingsSnapshot,
} from './doc';
import { MAIL_FILTER_MIN_READER } from './mail-filter-doc';
import { applyMailFilterEdit, flattenMailFilterItems, isMailFilterEdit, mailFilterNarrower, type MailFilterEdit } from './mail-filter-plan';
import {
  BUILTIN_TOOL_NAMES, MAX_FORMER_NAMES, MAX_PRESETS, TOOLS_MIN_READER, isBuiltinToolName, isCategoryToolName, isToolName,
  presetShapeProblem, reservedToolNames, toolDescriptionProblem,
  type BuiltinOverride, type BuiltinToolName, type CategoryToolName, type JsonValue, type PresetDef, type ToolsItems, type ToolsView,
} from './tools-doc';
import { PROVIDERS_MIN_READER, isOwnIcloud, isProviderId, providerItemsShape, providerProblem, storedProviderIds, type ProviderAccount,
  type ProviderAccountDef } from './provider-doc';
import { applyProviderEdit, flattenProviderItems, isProviderEdit, providersNarrower, type ProviderEdit } from './provider-plan';
import { parseSettingsFile, restoreProblems, restoredDoc } from './transfer';
import { droppedTools, isPlainObject, storedSignInIds, validateDoc, type ValidatedDoc } from './validate';
import { WEB_MIN_READER, storedWebNames } from './web-doc';
import { applyWebEdit, flattenWebItems, isWebEdit, webNarrower, type WebEdit } from './web-plan';

export type SettingsEdit =
  | { kind: 'app.put'; id: AppId; app: Omit<PanelApp, 'secretRef'>; secret?: string }       // secret write-only
  | { kind: 'app.remove'; id: AppId }
  | { kind: 'account.add'; account: PanelAccount }                                            // defaults: everything on
  | { kind: 'account.update'; id: AccountId; patch: Partial<Omit<PanelAccount, 'id'>> }
  | { kind: 'account.remove'; id: AccountId }
  | { kind: 'icloud.set'; switches: AccountSwitches }
  | { kind: 'policy.set'; patch: Partial<PanelPolicy> }
  | { kind: 'undo'; rev: number }                                                             // apply the doc as it was before rev
  // S3, the tools section. tool.set: a member left out is unchanged, null restores the default, `hidden: false` shows the
  // tool again. preset.put: `previous` absent creates `name` (refused when the name is taken); `previous === name`
  // changes that preset; another `previous` renames it to `name` (and changes it).
  | { kind: 'tool.set'; base: BuiltinToolName; name?: string | null; description?: string | null; hidden?: boolean }  // null = restore default
  | { kind: 'preset.put'; name: string; previous?: string; preset: Omit<PresetDef, 'formerNames'> }               // previous = rename
  | { kind: 'preset.remove'; name: string }
  // The mail filter's edits (MailFilterEdit in ./mail-filter-plan, where each is described).
  | MailFilterEdit
  // S4: the web tools' edits (WebEdit in ./web-plan, where each is described). web.put's `key` is write-only.
  | WebEdit
  // S5a: the provider accounts' edits and iCloud's password (ProviderEdit in ./provider-plan). `password` is write-only.
  | ProviderEdit
  // S5b: the basics section's edits (BasicsEdit in ./basics-plan, where each is described).
  | BasicsEdit
  // S5b: every section the settings file `file` (its text, ./transfer) speaks for, replaced as ONE change: always the passkey, one
  // revision, undoable; the whole file or nothing. Never log or render `file`.
  | { kind: 'restore'; file: string };

export type { BasicsEdit } from './basics-plan';
export type { MailFilterEdit, MailFilterTarget } from './mail-filter-plan';
export type { ProviderEdit } from './provider-plan';
export type { WebEdit } from './web-plan';

export interface PlannedChange {
  base: number; next: PanelDoc; summary: string; direction: 'narrow' | 'widen';
  changedPaths: readonly string[]; hash: string; secretPuts: readonly { name: string; plain: string }[]; undoOf: number | null;
  /** The edit this plan was made from (applyChange re-plans it from fresh state). Holds an app.put's secret, a web.put's key or a
   *  password:
   *  never log or render it. */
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
  const minReader = name === 'tools' ? TOOLS_MIN_READER : name === 'mailFilter' ? MAIL_FILTER_MIN_READER
    : name === 'web' ? WEB_MIN_READER : name === 'providers' ? PROVIDERS_MIN_READER : name === 'basics' ? BASICS_MIN_READER
      : SECTION_MIN_READER[name];
  Object.defineProperty(doc.sections, name, {
    value: { minReader, items }, enumerable: true, writable: true, configurable: true,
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
// The tools section (S3): working copy, names, formerNames

/**
 * S3 fix pass (A-3, A-4, C-1): the stored entries the read-time parse DROPPED (droppedTools: presets by name, built-ins
 * whose stored text was dropped by their default name), as stored (deep copies of the raw JSON), so a tools edit carries
 * them over verbatim instead of erasing them; their names (carriedNames: a preset's name, a built-in's stored name, every
 * former name of either) no rename or new preset may take, because the whole stored section's names are checked on read
 * and taking one would make the section unreadable. Empty unless the stored tools section is readable.
 */
interface Carried { builtin: Record<string, unknown>; presets: Record<string, unknown> }

function storedToolsGroups(doc: PanelDoc | null): { builtin: Record<string, unknown>; presets: Record<string, unknown> } | null {
  if (doc === null || !isPlainObject(doc.sections) || !Object.hasOwn(doc.sections, 'tools')) return null;
  const sec = doc.sections.tools as unknown;
  if (!isPlainObject(sec)) return null;
  const items: unknown = sec.items;
  if (!isPlainObject(items)) return null;
  const builtin: unknown = items.builtin;
  const presets: unknown = items.presets;
  return isPlainObject(builtin) && isPlainObject(presets) ? { builtin, presets } : null;
}

function carriedOf(cur: ValidatedDoc): Carried {
  const out: Carried = { builtin: Object.create(null) as Record<string, unknown>, presets: Object.create(null) as Record<string, unknown> };
  if (sectionState(cur, 'tools') !== 'readable') return out;
  const raw = storedToolsGroups(cur.doc);
  if (raw === null) return out;
  const d = droppedTools(cur);
  for (const b of d.builtins) if (Object.hasOwn(raw.builtin, b)) out.builtin[b] = JSON.parse(canonicalJson(raw.builtin[b])) as unknown;
  for (const n of d.presets) if (Object.hasOwn(raw.presets, n)) out.presets[n] = JSON.parse(canonicalJson(raw.presets[n])) as unknown;
  return out;
}

/** The names the carried entries hold (see Carried). */
function carriedNames(c: Carried): Set<string> {
  const out = new Set<string>();
  const formers = (e: unknown): void => {
    if (isPlainObject(e) && Array.isArray(e.formerNames)) for (const x of Array.from(e.formerNames as unknown[])) if (typeof x === 'string') out.add(x);
  };
  for (const b of Object.keys(c.builtin)) {
    const e = c.builtin[b];
    if (isPlainObject(e) && typeof e.name === 'string') out.add(e.name);
    formers(e);
  }
  for (const n of Object.keys(c.presets)) { out.add(n); formers(c.presets[n]); }
  return out;
}

/** S4: the names the stored web tools hold (dropped entries and an unreadable section read leniently): no built-in or preset
 *  may take one, because the web tool would then be dropped. */
function webNamesOf(cur: ValidatedDoc): Set<string> {
  const sec: unknown = cur.doc?.sections.web;
  return storedWebNames(isPlainObject(sec) ? sec.items : null);
}

/** A mutable copy of the readable tools view (null-prototype maps), or an empty one when the section is missing. A stored
 *  entry the validator dropped is not in the view: putTools carries it over (Carried), never erases it. */
function toolsWorkingCopy(view: ToolsView | null): ToolsItems {
  const builtin = Object.create(null) as ToolsItems['builtin'];
  const presets = Object.create(null) as ToolsItems['presets'];
  if (view !== null) {
    for (const b of Object.keys(view.builtin)) {
      const o = view.builtin[b as BuiltinToolName]!;
      builtin[b as BuiltinToolName] = { ...o, ...(o.formerNames !== undefined ? { formerNames: [...o.formerNames] } : {}) };
    }
    for (const n of Object.keys(view.presets)) {
      const p = view.presets[n]!;
      presets[n] = {
        base: p.base, description: p.description, fixed: JSON.parse(canonicalJson(p.fixed)) as Record<string, JsonValue>,
        blocked: [...p.blocked], ...(p.formerNames !== undefined ? { formerNames: [...p.formerNames] } : {}),
      };
    }
  }
  return { builtin, presets };
}

/** Every current name: each built-in's (its override's name, else its default), except `exceptBuiltin`'s, and each preset's
 *  name, except `exceptPreset`. */
function currentNames(items: ToolsItems, exceptBuiltin?: BuiltinToolName, exceptPreset?: string): Set<string> {
  const out = new Set<string>();
  for (const b of BUILTIN_TOOL_NAMES) {
    if (b === exceptBuiltin) continue;
    out.add((Object.hasOwn(items.builtin, b) ? items.builtin[b]?.name : undefined) ?? b);
  }
  for (const n of Object.keys(items.presets)) if (n !== exceptPreset) out.add(n);
  return out;
}

/** `name` taken out of every formerNames list (a name the owner chooses again is current, never former). */
function takeName(items: ToolsItems, name: string): void {
  const strip = (e: { formerNames?: string[] }): void => {
    if (e.formerNames === undefined) return;
    const l = e.formerNames.filter((x) => x !== name);
    if (l.length === 0) delete e.formerNames;
    else e.formerNames = l;
  };
  for (const b of Object.keys(items.builtin)) strip(items.builtin[b as BuiltinToolName]!);
  for (const n of Object.keys(items.presets)) strip(items.presets[n]!);
}

/** `list` with `old` added as the newest former name (the newest MAX_FORMER_NAMES kept). */
function retire(list: readonly string[] | undefined, old: string): string[] {
  return [...(list ?? []).filter((x) => x !== old), old].slice(-MAX_FORMER_NAMES);
}

/** Writes `items` as the tools section of `doc`, with the carried (dropped) entries put back verbatim (A-3: a built-in's
 *  carried entry replaces its view entry, which holds only the same hidden flag); a section with no override and no preset
 *  is removed (the identity). */
function putTools(doc: PanelDoc, items: ToolsItems, carried: Carried): void {
  for (const b of Object.keys(items.builtin)) {
    const o = items.builtin[b as BuiltinToolName]!;
    if (o.formerNames !== undefined && o.formerNames.length === 0) delete o.formerNames;
    if (Object.keys(o).length === 0) delete items.builtin[b as BuiltinToolName];
  }
  const builtin: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const b of Object.keys(items.builtin)) builtin[b] = items.builtin[b as BuiltinToolName];
  for (const b of Object.keys(carried.builtin)) builtin[b] = carried.builtin[b];
  const presets: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const n of Object.keys(items.presets)) presets[n] = items.presets[n];
  for (const n of Object.keys(carried.presets)) presets[n] = carried.presets[n];
  if (Object.keys(builtin).length === 0 && Object.keys(presets).length === 0) {
    delete (doc.sections as Record<string, unknown>).tools;
    return;
  }
  // Plain JSON objects in the document (JSON.parse makes every key, `constructor` included, an own data property).
  setSection(doc, 'tools', JSON.parse(canonicalJson({ builtin, presets })) as ToolsItems);
}

/** The default description of a built-in tool (the catalogue's), or undefined when the code has none. */
function defaultDescription(base: BuiltinToolName): string | undefined {
  try {
    return catalogTool(base)?.description;
  } catch {
    return undefined;
  }
}

/** A preset's judged content (formerNames left out; blocked as a sorted list). */
function presetCore(p: Readonly<PresetDef>): unknown {
  return { base: p.base, description: p.description, fixed: p.fixed, blocked: [...p.blocked].sort() };
}

function toolSet(cur: ValidatedDoc, next: PanelDoc, edit: Extract<SettingsEdit, { kind: 'tool.set' }>, carried: Carried): { summary: string } | Refused {
  const e = edit as unknown as Record<string, unknown>;
  if (!isBuiltinToolName(e.base)) return refuse('tool_invalid', { section: 'tools' });
  const b = e.base as BuiltinToolName;
  const f = { section: 'tools' as const, tool: b };
  for (const k of Object.keys(e)) if (!['kind', 'base', 'name', 'description', 'hidden'].includes(k)) return refuse('tool_invalid', { ...f, field: k });
  const given = (k: string): boolean => Object.hasOwn(e, k) && e[k] !== undefined;
  if (!given('name') && !given('description') && !given('hidden')) return refuse('tool_invalid', f);
  const items = toolsWorkingCopy(cur.view.tools);
  const o: BuiltinOverride = Object.hasOwn(items.builtin, b) ? items.builtin[b]! : {};
  const parts: string[] = [];
  // A-4: a built-in whose stored text was dropped on read is edited from what the panel shows (its default text and its
  // hidden flag): the edit replaces the stored text, so the carried entry goes (and its names are free again).
  if (Object.hasOwn(carried.builtin, b)) {
    delete carried.builtin[b];
    parts.push('refused stored text removed');
  }
  const reserved = carriedNames(carried);
  if (given('name')) {
    const wanted = e.name === null ? b : e.name;
    if (!isToolName(wanted)) return refuse('tool_invalid', { ...f, field: 'name' });
    if (wanted !== b && isBuiltinToolName(wanted)) return refuse('tool_name_taken', { ...f, field: 'name' });
    const old = o.name ?? b;
    if (wanted !== old) {
      // S4: restoring the default name is always possible (no web tool in use has a default name).
      if (currentNames(items, b).has(wanted) || reserved.has(wanted) || (wanted !== b && webNamesOf(cur).has(wanted))) {
        return refuse('tool_name_taken', { ...f, field: 'name' });
      }
      if (old !== b) o.formerNames = retire(o.formerNames, old);
      items.builtin[b] = o;
      takeName(items, wanted);
      if (wanted === b) delete o.name;
      else o.name = wanted;
      parts.push(wanted === b ? 'name restored' : `renamed to ${wanted}`);
    }
  }
  if (given('description')) {
    const d = e.description;
    if (d === null || (typeof d === 'string' && d === defaultDescription(b))) {
      if (o.description !== undefined) { delete o.description; parts.push('description restored'); }
    } else {
      const why = toolDescriptionProblem(d);
      if (why !== null) return refuse('tool_text_refused', { ...f, field: 'description', reason: why });
      if (d !== o.description) { o.description = d as string; parts.push('description changed'); }
    }
  }
  if (given('hidden')) {
    if (typeof e.hidden !== 'boolean') return refuse('tool_invalid', { ...f, field: 'hidden' });
    if (e.hidden && o.hidden !== true) { o.hidden = true; parts.push('hidden'); }
    else if (!e.hidden && o.hidden === true) { delete o.hidden; parts.push('shown'); }
  }
  items.builtin[b] = o;
  putTools(next, items, carried);
  return { summary: `Tool ${b} ${parts.length > 0 ? parts.join(', ') : 'unchanged'}` };
}

function presetPut(cur: ValidatedDoc, next: PanelDoc, edit: Extract<SettingsEdit, { kind: 'preset.put' }>, carried: Carried): { summary: string } | Refused {
  const e = edit as unknown as Record<string, unknown>;
  for (const k of Object.keys(e)) if (!['kind', 'name', 'previous', 'preset'].includes(k)) return refuse('preset_invalid', { section: 'tools', field: k });
  const name = e.name;
  if (!isToolName(name)) return refuse('preset_invalid', { section: 'tools', field: 'name' });
  const f = { section: 'tools' as const, preset: name };
  if (isBuiltinToolName(name)) return refuse('tool_name_taken', { ...f, field: 'name' });
  const items = toolsWorkingCopy(cur.view.tools);
  const prev = e.previous;
  let old: PresetDef | undefined;
  if (prev === undefined) {
    if (Object.hasOwn(items.presets, name)) return refuse('tool_name_taken', { ...f, field: 'name' });
  } else {
    // A dropped preset is not edited (it is not in the view): remove it (preset.remove), then create one.
    if (typeof prev !== 'string' || !Object.hasOwn(items.presets, prev)) return refuse('preset_unknown', { section: 'tools' });
    old = items.presets[prev];
  }
  // A-3: a dropped entry's names stay reserved (carriedNames).
  if (name !== prev && (currentNames(items, undefined, typeof prev === 'string' ? prev : undefined).has(name) || carriedNames(carried).has(name)
    || webNamesOf(cur).has(name))) {
    return refuse('tool_name_taken', { ...f, field: 'name' });
  }
  // Dropped presets are still stored, so they count towards MAX_PRESETS.
  if (old === undefined && Object.keys(items.presets).length + Object.keys(carried.presets).length >= MAX_PRESETS) return refuse('too_many', { section: 'tools' });
  const p = e.preset;
  if (!isPlainObject(p)) return refuse('preset_invalid', f);
  for (const k of Object.keys(p)) if (!['base', 'description', 'fixed', 'blocked'].includes(k)) return refuse('preset_invalid', { ...f, field: k });
  if (!isCategoryToolName(p.base)) return refuse('preset_invalid', { ...f, field: 'base' });
  const why = toolDescriptionProblem(p.description);
  if (why !== null) return refuse('tool_text_refused', { ...f, field: 'description', reason: why });
  const fixedRaw = p.fixed === undefined ? {} : p.fixed;
  const blockedRaw = p.blocked === undefined ? [] : p.blocked;
  const shape = presetShapeProblem(fixedRaw, blockedRaw);
  if (shape !== null) return refuse('preset_invalid', { ...f, ...(shape.field !== '' ? { field: shape.field } : {}), reason: 'shape' });
  const semantic = presetProblem(p.base, fixedRaw, blockedRaw);
  if (semantic !== null) return refuse('preset_invalid', { ...f, ...(semantic.field !== '' ? { field: semantic.field } : {}), reason: semantic.reason });
  const def: PresetDef = {
    base: p.base as CategoryToolName, description: p.description as string,
    fixed: JSON.parse(canonicalJson(fixedRaw)) as Record<string, JsonValue>,
    blocked: [...(blockedRaw as string[])].sort(),
  };
  let former = old?.formerNames;
  if (typeof prev === 'string' && prev !== name) {
    former = retire(former, prev);
    delete items.presets[prev];
  }
  if (former !== undefined && former.length > 0) def.formerNames = [...former];
  items.presets[name] = def;
  takeName(items, name);
  putTools(next, items, carried);
  if (old === undefined) return { summary: `Preset ${name} added (based on ${def.base})` };
  const changed = canonicalJson(presetCore(old)) !== canonicalJson(presetCore(def));
  if (typeof prev === 'string' && prev !== name) return { summary: `Preset ${prev} renamed to ${name}${changed ? ', changed' : ''}` };
  return { summary: `Preset ${name} ${changed ? 'changed' : 'unchanged'}` };
}

/**
 * preset.remove: a preset of the view, or (C-1) a DROPPED preset, one still stored but left out of the view (named by
 * `preset_dropped`; its name need not be a valid tool name, e.g. `constructor`). Either is removed from storage. The
 * classifier judges it like any change: a removal that only takes presets out of the stored section is narrow
 * (droppedContentKept, toolsNarrower).
 */
function presetRemove(cur: ValidatedDoc, next: PanelDoc, edit: Extract<SettingsEdit, { kind: 'preset.remove' }>, carried: Carried): { summary: string } | Refused {
  const name = (edit as unknown as Record<string, unknown>).name;
  const items = toolsWorkingCopy(cur.view.tools);
  if (typeof name !== 'string') return refuse('preset_unknown', { section: 'tools' });
  if (Object.hasOwn(items.presets, name)) {
    delete items.presets[name];
    putTools(next, items, carried);
    return { summary: `Preset ${name} removed` };
  }
  if (!Object.hasOwn(carried.presets, name)) return refuse('preset_unknown', { section: 'tools' });
  delete carried.presets[name];
  putTools(next, items, carried);
  return { summary: `Preset ${name} removed (it was not shown to Claude)` };
}

// ---------------------------------------------------------------------------------------------
// The edits

interface Edited { next: PanelDoc; touched: Set<SectionName>; summary: string; secretPuts: { name: string; plain: string }[]; undoOf: number | null }

async function applyEdit(env: Env, cur: ValidatedDoc, curDoc: PanelDoc, curRev: number, edit: SettingsEdit, base: Config,
  prior: SettingsRevision | undefined): Promise<Edited | Refused> {
  const next = cloneDoc(curDoc);
  const touched = new Set<SectionName>();
  const need = (name: SectionName): Refused | null =>
    (sectionState(cur, name) === 'unreadable' ? refuse('settings_section_unreadable', { section: name }) : null);
  const apps = (): Record<string, PanelApp> => ({ ...(cur.view.apps ?? {}) });
  const accounts = (): PanelAccount[] => (cur.view.accounts ?? []).map((a) => ({ ...a }));

  if (isMailFilterEdit(edit)) {
    // An unreadable filter is never overwritten, nor removed, by an edit (undo is the way out).
    const blocked = need('mailFilter');
    if (blocked !== null) return blocked;
    const filter = cur.view.mailFilter;
    const r = await applyMailFilterEdit(filter !== null && filter.state === 'ready' ? filter : null, edit);
    if ('refused' in r) return { refused: Object.freeze([r.refused]) };
    // Plain JSON objects in the document (an account id may be `constructor`; JSON.parse makes every key an own property).
    if (r.items === null) delete (next.sections as Record<string, unknown>).mailFilter;
    else setSection(next, 'mailFilter', JSON.parse(canonicalJson(r.items)));
    touched.add('mailFilter');
    return { next, touched, summary: r.summary, secretPuts: [], undoOf: null };
  }

  if (isWebEdit(edit)) {
    // An unreadable section is never overwritten by an edit (undo is the way out). The stored tools section gives the names
    // that are taken, readable or not.
    const blocked = need('web');
    if (blocked !== null) return blocked;
    const sec: unknown = curDoc.sections.tools;
    const r = await applyWebEdit(cur, edit, base.hostname, reservedToolNames(isPlainObject(sec) ? sec.items : null));
    if ('refused' in r) return { refused: Object.freeze([r.refused]) };
    if (r.items === null) delete (next.sections as Record<string, unknown>).web;
    else setSection(next, 'web', r.items);
    touched.add('web');
    return { next, touched, summary: r.summary, secretPuts: r.secretPuts, undoOf: null };
  }

  if (isBasicsEdit(edit)) {
    // An unreadable section is never overwritten by an edit (undo is the way out). A new iCloud identity is compared with the
    // stored further Apple Accounts, so they must be readable then.
    const blocked = need('basics') ?? (edit.kind === 'basics.icloud' || edit.kind === 'basics.copy' ? need('providers') : null);
    if (blocked !== null) return blocked;
    const r = applyBasicsEdit(cur, edit, { file: fileBasicsOf(base), fileUsers: icloudUsersOf(base), appleAccounts: storedAppleAccounts(curDoc) });
    if ('refused' in r) return { refused: Object.freeze([r.refused]) };
    if (r.items === null) delete (next.sections as Record<string, unknown>).basics;
    else setSection(next, 'basics', r.items);
    touched.add('basics');
    return { next, touched, summary: r.summary, secretPuts: [], undoOf: null };
  }

  if (isProviderEdit(edit)) {
    // An unreadable section is never overwritten by an edit (undo is the way out). A new account needs to know every id that is
    // taken, so the sign-in accounts must be readable then; a further Apple Account (S5b) the names iCloud signs in with.
    const apple = edit.kind === 'provider.put' && isPlainObject(edit.account) && edit.account.kind === 'icloud';
    const blocked = need('providers') ?? (edit.kind === 'provider.put' && edit.create ? need('accounts') : null) ?? (apple ? need('basics') : null);
    if (blocked !== null) return blocked;
    const takenIds = storedSignInIds(curDoc.sections.accounts);
    for (const a of getGatewayConfigFor(env, base).accounts) takenIds.add(a.id);
    const icloudUsers = icloudUsersOf(applyBasics(base, cur.view.basics));
    const r = await applyProviderEdit(cur, edit, { publicHostname: base.hostname, icloudUsers, takenIds });
    if ('refused' in r) return { refused: Object.freeze([r.refused]) };
    if (r.items === null) delete (next.sections as Record<string, unknown>).providers;
    else setSection(next, 'providers', r.items);
    touched.add('providers');
    return { next, touched, summary: r.summary, secretPuts: r.secretPuts, undoOf: null };
  }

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
      // S5a: nor the id of a stored provider account (a dropped one included), which would lose its place to this one.
      const otherSec: unknown = curDoc.sections.providers;
      const otherIds = otherSec === undefined ? new Set<string>() : storedProviderIds(isPlainObject(otherSec) ? otherSec.items : null);
      if (otherIds === null) return refuse('settings_section_unreadable', { section: 'providers' });
      if (otherIds.has(acct.id)) return refuse('account_duplicate', { account: acct.id });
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
    case 'tool.set':
    case 'preset.put':
    case 'preset.remove': {
      // An unreadable tools section is never overwritten (undo is the way out).
      const blocked = need('tools');
      if (blocked !== null) return blocked;
      // A-3: the entries the read-time parse dropped are carried over verbatim (removable with preset.remove).
      const carried = carriedOf(cur);
      const r = edit.kind === 'tool.set' ? toolSet(cur, next, edit, carried)
        : edit.kind === 'preset.put' ? presetPut(cur, next, edit, carried) : presetRemove(cur, next, edit, carried);
      if ('refused' in r) return r;
      touched.add('tools');
      return { next, touched, summary: r.summary, secretPuts: [], undoOf: null };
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
    case 'restore':
      return applyRestore(env, cur, curDoc, edit.file, base);
    default:
      return refuse('edit_invalid');
  }
}

/** The address and sign-in names iCloud uses under `cfg` (the deployment Config, or applyBasics of it for those in force). */
function icloudUsersOf(cfg: Config): string[] {
  return [cfg.mail?.address, cfg.mail?.imapUser, cfg.mail?.smtpUser, cfg.dav?.user].filter((u): u is string => typeof u === 'string' && u !== '');
}

/** The stored further Apple Accounts (kind 'icloud') that are good in themselves, one the read-time parse dropped for another
 *  reason (its id, a second account at the mailbox) included. */
function storedAppleAccounts(doc: PanelDoc): ProviderAccount[] {
  const sec: unknown = doc.sections.providers;
  const raw = isPlainObject(sec) ? providerItemsShape(sec.items) : null;
  const out: ProviderAccount[] = [];
  for (const [id, e] of Object.entries(raw?.accounts ?? {})) {
    if (isProviderId(id) && isPlainObject(e) && e.kind === 'icloud' && providerProblem(e, '') === null) out.push({ id, ...(e as unknown as ProviderAccountDef) });
  }
  return out;
}

/** The most reasons a refused restore names. */
const MAX_RESTORE_REASONS = 20;
/** A section that is judged together with others: while it is kept and cannot be read, none of those may change (as a single edit
 *  of them is refused then). */
const READ_WITH: readonly (readonly [SectionName, readonly SectionName[]])[] = [
  ['apps', ['accounts']], ['accounts', ['apps', 'providers']], ['providers', ['accounts', 'basics']], ['basics', ['providers']],
];

/** `summary` of a restore: when the file was made and at which change there, both read from the file (codes and numbers only). */
function restoreSummary(exportedAt: string, revision: number): string {
  const at = Date.parse(exportedAt);
  const when = Number.isFinite(at) ? `made ${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC` : 'of an unknown time';
  return `Restore settings from a file ${when}, change #${Number.isInteger(revision) ? String(revision) : '?'} there`;
}

/**
 * S5b: the document after restoring the settings file `text` (R4, R6, R8), or every reason why not, in this order; the first step
 * with a reason ends it, so nothing of a refused file is ever half applied:
 *  1. the file itself: size, UTF-8, JSON, format, version, members (parseSettingsFile);
 *  2. the document (restoredDoc): every section the file covers replaced or removed, the others as stored, every secret's
 *     reference computed here, never taken from the file (R5);
 *  3. every problem of a covered section and the rules single edits have beyond validation (restoreProblems), and every problem
 *     of a kept section that it did not have before (a web tool that loses its name to a restored preset, ...). A dropped entry in
 *     a covered section is a reason even when the stored document has the very same one;
 *  4. a kept section this code cannot read, when one that is judged together with it changes (READ_WITH);
 *  5. iCloud's identity, as it will be, against every further Apple Account, as they will be (R13), wherever each comes from;
 *  6. the byte budget of every group the file covers a section of, absolutely (a single edit only when it grows one);
 *  7. the effective and the latent model of the result can be built.
 * planChange then checks the document's size and that anything changes, like for every edit.
 */
async function applyRestore(env: Env, cur: ValidatedDoc, curDoc: PanelDoc, text: string, base: Config): Promise<Edited | Refused> {
  if (typeof text !== 'string') return refuse('restore_invalid', { field: '', reason: 'shape' });
  const refuseAll = (problems: readonly SettingsProblem[]): Refused => {
    const seen = new Map<string, SettingsProblem>();
    for (const p of problems) seen.set(canonicalJson(p), p);
    return { refused: Object.freeze([...seen.values()].slice(0, MAX_RESTORE_REASONS)) };
  };
  const parsed = parseSettingsFile(text);
  if ('refused' in parsed) return refuseAll(parsed.refused.length > 0 ? parsed.refused : [{ code: 'restore_invalid', field: '', reason: 'shape' }]);
  const file = parsed.file;
  const touched = new Set<SectionName>(file.covers);
  const next = cloneDoc(await restoredDoc(file, curDoc));
  const nextValid = validateDoc(next);
  if (nextValid.doc === null) return refuse('settings_doc_invalid');

  const icloudUsers = icloudUsersOf(applyBasics(base, nextValid.view.basics));
  const deploymentIds = new Set(getGatewayConfigFor(env, base).accounts.map((a) => a.id));
  const problems = [
    ...restoreProblems(file, cur, nextValid, { publicHostname: base.hostname, icloudUsers, deploymentIds }),
    ...restoreNewProblems(cur, nextValid, touched),
  ];
  if (problems.length > 0) return refuseAll(problems);

  const changed = (s: SectionName): boolean => canonicalJson(curDoc.sections[s] ?? null) !== canonicalJson(next.sections[s] ?? null);
  for (const [kept, others] of READ_WITH) {
    if (!touched.has(kept) && sectionState(nextValid, kept) === 'unreadable' && others.some((s) => touched.has(s) && changed(s))) {
      return refuse('settings_section_unreadable', { section: kept });
    }
  }
  if (touched.has('basics') || touched.has('providers')) {
    const own = storedAppleAccounts(next).find((a) => isOwnIcloud(a, icloudUsers));
    if (own !== undefined) return refuse('provider_duplicate', { section: 'providers', account: own.id, field: 'user', reason: 'own_icloud' });
  }
  const over = restoreBudgetProblem(next, touched);
  if (over !== null) return refuseAll([over]);
  if (!modelsUsable(env, base, nextValid)) return refuse('restore_invalid', { field: '', reason: 'model_invalid' });
  return { next, touched, summary: restoreSummary(file.exportedAt, file.from.revision), secretPuts: [], undoOf: null };
}

/** The problems of a restored document `next` that are reasons to refuse it: every one of a covered section, and every one `cur`
 *  did not have (in a kept section, or the document as a whole). */
function restoreNewProblems(cur: ValidatedDoc, next: ValidatedDoc, covered: ReadonlySet<SectionName>): SettingsProblem[] {
  const known = new Set(cur.problems.map((p) => canonicalJson(p)));
  return next.problems.filter((p) => (p.section !== undefined && covered.has(p.section)) || !known.has(canonicalJson(p)));
}

/** The first group with a covered section that is over its budget, whatever it was before; it names the group's largest one. */
function restoreBudgetProblem(next: PanelDoc, covered: ReadonlySet<SectionName>): SettingsProblem | null {
  for (const g of SECTION_BUDGETS) {
    const here = g.sections.filter((s): s is SectionName => covered.has(s as SectionName) && Object.hasOwn(next.sections, s));
    if (here.length === 0 || groupBytes(next, g.sections) <= g.bytes) continue;
    const section = here.reduce((a, b) => (groupBytes(next, [b]) > groupBytes(next, [a]) ? b : a));
    return { code: 'section_budget', section };
  }
  return null;
}

/** Whether both models the classifier judges by can be built from `v`. */
function modelsUsable(env: Env, base: Config, v: ValidatedDoc): boolean {
  try {
    return effectiveModel(env, base, v) !== null && effectiveModel(env, liftedConfig(base), latentDoc(v, base), true) !== null;
  } catch {
    return false;
  }
}

function stripUndefined(o: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined) out[k] = v;
  return out;
}

// ---------------------------------------------------------------------------------------------
// Document paths

const KNOWN: ReadonlySet<string> = new Set(ALL_SECTION_NAMES);

/**
 * The document flattened to path → canonical value (accounts keyed by id; ops and daily caps one path per key). S3: the
 * tools section as `tools/builtin/<base>/<member>` and `tools/presets/<name>/<member>` (and `tools/minReader`). A readable
 * mail filter as flattenMailFilterItems (a rule by its index, never its value), an unreadable one as `mailFilter/items`. The
 * web section as `web/dailyCalls` and `web/tools/<id>/<member>` (flattenWebItems), or `web/items` when it cannot be read. The
 * providers section as flattenProviderItems, or `providers/items`. The basics section as flattenBasicsItems (what is not set has no
 * path), or `basics/items`.
 */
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
    } else if (name === 'tools' && isPlainObject(items) && isPlainObject(items.builtin) && isPlainObject(items.presets)
      && Object.keys(items).every((k) => k === 'builtin' || k === 'presets')) {
      for (const group of ['builtin', 'presets'] as const) {
        for (const [id, entry] of Object.entries(items[group] as Record<string, unknown>)) {
          if (isPlainObject(entry)) for (const [k, v] of Object.entries(entry)) put(`tools/${group}/${id}/${k}`, v);
          else put(`tools/${group}/${id}`, entry);
        }
      }
    } else if (name === 'mailFilter') {
      const paths = flattenMailFilterItems(items);
      if (paths === null) put('mailFilter/items', items);
      else for (const [p, v] of paths) put(p, v);
    } else if (name === 'web') {
      const paths = flattenWebItems(items);
      if (paths === null) put('web/items', items);
      else for (const [p, v] of paths) put(p, v);
    } else if (name === 'providers') {
      const paths = flattenProviderItems(items);
      if (paths === null) put('providers/items', items);
      else for (const [p, text] of paths) out.set(p, text);
    } else if (name === 'basics') {
      const paths = flattenBasicsItems(items);
      if (paths === null) put('basics/items', items);
      else for (const [p, text] of paths) out.set(p, text);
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
    // S3: every tools path other than minReader (above) is judged by the tool model (toolsNarrower).
    if (section === 'tools' && parts.length >= 2) continue;
    // Every mailFilter path by mailFilterNarrower, every web path by webNarrower, every providers path by providersNarrower and
    // every basics path by basicsNarrower (these two by the models too).
    if ((section === 'mailFilter' || section === 'web' || section === 'providers' || section === 'basics') && parts.length >= 2) continue;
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
 * Everything else (identities, hosts, the password's presence) is the deployment's own. S5b: `switchVars` says 'on' for every
 * switch, so applyBasics finds no switch held off by the config file. Pure; memoized per Config.
 */
export function liftedConfig(base: Config): Config {
  const hit = LIFTED.get(base);
  if (hit !== undefined) return hit;
  const flags = {} as Record<Family, boolean>;
  const effective = {} as Record<Family, boolean>;
  const mailOk = base.mail !== null && base.hasApplePassword;
  const davOk = base.dav !== null && base.hasApplePassword;
  for (const f of FAMILIES) {
    // The two REST mail families and the three of other providers have no deployment switch: withSettings derives them from the
    // panel's accounts.
    const rest = f === 'm365.mail.read' || f === 'gmail.mail.read' || f.startsWith('other.');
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
    switchVars: Object.freeze(Object.fromEntries(Object.keys(base.switchVars).map((k) => [k, 'on'])) as Record<BasicsSwitch, 'on'>),
    linkedTokenKeyStrong: true,
    panel: null,
  });
  LIFTED.set(base, out);
  return out;
}

/**
 * The latent document of `v` (see the header): every panel account and iCloud switched on, and a missing policy section
 * replaced by the deployment's lists as they apply now under `base` (no caps of its own). S5b: the switches of the basics section
 * are forgotten, those of an unreadable one included (liftedConfig has every switch on).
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
      tools: view.tools,
      mailFilter: view.mailFilter,
      web: view.web,
      providers: view.providers === null ? null
        : { ...view.providers, accounts: view.providers.accounts.map((a) => ({ ...a, enabled: true })) },
      basics: view.basics === null ? null : { ...view.basics, switches: {}, failClosed: false },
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
 * THE TOOL MODEL (S3). Whether the tools view `b` (next) lets the model do or read nothing that `a` (cur) does not,
 * compared at document level and ignoring availability: this is the LATENT tool model (every hidden flag and every
 * switch on), so it is also the effective one. A null view is the identity (nothing hidden, every default, no preset);
 * FAIL_CLOSED_TOOLS hides every built-in. True only if ALL of:
 *  1. hiding only grows: every built-in hidden in `a` is hidden in `b`;
 *  2. owner text only stays or is withdrawn, hidden or not: for EVERY built-in (hidden ones included), `b`'s current
 *     name is `a`'s current name or the default, and `b`'s description is `a`'s owner description or the default;
 *  3. presets only disappear: every preset of `b` is in `a` under the same name with a canonically equal
 *     {base, description, fixed, blocked} (so creating or changing a preset, even narrower, is not narrowing, nor is
 *     adding one to a hidden base);
 *  4. formerNames are ignored (they only ever produce an error answer).
 * So hiding a tool, removing a preset, restoring a default name or description (hidden or not), and hiding the base of an
 * existing preset are narrowing; un-hiding, any new or changed name or description (hidden or not) and any created or
 * changed preset are not.
 */
export function toolsNarrower(a: ToolsView | null, b: ToolsView | null): boolean {
  const overrideOf = (v: ToolsView | null, t: BuiltinToolName): Readonly<BuiltinOverride> | undefined =>
    (v !== null && Object.hasOwn(v.builtin, t) ? v.builtin[t] : undefined);
  for (const t of BUILTIN_TOOL_NAMES) {
    const oa = overrideOf(a, t);
    const ob = overrideOf(b, t);
    if (oa?.hidden === true && ob?.hidden !== true) return false;
    const nameA = oa?.name ?? t;
    const nameB = ob?.name ?? t;
    if (nameB !== nameA && nameB !== t) return false;
    if (ob?.description !== undefined && ob.description !== oa?.description) return false;
  }
  if (b !== null) {
    for (const n of Object.keys(b.presets)) {
      const pa = a !== null && Object.hasOwn(a.presets, n) ? a.presets[n] : undefined;
      if (pa === undefined) return false;
      if (canonicalJson(presetCore(pa)) !== canonicalJson(presetCore(b.presets[n]!))) return false;
    }
  }
  return true;
}

/** The raw stored entry `group`/`key` of the tools section of `doc` as canonical JSON, or undefined when there is none. */
function storedToolsEntry(doc: PanelDoc, group: 'builtin' | 'presets', key: string): string | undefined {
  const g = storedToolsGroups(doc);
  if (g === null) return undefined;
  const m = group === 'builtin' ? g.builtin : g.presets;
  return Object.hasOwn(m, key) ? canonicalJson(m[key]) : undefined;
}

/**
 * THE STORED (LATENT) TOOL CONTENT (S3 fix pass, A-1, A-4, C-1). The tool model (toolsNarrower) compares what THIS code
 * applies, and two documents can apply the same while storing different content this code does not read: an unreadable
 * section (FAIL_CLOSED_TOOLS whatever it holds), a dropped preset, a built-in's dropped text. Another code version (a
 * later step rolled forward, or this step after a screen tightening rolled back) may read that content, so a change may
 * only be narrow if it brings in no such content. The rule, exactly: when the canonical JSON of the stored tools section
 * (a missing section counts as its own value) is the same on both sides, it holds; otherwise
 *  1. if either side's tools section is present but unreadable (the view's failClosed flag) it fails: widen;
 *  2. it fails (widen) unless EVERY entry `next` drops on read (droppedTools: each `preset_dropped` preset, each
 *     `tool_text_dropped` built-in) is stored in `cur`, at the same place (presets/<name>, builtin/<base>), with
 *     canonically equal raw JSON.
 * So the content of a dropped entry can never be changed, added or swapped without the passkey (two dropped copies of one
 * preset, or two different unreadable sections, look the same to this code: rule 2 and rule 1), while a change that keeps
 * every dropped entry verbatim (hiding a tool while a dropped preset is stored) or only takes dropped entries away
 * (removing a dropped preset, C-1: the stored section then loses entries and gains nothing, which is a strict subset) is
 * judged by the rest of the classifier as before: every LIVE entry still goes through toolsNarrower.
 */
export function droppedContentKept(cur: ValidatedDoc, next: ValidatedDoc): boolean {
  if (cur.doc === null || next.doc === null) return false;
  const stored = (d: PanelDoc): string | null => (Object.hasOwn(d.sections, 'tools') ? canonicalJson(d.sections.tools) : null);
  if (stored(cur.doc) === stored(next.doc)) return true;
  if (cur.view.tools?.failClosed === true || next.view.tools?.failClosed === true) return false;
  const d = droppedTools(next);
  for (const n of d.presets) {
    const b = storedToolsEntry(next.doc, 'presets', n);
    if (b === undefined || b !== storedToolsEntry(cur.doc, 'presets', n)) return false;
  }
  for (const t of d.builtins) {
    const b = storedToolsEntry(next.doc, 'builtin', t);
    if (b === undefined || b !== storedToolsEntry(cur.doc, 'builtin', t)) return false;
  }
  return true;
}

/**
 * The classifier (see the header): 'narrow' only when provably narrower on the effective model AND on the latent model
 * (every account and iCloud switched on, every deployment ceiling lifted), and (S3) on the tool model (toolsNarrower,
 * which is latent by construction; nothing in Config reads the tools section, so a tools edit leaves the other models
 * unchanged) and on the stored tool content (droppedContentKept), on the mail filter (mailFilterNarrower) and on the web tools
 * (webNarrower), both latent by construction too, on the stored provider accounts (providersNarrower) and on the stored basics
 * section (basicsNarrower); any doubt or failure is 'widen'.
 */
export function classifyChange(env: Env, base: Config, cur: ValidatedDoc, next: ValidatedDoc): 'narrow' | 'widen' {
  try {
    if (cur.doc === null || next.doc === null) return 'widen';
    if (!pathsAllowNarrow(flattenDoc(cur.doc), flattenDoc(next.doc))) return 'widen';
    const known = new Set(cur.problems.map((p) => canonicalJson(p)));
    if (next.problems.some((p) => !known.has(canonicalJson(p)))) return 'widen';
    if (!droppedContentKept(cur, next)) return 'widen';
    if (!toolsNarrower(cur.view.tools, next.view.tools)) return 'widen';
    if (!mailFilterNarrower(cur, next)) return 'widen';
    if (!webNarrower(cur, next)) return 'widen';
    if (!providersNarrower(cur, next)) return 'widen';
    if (!basicsNarrower(cur, next)) return 'widen';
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

/**
 * S5b (R7): for each section `cur` or `next` holds, the passkey classifier's own verdict on `cur` with ONLY that section taken from
 * `next`: 'same' (equal as stored, both missing included), else classifyChange's answer. For the check page of a restore, which
 * marks each part by it. A part that only holds together with another one (a new account and its app) is 'widen'. `cfg`: the
 * deployment Config or an overlay of it. Never throws.
 */
export function partVerdicts(env: Env, cfg: Config, cur: ValidatedDoc, next: ValidatedDoc): Readonly<Partial<Record<SectionName, 'same' | 'narrow' | 'widen'>>> {
  const base = baseConfigOf(cfg);
  const out: Partial<Record<SectionName, 'same' | 'narrow' | 'widen'>> = {};
  if ((cur.doc === null && cur.problems.length > 0) || next.doc === null) {
    // A stored document that cannot be read may hold any section: replacing it, or leaving one out, may loosen each.
    for (const name of ALL_SECTION_NAMES) out[name] = 'widen';
    return Object.freeze(out);
  }
  // Nothing stored yet is the empty document.
  const before = cur.doc === null ? validateDoc(emptyDoc()) : cur;
  const from = cur.doc ?? emptyDoc();
  const to = next.doc;
  for (const name of ALL_SECTION_NAMES) {
    const a = Object.hasOwn(from.sections, name) ? canonicalJson(from.sections[name]) : null;
    const b = Object.hasOwn(to.sections, name) ? canonicalJson(to.sections[name]) : null;
    if (a === null && b === null) continue;
    if (a === b) { out[name] = 'same'; continue; }
    const only = cloneDoc(from);
    if (b === null) delete (only.sections as Record<string, unknown>)[name];
    else (only.sections as Record<string, unknown>)[name] = JSON.parse(b);
    out[name] = classifyChange(env, base, before, validateDoc(only));
  }
  return Object.freeze(out);
}

// ---------------------------------------------------------------------------------------------
// Section budgets (S3)

/** UTF-8 bytes of the canonical JSON of each section of `names` present in `doc`, summed. */
export function groupBytes(doc: PanelDoc, names: readonly string[]): number {
  let n = 0;
  for (const s of names) if (Object.hasOwn(doc.sections, s)) n += utf8Bytes(canonicalJson(doc.sections[s]));
  return n;
}

/**
 * The first budget (SECTION_BUDGETS) that `next` exceeds while growing it beyond `cur`, as a `section_budget` problem
 * (naming the section of the group the edit touched), or null. A group that shrinks or stays is always allowed, so a
 * stored S2 document over a budget stays editable downwards and never becomes unreadable.
 */
export function budgetProblem(cur: PanelDoc, next: PanelDoc, touched: ReadonlySet<SectionName>): SettingsProblem | null {
  for (const g of SECTION_BUDGETS) {
    if (g.sections.length === 0) continue;
    const after = groupBytes(next, g.sections);
    if (after <= g.bytes || after <= groupBytes(cur, g.sections)) continue;
    const section = g.sections.find((s): s is SectionName => touched.has(s as SectionName));
    return section !== undefined ? { code: 'section_budget', section } : { code: 'section_budget' };
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// planChange

/**
 * Plans `edit` on the snapshot `cur`. `cfg` is the deployment Config (an overlay is reduced to its deployment Config);
 * `prior` is the revision before an undo's target (undoPrior in store.ts), unused otherwise. Refuses (never throws):
 * PANEL_SETTINGS off or an unavailable store; an edit of a section this code cannot read; an edit whose result fails
 * validation in the sections it touched; a document over 1,048,576 bytes; a change that changes nothing. A restore (S5b) is held to
 * more (applyRestore). `direction` is 'widen' by rule for a change with a secret, a restore and basics.copy, else the classifier's.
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
      // The stored head is not a version-1 document: only an undo or a restore can replace it, and its classification is 'widen'.
      if (edit.kind !== 'undo' && edit.kind !== 'restore') return refuse('settings_doc_invalid');
      // S5b: nothing of an unreadable document can be kept, so a file that leaves a part out would drop it, not keep it (a mail
      // filter among them). Only a file that speaks for every part may replace it.
      if (edit.kind === 'restore') {
        const parsed = typeof edit.file === 'string' ? parseSettingsFile(edit.file) : null;
        if (parsed !== null && !('refused' in parsed) && ALL_SECTION_NAMES.some((s) => !parsed.file.covers.includes(s))) {
          return refuse('restore_invalid', { field: 'covers', reason: 'not_all_covered' });
        }
      }
    }
    const curValid = validateDoc(curDoc ?? emptyDoc());
    const curForEdit = curDoc === null ? { ...curValid, doc: null } : curValid;
    const edited = await applyEdit(env, curValid, curDoc ?? emptyDoc(), cur.rev, edit, base, prior);
    if ('refused' in edited) return edited;
    // S5a (S2 and S4 too): without a usable LINKED_TOKEN_KEY no secret can be sealed. Refused here, before anything is confirmed
    // or written, instead of failing at the sealing.
    if (edited.secretPuts.length > 0 && !base.linkedTokenKeyStrong) return refuse('sealing_key_missing');
    if (edited.undoOf === null && edit.kind !== 'restore') {   // a restore: checked absolutely (applyRestore)
      const over = budgetProblem(curDoc ?? emptyDoc(), edited.next, edited.touched);
      if (over !== null) return { refused: Object.freeze([over]) };
    }
    const nextValid = validateDoc(edited.next);
    if (nextValid.doc === null) return refuse('settings_doc_invalid');
    // A-3: a dropped tools entry carried over verbatim keeps its problem (`preset_dropped`, `tool_text_dropped`); one that
    // the current document already has is not a refusal (any new one is).
    const carriedProblems = new Set(curValid.problems
      .filter((p) => p.code === 'preset_dropped' || p.code === 'tool_text_dropped' || p.code === 'web_tool_dropped'
        || p.code === 'provider_account_dropped' || p.code === 'basics_dropped')
      .map((p) => canonicalJson(p)));
    const problems = edit.kind === 'restore' ? restoreNewProblems(curValid, nextValid, edited.touched) : nextValid.problems.filter((p) => ((p.section !== undefined && edited.touched.has(p.section))
      || (p.code === 'account_app_unknown' && (edited.touched.has('apps') || edited.touched.has('accounts')))
      // S4: a tools edit that would make a web tool lose its name (refused above already; belt and braces).
      || (p.code === 'web_tool_dropped' && edited.touched.has('tools'))
      // S5a: a sign-in account that would take a provider account's id (refused above already).
      || (p.code === 'provider_account_dropped' && edited.touched.has('accounts')))
      && !carriedProblems.has(canonicalJson(p)));
    if (problems.length > 0) return { refused: Object.freeze(problems) };

    const text = canonicalJson(edited.next);
    if (utf8Bytes(text) > MAX_DOC_BYTES) return refuse('settings_too_large');
    const curFlat = flattenDoc(curDoc ?? emptyDoc());
    const nextFlat = flattenDoc(edited.next);
    if (curDoc !== null && text === canonicalJson(curDoc) && edited.secretPuts.length === 0) return refuse('settings_no_change');

    const changedPaths = changedPathsOf(curFlat, nextFlat);
    for (const s of edited.secretPuts) {
      // `app:<app id>:<hash>`, `tool:<web tool id>:<hash>` (S4) or `acct:<account id>:<hash>` (S5a).
      const [kind, id] = s.name.split(':');
      const path = kind === 'tool' ? `web/tools/${id ?? ''}/key`
        : kind === 'acct' ? (id === ICLOUD_ACCOUNT ? 'providers/icloudPassword/password' : `providers/accounts/${id ?? ''}/password`)
          : `apps/${id ?? ''}/secret`;
      if (!changedPaths.includes(path)) changedPaths.push(path);
    }
    changedPaths.sort();
    const direction = edited.secretPuts.length > 0 || edit.kind === 'restore' || edit.kind === 'basics.copy' ? 'widen'
      : classifyChange(env, base, curForEdit, nextValid);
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
