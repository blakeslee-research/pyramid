// The settings file (Run 2, S5b): what `Download settings` writes and what `Restore settings` reads. This module turns the stored
// document into the file's text and a file's text into the document a restore would store, and says what is wrong with it. It
// decides nothing else: the byte budgets, the models, the passkey and the revision are src/settings/plan.ts's, which calls it (so
// it must NOT import plan.ts), and the routes are src/auth/owner.ts's. No I/O, no clock, no log line; async only for hashing.
//
// THE FILE: `{format, version, about, exportedAt, from:{hostname, revision}, covers, sections:{<name>: <items>}, needs, mark}`.
//  - `covers` names the sections the file speaks for. One in `covers` without `sections` means "not set", so a restore removes it;
//    one not in `covers` stays as it is here. `about` and `needs` are for the reader and ignored on restore.
//  - NO SECRET AND NO SECRET'S NAME (R1): `secretRef`, `keyRef` and `passwordRef` are left out of every entry, and `icloudPassword`
//    is true or false. Passwords, keys and sign-ins are not in the document to begin with.
//
// AN UPLOADED FILE IS HOSTILE INPUT (R3). The size is checked before it is parsed; it is plain JSON at most 64 levels deep with
// exactly the known members; only its canonical text, written again by this code, is ever used after that; keys are always own data
// properties (`__proto__` included). What is refused is named by codes, known section names and valid ids, never by a text of the
// file. A newer version or a section this code does not know is refused in words, never read in part (R9).
//
// REFERENCES ARE COMPUTED HERE, NEVER READ (R5): an entry with one in the file is refused, and restoredDoc gives every entry the
// name its own destination has: an app its id and client id, a web tool its id and host, an account its id, kind, servers, ports and
// user names, iCloud Apple's servers. A stored secret of that name was sealed for that same destination, so it may be used; without
// one the entry needs its secret typed again (needsOf).
import { parseHostname } from '../core/config';
import { BridgeError } from '../core/errors';
import { ICLOUD_PANEL_LOGIN } from '../core/provider-endpoints';
import { accountPasswordRefOf, secretRefOf, webKeyRefOf } from '../core/secrets';
import { BASICS_MIN_READER, basicsProblem } from './basics-doc';
import { canonicalJson, utf8Bytes } from './canonical';
import {
  ALL_SECTION_NAMES, AppIdZ, ICLOUD_ACCOUNT, MAX_ACCOUNTS, MAX_APPS, PanelAccountIdZ, PanelAccountZ, PanelAppZ, SECTION_MIN_READER, emptyDoc,
  plainText, type PanelDoc, type SectionName, type SettingsProblem, type SettingsSnapshot, type SettingsView,
} from './doc';
import {
  FilterPolicyZ, MAIL_FILTER_MIN_READER, canonicalRuleValue, isFilterAccountId, policyFor, type FilterRule,
} from './mail-filter-doc';
import {
  MAX_PROVIDER_ACCOUNTS, PROVIDERS_MIN_READER, isOwnIcloud, isProviderId, providerOwner, providerProblem, type ProviderAccountDef,
} from './provider-doc';
import {
  MAX_PRESETS, TOOLS_MIN_READER, isBuiltinToolName, isToolName, parseBuiltinOverride, parsePresetDef, toolsNameProblem, type ToolsItems,
} from './tools-doc';
import { isPlainObject, validateDoc, type ValidatedDoc } from './validate';
import { WEB_MAX_TOOLS, WEB_MIN_READER, isWebGlobalDaily, isWebId, webToolProblem } from './web-doc';

/** The file's own version. A file of a higher one is refused (R9). */
export const SETTINGS_FILE_VERSION = 1;
/** UTF-8 bytes of a file, downloaded or uploaded (1.5 MiB). */
export const MAX_SETTINGS_FILE_BYTES = 1_572_864;
const FORMAT = 'pyramid-settings';
const ABOUT = 'The settings of a Pyramid gateway. It holds no password, key, client secret or sign-in: those are typed again after a restore on another gateway. Restore it on the Settings page of the owner panel.';

/** Why a file is refused as a file: the `reason` of `restore_invalid`. `field` is '' or a member of the file (or, for a secret
 *  reference, of an entry); `section` a known section. */
export type RestoreReason =
  /** Not text, or a member of the wrong type. */
  | 'shape'
  | 'too_large'
  | 'not_json'
  /** More than 64 levels. */
  | 'too_deep'
  /** JSON, but not a settings file. */
  | 'not_settings_file'
  /** Made by a newer version of Pyramid (its format, or a section this version does not know). */
  | 'newer_version' | 'unknown_section'
  /** A member this version does not know; with `field` secretRef, keyRef or passwordRef: a secret's name, which no file may hold. */
  | 'unknown_member'
  /** A section that `covers` does not name. */
  | 'not_covered';

/** One secret or sign-in an entry of the settings needs. `ref`: the name it is stored under, null for a sign-in (its row is
 *  found by the account's id). Whether it is there is the caller's business. */
export interface SettingsNeed {
  kind: 'app-secret' | 'web-key' | 'account-password' | 'icloud-password' | 'sign-in';
  id: string;
  label: string;
  ref: string | null;
}

/** A parsed file. `sections` holds each section's items as the file has them (no reference, `icloudPassword` a boolean), not
 *  validated yet: restoredDoc and restoreProblems do that. */
export interface SettingsFile {
  exportedAt: string;
  from: { hostname: string; revision: number };
  /** In the order of ALL_SECTION_NAMES, without repeats. */
  covers: readonly SectionName[];
  sections: Partial<Record<SectionName, unknown>>;
  /** As the file has it; settingsFileMark (src/core/secrets.ts) of `unmarked` tells whether it is this Pyramid's. */
  mark: string | null;
}

const KNOWN: ReadonlySet<string> = new Set(ALL_SECTION_NAMES);
const MIN_READERS: Readonly<Record<SectionName, number>> = Object.freeze({
  ...SECTION_MIN_READER, tools: TOOLS_MIN_READER, mailFilter: MAIL_FILTER_MIN_READER, web: WEB_MIN_READER, providers: PROVIDERS_MIN_READER,
  basics: BASICS_MIN_READER,
});
/** accountPasswordRefOf(ICLOUD_PANEL_LOGIN): the servers are fixed, so the name is (test/unit/settings/transfer.test.ts holds the
 *  two equal). needsOf is synchronous and the view keeps only that there is one. */
const ICLOUD_PASSWORD_REF = 'acct:icloud:905f49175df2';

type Obj = Record<string, unknown>;

/** A fresh, mutable copy as plain JSON (every key an own data property). */
function plainCopy(v: unknown): unknown {
  return JSON.parse(canonicalJson(v)) as unknown;
}

/** `o` with each entry mapped, or left out for undefined. Object.fromEntries defines own properties, `__proto__` included. */
function mapEntries(o: Obj, f: (id: string, v: unknown) => unknown): Obj {
  return Object.fromEntries(Object.keys(o).map((id) => [id, f(id, o[id])] as const).filter(([, v]) => v !== undefined));
}

function without(o: Obj, key: string): Obj {
  return Object.fromEntries(Object.keys(o).filter((k) => k !== key).map((k) => [k, o[k]] as const));
}

// ---------------------------------------------------------------------------------------------
// Download

/** An id or name an entry left out may be shown by (what a problem may name, too). */
const SHOWABLE_RE = /^[A-Za-z0-9_-]{1,64}$/;

/** `sec`'s items without any secret reference and without the entries this version cannot use; what is left out is pushed to
 *  `out` in words. `hostname`: the gateway's own name, which no server or web address may be. */
function exportItems(name: SectionName, raw: unknown, view: SettingsView, problems: readonly SettingsProblem[], hostname: string,
  out: string[]): { items: unknown; dropped: ReadonlySet<string> } {
  const items = plainCopy(raw);
  const dropped = new Set<string>();
  const leave = (what: string, id: string): undefined => {
    dropped.add(id);
    out.push(`${what} ${SHOWABLE_RE.test(id) ? id : 'with a name that cannot be used'}`);
    return undefined;
  };
  // Every section handled here was read by validateDoc, so its shape is known; anything else is a bug.
  const obj = (v: unknown): Obj => {
    if (!isPlainObject(v)) throw new BridgeError('internal');
    return v;
  };
  switch (name) {
    case 'apps':
      return { items: mapEntries(obj(items), (_id, app) => without(obj(app), 'secretRef')), dropped };
    case 'accounts': {
      const kept = new Set((view.accounts ?? []).map((a) => a.id));
      const list = (Array.isArray(items) ? items as unknown[] : []).map(obj);
      for (const a of list) if (!kept.has(String(a.id))) leave('Account', String(a.id));
      return { items: list.filter((a) => kept.has(String(a.id))), dropped };
    }
    case 'tools': {
      const o = obj(items);
      const texts = new Set(problems.filter((p) => p.code === 'tool_text_dropped').map((p) => p.tool));
      const builtin = mapEntries(obj(o.builtin), (id, v) => {
        if (!texts.has(id)) return v;
        out.push(`The text of the tool ${id}`);
        return obj(v).hidden === true ? { hidden: true } : undefined;
      });
      const live = view.tools?.presets ?? {};
      const presets = mapEntries(obj(o.presets), (id, v) => (Object.hasOwn(live, id) ? v : leave('Tool', id)));
      return { items: { builtin, presets }, dropped };
    }
    case 'web': {
      const o = obj(items);
      const live = new Set((view.web?.tools ?? []).map((t) => t.id));
      const tools = mapEntries(obj(o.tools), (id, v) =>
        (live.has(id) && webToolProblem(v, hostname) === null ? without(obj(v), 'keyRef') : leave('Web tool', id)));
      return { items: { tools, dailyCalls: o.dailyCalls }, dropped };
    }
    case 'providers': {
      const o = obj(items);
      const live = new Set((view.providers?.accounts ?? []).map((a) => a.id));
      const accounts = mapEntries(obj(o.accounts), (id, v) =>
        (live.has(id) && providerProblem(v, hostname) === null ? without(obj(v), 'passwordRef') : leave('Account', id)));
      return { items: { accounts, icloudPassword: o.icloudPassword !== null }, dropped };
    }
    case 'basics': {
      const o = obj(items);
      if (o.timeZone === null || view.basics?.timeZone !== null) return { items: o, dropped };
      out.push('The time zone, which is not known any more');
      return { items: { ...o, timeZone: null }, dropped };
    }
    default:
      return { items, dropped };
  }
}

/**
 * The settings file of the stored document `snap`, without its mark: `unmarked` is its canonical text, which the caller marks
 * (settingsFileMark) and hands to finishSettingsFile. `now`: the time it is made; `hostname`: the gateway's own name.
 *
 * `leftOut.sections`: stored sections that are not in the file (names as stored, made plain): those this version cannot read or
 * does not know, and the sign-in accounts when their apps cannot be read. They are not in `covers`, so a restore leaves them alone.
 * `leftOut.entries`: entries this version cannot use, in words (a kind and an id). Everything else is in the file, so restoring it
 * on this gateway gives the same document. The file is read and validated by the restore's own code before it is answered.
 *
 * Throws a bare internal when the snapshot is not the store's (no download then), or when that check fails.
 */
export async function buildSettingsFile(snap: SettingsSnapshot, now: number, hostname: string):
  Promise<{ unmarked: string; leftOut: { sections: string[]; entries: string[] } }> {
  if (snap.source !== 'store') throw new BridgeError('internal');
  const { view, problems } = snap;
  const stored: Obj = snap.doc?.sections ?? {};
  const unreadable = new Set<string>(problems.filter((p) => p.code === 'settings_section_unreadable').map((p) => p.section ?? ''));
  // A stored text that is no document at all: nothing in it can be read.
  if (snap.doc === null && snap.rev !== 0) for (const s of ALL_SECTION_NAMES) unreadable.add(s);
  // Without its apps no sign-in account can be used, and none would be in the file: a restore must not remove them all.
  if (unreadable.has('apps') && (Object.hasOwn(stored, 'accounts') || snap.doc === null)) unreadable.add('accounts');

  const entries: string[] = [];
  const sections: Partial<Record<SectionName, unknown>> = {};
  const gone = new Set<string>();
  const covers = ALL_SECTION_NAMES.filter((s) => !unreadable.has(s));
  for (const s of covers) {
    if (!Object.hasOwn(stored, s)) continue;
    const sec = stored[s];
    const r = exportItems(s, isPlainObject(sec) ? sec.items : null, view, problems, hostname, entries);
    sections[s] = r.items;
    for (const id of r.dropped) gone.add(`${s} ${id}`);
  }
  const home: Readonly<Record<SettingsNeed['kind'], SectionName>> = {
    'app-secret': 'apps', 'web-key': 'web', 'account-password': 'providers', 'icloud-password': 'providers', 'sign-in': 'accounts',
  };
  const needs = needsOf(view).filter((n) => covers.includes(home[n.kind]) && !gone.has(`${home[n.kind]} ${n.id}`))
    .map((n) => ({ kind: n.kind, id: n.id, label: n.label }));
  const unmarked = canonicalJson({
    format: FORMAT, version: SETTINGS_FILE_VERSION, about: ABOUT, exportedAt: new Date(now).toISOString(),
    from: { hostname, revision: Math.max(0, snap.rev) }, covers, sections, needs,
  });

  const again = parseSettingsFile(finishSettingsFile(unmarked, null));
  if ('refused' in again || again.unmarked !== unmarked) throw new BridgeError('internal');
  const checked = validateDoc(await restoredDoc(again.file, emptyDoc()));
  if (checked.doc === null || checked.problems.length > 0) throw new BridgeError('internal');

  const unknown = Object.keys(stored).filter((s) => !KNOWN.has(s)).map((s) => plainText(s, 60));
  return { unmarked, leftOut: { sections: [...ALL_SECTION_NAMES.filter((s) => unreadable.has(s)), ...unknown.sort()], entries } };
}

/** The file as it is served: `unmarked` with its mark (null: none), its members in reading order, indented; indented less, or not
 *  at all, when it would be larger than MAX_SETTINGS_FILE_BYTES (a document is at most 1 MiB without white space). */
export function finishSettingsFile(unmarked: string, mark: string | null): string {
  const o = JSON.parse(unmarked) as Obj;
  const file = {
    format: o.format, version: o.version, about: o.about, exportedAt: o.exportedAt, from: o.from, covers: o.covers, sections: o.sections,
    needs: o.needs, mark,
  };
  for (const indent of [2, 1]) {
    const text = `${JSON.stringify(file, null, indent)}\n`;
    if (utf8Bytes(text) <= MAX_SETTINGS_FILE_BYTES) return text;
  }
  return `${JSON.stringify(file)}\n`;
}

// ---------------------------------------------------------------------------------------------
// Upload: the file

const REQUIRED: readonly string[] = ['format', 'version', 'exportedAt', 'from', 'covers', 'sections'];
const OPTIONAL: readonly string[] = ['about', 'needs', 'mark'];
const ISO_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const MARK_RE = /^[0-9a-f]{64}$/;

function bad(field: string, reason: RestoreReason, more: Omit<SettingsProblem, 'code' | 'field' | 'reason'> = {}): SettingsProblem {
  return { code: 'restore_invalid', ...more, field, reason };
}

/** What is wrong with the shape of the three sections whose entries a restore gives their references: the entries must be objects,
 *  and no reference may be in the file (R5). Everything else about them is validateDoc's business. */
function entryProblems(name: SectionName, items: unknown): SettingsProblem[] {
  const out: SettingsProblem[] = [];
  const shape = (): SettingsProblem[] => [bad('sections', 'shape', { section: name })];
  const each = (entries: unknown, ref: string, who: (id: string) => Omit<SettingsProblem, 'code'>): SettingsProblem[] => {
    if (!isPlainObject(entries)) return shape();
    for (const id of Object.keys(entries)) {
      const e = entries[id];
      if (!isPlainObject(e)) out.push(bad('', 'shape', { section: name, ...who(id) }));
      else if (Object.hasOwn(e, ref)) out.push(bad(ref, 'unknown_member', { section: name, ...who(id) }));
    }
    return out;
  };
  if (name === 'apps') return each(items, 'secretRef', (id) => (AppIdZ.safeParse(id).success ? { app: id } : {}));
  if (name === 'web') return isPlainObject(items) ? each(items.tools, 'keyRef', (id) => (isWebId(id) ? { webTool: id } : {})) : shape();
  if (name === 'providers') {
    if (!isPlainObject(items) || typeof items.icloudPassword !== 'boolean') return shape();
    return each(items.accounts, 'passwordRef', (id) => (isProviderId(id) ? { account: id } : {}));
  }
  return out;
}

/**
 * Reads a file's text. The answer: the parsed file; `canonical`, the same file as this code writes it (what the check page carries
 * and what is parsed again on confirming: parsing it gives the same answer); `unmarked`, the text its mark is made of. Or every
 * reason why it is no settings file this version can read (`restore_invalid`, see RestoreReason). The caller decodes the bytes as
 * strict UTF-8; one byte-order mark at the beginning is allowed. Never throws; no text of the file is in a reason.
 */
export function parseSettingsFile(text: string): { file: SettingsFile; canonical: string; unmarked: string } | { refused: SettingsProblem[] } {
  const refused = (...p: SettingsProblem[]): { refused: SettingsProblem[] } => ({ refused: p });
  if (typeof text !== 'string') return refused(bad('', 'shape'));
  if (text.length > MAX_SETTINGS_FILE_BYTES || utf8Bytes(text) > MAX_SETTINGS_FILE_BYTES) return refused(bad('', 'too_large'));
  let raw: unknown;
  try {
    raw = JSON.parse(text.startsWith('\uFEFF') ? text.slice(1) : text);
  } catch {
    return refused(bad('', 'not_json'));
  }
  try {
    // From here on only the canonical form counts, so what is checked now is what is confirmed later (a number too large for JSON,
    // for one, is null in it).
    raw = plainCopy(raw);
  } catch {
    return refused(bad('', 'too_deep'));
  }
  // A number may be longer in the canonical form (1e20), and that form is what is posted again on confirming.
  if (utf8Bytes(canonicalJson(raw)) > MAX_SETTINGS_FILE_BYTES) return refused(bad('', 'too_large'));
  if (!isPlainObject(raw) || raw.format !== FORMAT) return refused(bad('', 'not_settings_file'));
  if (typeof raw.version !== 'number' || !Number.isInteger(raw.version) || raw.version < 1) return refused(bad('version', 'shape'));
  if (raw.version > SETTINGS_FILE_VERSION) return refused(bad('', 'newer_version'));

  const problems: SettingsProblem[] = [];
  const o = raw;
  if (Object.keys(o).some((k) => !REQUIRED.includes(k) && !OPTIONAL.includes(k))) problems.push(bad('', 'unknown_member'));
  if (typeof o.exportedAt !== 'string' || !ISO_TIME_RE.test(o.exportedAt) || !Number.isFinite(Date.parse(o.exportedAt))) problems.push(bad('exportedAt', 'shape'));
  const from = o.from;
  if (!isPlainObject(from) || Object.keys(from).length !== 2 || typeof from.hostname !== 'string'
    || (from.hostname !== '' && parseHostname(from.hostname) === null)
    || typeof from.revision !== 'number' || !Number.isSafeInteger(from.revision) || from.revision < 0) problems.push(bad('from', 'shape'));
  if (Object.hasOwn(o, 'about') && typeof o.about !== 'string') problems.push(bad('about', 'shape'));
  if (Object.hasOwn(o, 'needs') && !Array.isArray(o.needs)) problems.push(bad('needs', 'shape'));
  const mark = o.mark ?? null;
  if (mark !== null && (typeof mark !== 'string' || !MARK_RE.test(mark))) problems.push(bad('mark', 'shape'));

  const covers = Array.isArray(o.covers) ? o.covers as unknown[] : null;
  if (covers === null || !covers.every((s) => typeof s === 'string') || new Set(covers).size !== covers.length) problems.push(bad('covers', 'shape'));
  if (!isPlainObject(o.sections)) problems.push(bad('sections', 'shape'));
  const sections = isPlainObject(o.sections) ? o.sections : {};
  const names = [...(covers ?? []), ...Object.keys(sections)];
  if (names.some((s) => typeof s === 'string' && !KNOWN.has(s))) problems.push(bad('', 'unknown_section'));
  for (const s of ALL_SECTION_NAMES) {
    if (!Object.hasOwn(sections, s)) continue;
    if (covers !== null && !covers.includes(s)) problems.push(bad('covers', 'not_covered', { section: s }));
    if (sections[s] === null) problems.push(bad('sections', 'shape', { section: s }));
    else problems.push(...entryProblems(s, sections[s]));
  }
  if (problems.length > 0 || covers === null) return { refused: problems };

  const rev = from as { hostname: string; revision: number };
  return {
    file: {
      exportedAt: o.exportedAt as string, from: { hostname: rev.hostname, revision: rev.revision },
      covers: ALL_SECTION_NAMES.filter((s) => covers.includes(s)),
      sections: sections as Partial<Record<SectionName, unknown>>, mark: mark as string | null,
    },
    canonical: canonicalJson(o), unmarked: canonicalJson(without(o, 'mark')),
  };
}

// ---------------------------------------------------------------------------------------------
// Upload: the document

/** The name of the secret an entry's own words lead to; undefined when they are not good enough for one: the entry then stays
 *  without a reference and is refused for what is wrong with it. */
async function refOrNone(make: () => Promise<string>): Promise<string | undefined> {
  try {
    return await make();
  } catch {
    return undefined;
  }
}

/** The section's items with every reference computed (R5), from items parseSettingsFile let pass. */
async function importItems(name: SectionName, items: unknown): Promise<unknown> {
  const withRefs = async (entries: Obj, key: string, refOf: (id: string, e: Obj) => Promise<string | null | undefined>): Promise<Obj> => {
    const out: [string, unknown][] = [];
    for (const id of Object.keys(entries)) {
      const e = entries[id] as Obj;
      const ref = await refOf(id, e);
      out.push([id, ref === undefined ? e : { ...e, [key]: ref }]);
    }
    return Object.fromEntries(out);
  };
  if (name === 'apps') {
    return withRefs(items as Obj, 'secretRef', (id, e) => refOrNone(() => secretRefOf({ id, clientId: e.clientId as string })));
  }
  if (name === 'web') {
    const o = items as Obj;
    const tools = await withRefs(o.tools as Obj, 'keyRef', async (id, e) => {
      const keyless = isPlainObject(e.auth) && e.auth.kind === 'none';
      // Without a host a key could be named for, `null` lets the check name what is wrong instead of a missing member.
      return keyless ? null : await refOrNone(() => webKeyRefOf({ id, host: e.host as string })) ?? null;
    });
    return { ...o, tools };
  }
  if (name === 'providers') {
    const o = items as Obj;
    const accounts = await withRefs(o.accounts as Obj, 'passwordRef', async (id, e) => {
      // A stand-in of the right form, so that the check names what is really wrong with the account.
      const standIn = `acct:${id}:${'0'.repeat(12)}`;
      if (!isProviderId(id) || providerProblem({ ...e, passwordRef: standIn }, '') !== null) return standIn;
      return refOrNone(() => accountPasswordRefOf(providerOwner(id, e as unknown as Omit<ProviderAccountDef, 'passwordRef'>)));
    });
    return { ...o, accounts, icloudPassword: o.icloudPassword === true ? { ref: await accountPasswordRefOf(ICLOUD_PANEL_LOGIN) } : null };
  }
  return items;
}

/**
 * The document a restore of `file` over `cur` would store: every section in `covers` replaced by the file's, or removed when the
 * file has none, the references computed (see the header); every other section, unknown ones included, as in `cur`. A fresh
 * mutable document, not validated: validateDoc and restoreProblems judge it.
 */
export async function restoredDoc(file: SettingsFile, cur: PanelDoc): Promise<PanelDoc> {
  const next = plainCopy(cur) as PanelDoc;
  const sections = next.sections as Obj;
  for (const name of file.covers) {
    if (!Object.hasOwn(file.sections, name)) {
      delete sections[name];
      continue;
    }
    const value = { minReader: MIN_READERS[name], items: plainCopy(await importItems(name, file.sections[name])) };
    Object.defineProperty(sections, name, { value, enumerable: true, writable: true, configurable: true });
  }
  return next;
}

// ---------------------------------------------------------------------------------------------
// Upload: what is wrong with the document

/** Why this code cannot read the whole section `name`, as precisely as the edits of that section would say it; empty when it
 *  has no better words than `settings_section_unreadable`. */
function unreadableReasons(name: SectionName, items: unknown): SettingsProblem[] {
  const section = name;
  const out: SettingsProblem[] = [];
  const tooMany = (n: number, max: number): void => { if (n > max) out.push({ code: 'too_many', section }); };
  switch (name) {
    case 'apps':
      if (!isPlainObject(items)) break;
      tooMany(Object.keys(items).length, MAX_APPS);
      for (const id of Object.keys(items)) {
        if (!AppIdZ.safeParse(id).success) out.push({ code: 'app_invalid', section });
        else if (!PanelAppZ.safeParse(items[id]).success) out.push({ code: 'app_invalid', section, app: id });
      }
      break;
    case 'accounts': {
      if (!Array.isArray(items)) break;
      tooMany(items.length, MAX_ACCOUNTS);
      const ids = new Set<string>();
      for (const a of items as unknown[]) {
        const id: unknown = isPlainObject(a) ? a.id : undefined;
        const known = PanelAccountIdZ.safeParse(id).success ? { account: id as string } : {};
        if (id === ICLOUD_ACCOUNT) out.push({ code: 'account_reserved', section });
        else if (!PanelAccountZ.safeParse(a).success) out.push({ code: 'account_invalid', section, ...known });
        else if (ids.has(id as string)) out.push({ code: 'account_duplicate', section, ...known });
        else ids.add(id as string);
      }
      break;
    }
    case 'icloud':
      return [{ code: 'icloud_invalid', section }];
    case 'policy':
      return [{ code: 'policy_invalid', section }];
    case 'tools': {
      if (!isPlainObject(items) || !isPlainObject(items.builtin) || !isPlainObject(items.presets)) break;
      tooMany(Object.keys(items.presets).length, MAX_PRESETS);
      for (const id of Object.keys(items.builtin)) {
        if (!isBuiltinToolName(id)) out.push({ code: 'tool_invalid', section });
        else if (parseBuiltinOverride(id, items.builtin[id]) === null) out.push({ code: 'tool_invalid', section, tool: id });
      }
      for (const id of Object.keys(items.presets)) {
        const good = isToolName(id);
        if (!good || parsePresetDef(items.presets[id]) === null) out.push({ code: 'preset_invalid', section, ...(good ? { preset: id } : {}) });
      }
      // Every entry is good in itself: two of them have one name.
      if (out.length === 0 && toolsNameProblem(items as unknown as ToolsItems) !== null) out.push({ code: 'tool_name_taken', section, field: 'name' });
      break;
    }
    case 'mailFilter': {
      if (!isPlainObject(items)) break;
      const wrong = (policy: unknown): boolean => !FilterPolicyZ.safeParse(policy).success;
      if (wrong(items.defaults)) out.push({ code: 'mail_filter_invalid', section, field: 'rule', reason: 'shape' });
      if (!isPlainObject(items.accounts)) break;
      for (const id of Object.keys(items.accounts)) {
        if (!isFilterAccountId(id)) out.push({ code: 'mail_filter_invalid', section, field: 'account' });
        else if (wrong(items.accounts[id])) out.push({ code: 'mail_filter_invalid', section, account: id, field: 'rule', reason: 'shape' });
      }
      break;
    }
    case 'web':
      if (!isPlainObject(items)) break;
      if (isPlainObject(items.tools)) tooMany(Object.keys(items.tools).length, WEB_MAX_TOOLS);
      if (!isWebGlobalDaily(items.dailyCalls)) out.push({ code: 'web_limit_invalid', section, field: 'dailyCalls' });
      break;
    case 'providers':
      if (isPlainObject(items) && isPlainObject(items.accounts)) tooMany(Object.keys(items.accounts).length, MAX_PROVIDER_ACCOUNTS);
      break;
    case 'basics': {
      const p = basicsProblem(items);
      if (p !== null) out.push({ code: 'basics_invalid', section, field: p.field, reason: p.reason });
      break;
    }
  }
  return out;
}

/** What restoreProblems knows beyond the document. */
export interface RestoreContext {
  /** Config.hostname: no web tool and no account's server may be the gateway itself. */
  publicHostname: string;
  /** The addresses and names iCloud would have after the restore (from the file's identity, or the config file's). */
  icloudUsers: readonly string[];
  /** The ids of the accounts the deployment itself has. */
  deploymentIds: ReadonlySet<string>;
}

/**
 * Why `next` (restoredDoc of `file`, validated) must not be stored, or an empty list. The whole file is refused for any of it (R4):
 *  - every problem of a section the file covers, a dropped entry included, and a precise reason where a section cannot be read;
 *  - what the single edits refuse and validation cannot know: a web tool or an account's server that is this gateway itself, an
 *    account that is the deployment's own iCloud account, an id the deployment has (unless `cur` holds that account already),
 *    and a mail filter rule, not stored already, whose value the Mail filter page would refuse or write differently.
 * The problems a kept section did not have before, the budgets and the models are src/settings/plan.ts's. No value is in a reason.
 */
export function restoreProblems(file: SettingsFile, cur: ValidatedDoc, next: ValidatedDoc, ctx: RestoreContext): SettingsProblem[] {
  if (next.doc === null) return [{ code: 'settings_doc_invalid' }];
  const covers = new Set<SectionName>(file.covers);
  const out: SettingsProblem[] = [];
  for (const p of next.problems) {
    if (p.section === undefined || !covers.has(p.section)) continue;
    if (p.code === 'settings_section_unreadable') {
      const sec: unknown = next.doc.sections[p.section];
      out.push(...unreadableReasons(p.section, isPlainObject(sec) ? sec.items : undefined));
    }
    out.push(p);
  }

  if (covers.has('web')) {
    for (const t of next.view.web?.tools ?? []) {
      const why = webToolProblem(without(t as unknown as Obj, 'id'), ctx.publicHostname);
      if (why !== null) out.push({ code: 'web_tool_invalid', section: 'web', webTool: t.id, field: why.field, reason: why.reason });
    }
  }
  const filter = next.view.mailFilter;
  if (covers.has('mailFilter') && filter?.state === 'ready') {
    const was = cur.view.mailFilter?.state === 'ready' ? cur.view.mailFilter : null;
    for (const id of [null, ...Object.keys(filter.accounts)]) {
      // What applies to these accounts now: a rule among it is not new to them.
      const had = new Set((was === null ? [] : (id === null ? was.defaults : policyFor(was, id)).rules).map((r) => canonicalJson(r)));
      const rules: readonly FilterRule[] = (id === null ? filter.defaults : policyFor(filter, id)).rules;
      for (const r of rules) {
        if (had.has(canonicalJson(r))) continue;
        const v = canonicalRuleValue(r.kind, r.effect, r.value);
        if (v.ok && v.value === r.value) continue;
        out.push({ code: 'mail_filter_invalid', section: 'mailFilter', ...(id === null ? {} : { account: id }), field: 'value', reason: v.ok ? 'character' : v.reason });
      }
    }
  }
  if (covers.has('providers')) {
    const before = new Set((cur.view.providers?.accounts ?? []).map((a) => a.id));
    for (const a of next.view.providers?.accounts ?? []) {
      const f = { section: 'providers' as const, account: a.id };
      const why = providerProblem(without(a as unknown as Obj, 'id'), ctx.publicHostname);
      if (why !== null) out.push({ code: 'provider_invalid', ...f, field: why.field, reason: why.reason });
      if (isOwnIcloud(a, ctx.icloudUsers)) out.push({ code: 'provider_duplicate', ...f, field: 'user', reason: 'own_icloud' });
      if (ctx.deploymentIds.has(a.id) && !before.has(a.id)) out.push({ code: 'provider_duplicate', ...f, field: 'id', reason: 'id_taken' });
    }
  }
  if (covers.has('accounts')) {
    const before = new Set((cur.view.accounts ?? []).map((a) => a.id));
    for (const a of next.view.accounts ?? []) {
      if (ctx.deploymentIds.has(a.id) && !before.has(a.id)) out.push({ code: 'account_duplicate', section: 'accounts', account: a.id });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// What an entry needs

/** Every secret and sign-in the entries of `view` need, switched-off entries included, in the order of the panel's pages. iCloud's
 *  only when the panel holds its password (else the deployment's own secret is used). */
export function needsOf(view: SettingsView): SettingsNeed[] {
  const out: SettingsNeed[] = [];
  const apps = view.apps ?? {};
  for (const id of Object.keys(apps)) {
    const app = apps[id]!;
    out.push({ kind: 'app-secret', id, label: app.label, ref: app.secretRef });
  }
  for (const a of view.accounts ?? []) out.push({ kind: 'sign-in', id: a.id, label: a.label, ref: null });
  if (view.providers?.icloudPassword === true) out.push({ kind: 'icloud-password', id: ICLOUD_ACCOUNT, label: 'iCloud', ref: ICLOUD_PASSWORD_REF });
  for (const a of view.providers?.accounts ?? []) out.push({ kind: 'account-password', id: a.id, label: a.label, ref: a.passwordRef });
  for (const t of view.web?.tools ?? []) if (t.keyRef !== null) out.push({ kind: 'web-key', id: t.id, label: t.name, ref: t.keyRef });
  return out;
}
