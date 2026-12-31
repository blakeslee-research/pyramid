// Planning a change of the web tools (the `web` section, src/settings/web-doc.ts; Run 2, S4): the owner's edits and their
// applier, the section's change paths, and the web tools' half of the PASSKEY RULE (webNarrower). Used only by
// src/settings/plan.ts. Pure apart from hashing (the key reference).
//
// Edits work on the STORED items (src/settings/plan.ts refuses every one of them while the section cannot be read), so an
// entry the read-time parse dropped stays as it is until the owner changes or removes it. Summaries name a tool and its host,
// never a description, a template or a key; change paths carry ids and member names, never a value.
import { WEB_KEY_RE, webKeyRefOf } from '../core/secrets';
import { canonicalJson } from './canonical';
import type { PanelDoc, SettingsProblem, SettingsView } from './doc';
import { isToolName } from './tools-doc';
import {
  WEB_DEFAULT_GLOBAL_DAILY, WEB_MAX_TOOLS, isWebGlobalDaily, isWebId, isWebToolMember, storedWebNames, webItemsShape,
  webToolProblem, type WebItems, type WebToolDef,
} from './web-doc';

/** The owner's edits of the web tools. */
export type WebEdit =
  /**
   * Creates the tool `id` (create: true; the panel makes the id when it renders the new-tool form) or replaces the whole
   * definition of a stored one (create: false; a dropped entry too). `tool` is the definition without its keyRef, which the
   * planner sets. `key`: the service's key as pasted; needed when the tool sends one and none is stored for this id and host
   * (a new tool, a changed host, a tool that sent none before), else `web_key_required`; left out, the stored key stays.
   */
  | { kind: 'web.put'; id: string; create: boolean; tool: Omit<WebToolDef, 'keyRef'>; key?: string }
  /** Switches a tool on (passkey) or off (none). Not for a dropped entry (`web_tool_unknown`). */
  | { kind: 'web.switch'; id: string; on: boolean }
  /** Removes a stored tool, a dropped one included. Its sealed key stays until "forget unused secrets". */
  | { kind: 'web.remove'; id: string }
  /** The daily limit of all web tools together; null: no limit. */
  | { kind: 'web.global'; dailyCalls: number | null };

export function isWebEdit(e: { kind: string }): e is WebEdit {
  return typeof e.kind === 'string' && e.kind.startsWith('web.');
}

/** One side of a change: the document as stored and its validated view (a ValidatedDoc). */
export interface WebSide { readonly doc: PanelDoc | null; readonly view: Pick<SettingsView, 'web'> }

/** What an edit gives: the section's next items as plain JSON (null: the section is removed, or stays missing), the log's
 *  summary, and the key to seal under its reference (at most one; the caller never logs or renders it). */
export type WebEdited =
  | { items: WebItems | null; summary: string; secretPuts: { name: string; plain: string }[] }
  | { refused: SettingsProblem };

/** The keys each edit may have (another key is `edit_invalid`). */
const EDIT_KEYS: Readonly<Record<WebEdit['kind'], readonly string[]>> = Object.freeze({
  'web.put': ['id', 'create', 'tool', 'key'], 'web.switch': ['id', 'on'], 'web.remove': ['id'], 'web.global': ['dailyCalls'],
});

type Entries = Record<string, unknown>;

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** The raw items of the stored section; the defaults when there is none; null when they cannot be read. */
function storedItems(doc: PanelDoc | null): { tools: Entries; dailyCalls: number | null } | null {
  if (doc === null || !Object.hasOwn(doc.sections, 'web')) return { tools: {}, dailyCalls: WEB_DEFAULT_GLOBAL_DAILY };
  const sec: unknown = doc.sections.web;
  return isObject(sec) ? webItemsShape(sec.items) : null;
}

/** The section's next items: null when nothing is left to say (no tool, the default limit), so the section goes. */
function itemsOf(tools: Entries, dailyCalls: number | null): WebItems | null {
  if (Object.keys(tools).length === 0 && dailyCalls === WEB_DEFAULT_GLOBAL_DAILY) return null;
  return JSON.parse(canonicalJson({ tools, dailyCalls })) as WebItems;
}

/** How a stored tool is named in a summary: its name when it has a valid one, and its id. */
function named(entry: unknown, id: string): string {
  return isObject(entry) && isToolName(entry.name) ? `${entry.name} (${id})` : id;
}

/**
 * Applies `edit` to the stored section of `cur`. `reserved`: the names of all other tools (reservedToolNames in ./tools-doc);
 * `publicHostname`: the gateway's own name (Config.hostname), which no web tool may call. Never called with an unreadable
 * section.
 */
export async function applyWebEdit(cur: WebSide, edit: WebEdit, publicHostname: string, reserved: ReadonlySet<string>): Promise<WebEdited> {
  const e = edit as unknown as Record<string, unknown>;
  const allowed = Object.hasOwn(EDIT_KEYS, edit.kind) ? EDIT_KEYS[edit.kind] : undefined;
  if (allowed === undefined) return { refused: { code: 'edit_invalid' } };
  for (const k of Object.keys(e)) if (k !== 'kind' && !allowed.includes(k)) return { refused: { code: 'edit_invalid' } };
  const stored = storedItems(cur.doc);
  if (stored === null) return { refused: { code: 'settings_section_unreadable', section: 'web' } };
  const tools: Entries = { ...stored.tools };
  const done = (summary: string, dailyCalls = stored.dailyCalls, secretPuts: { name: string; plain: string }[] = []): WebEdited =>
    ({ items: itemsOf(tools, dailyCalls), summary, secretPuts });

  if (edit.kind === 'web.global') {
    const n: unknown = edit.dailyCalls;
    if (!isWebGlobalDaily(n)) return { refused: { code: 'web_limit_invalid', section: 'web', field: 'dailyCalls' } };
    return done(n === null ? 'Web tools: no daily limit for all of them together' : `Web tools: at most ${n} calls a day for all of them together`, n);
  }

  const id: unknown = edit.id;
  const has = typeof id === 'string' && Object.hasOwn(tools, id);
  if (edit.kind === 'web.remove') {
    if (!has) return { refused: { code: 'web_tool_unknown', section: 'web' } };
    const words = named(tools[id], isWebId(id) ? id : 'a bad entry');
    delete tools[id];
    return done(`Web tool ${words} removed`);
  }
  if (!isWebId(id)) return { refused: { code: 'web_tool_invalid', section: 'web', field: 'id' } };
  const invalid = (field: string, reason?: string): WebEdited =>
    ({ refused: { code: 'web_tool_invalid', section: 'web', webTool: id, field, ...(reason !== undefined ? { reason } : {}) } });

  if (edit.kind === 'web.switch') {
    const live = cur.view.web?.tools.find((t) => t.id === id);
    if (live === undefined) return { refused: { code: 'web_tool_unknown', section: 'web', webTool: id } };
    if (typeof edit.on !== 'boolean') return invalid('enabled', 'shape');
    tools[id] = { ...(tools[id] as WebToolDef), enabled: edit.on };
    return done(`Web tool ${live.name} (${id}) switched ${edit.on ? 'on' : 'off'}`);
  }

  // web.put
  if (typeof edit.create !== 'boolean') return invalid('', 'shape');
  if (edit.create && has) return invalid('id', 'duplicate');
  if (!edit.create && !has) return { refused: { code: 'web_tool_unknown', section: 'web', webTool: id } };
  if (!has && Object.keys(tools).length >= WEB_MAX_TOOLS) return { refused: { code: 'too_many', section: 'web' } };
  const draft: unknown = edit.tool;
  if (!isObject(draft) || Object.hasOwn(draft, 'keyRef')) return invalid('', 'shape');
  // Everything but the key reference first: it is computed from the host, so the host must be good. A stand-in of the right
  // form is judged with the rest.
  const keyless = isObject(draft.auth) && draft.auth.kind === 'none';
  const wrong = webToolProblem({ ...draft, keyRef: keyless ? null : `tool:${id}:${'0'.repeat(12)}` }, publicHostname);
  if (wrong !== null) {
    return wrong.field === 'name' && wrong.reason === 'name_taken'
      ? { refused: { code: 'tool_name_taken', section: 'web', webTool: id, field: 'name' } } : invalid(wrong.field, wrong.reason);
  }
  const def = draft as unknown as Omit<WebToolDef, 'keyRef'>;
  const old = has ? tools[id] : undefined;
  delete tools[id];
  if (reserved.has(def.name) || storedWebNames({ tools }).has(def.name)) {
    return { refused: { code: 'tool_name_taken', section: 'web', webTool: id, field: 'name' } };
  }

  const secretPuts: { name: string; plain: string }[] = [];
  const keyRef = keyless ? null : await webKeyRefOf({ id, host: def.host });
  if (edit.key !== undefined) {
    if (keyRef === null || typeof edit.key !== 'string' || !WEB_KEY_RE.test(edit.key)) {
      return { refused: { code: 'web_key_invalid', section: 'web', webTool: id } };
    }
    secretPuts.push({ name: keyRef, plain: edit.key });
  } else if (keyRef !== null && !(isObject(old) && old.keyRef === keyRef)) {
    return { refused: { code: 'web_key_required', section: 'web', webTool: id } };
  }
  tools[id] = { ...def, keyRef };
  const tail = secretPuts.length > 0 && old !== undefined ? ', new key' : '';
  const verb = old === undefined ? 'added' : 'changed';
  return done(`Web tool ${def.name} (${id}) ${verb}: ${def.method} ${def.host}${tail}`, stored.dailyCalls, secretPuts);
}

// ---------------------------------------------------------------------------------------------
// Change paths

/**
 * The section's items flattened to path → value: `web/dailyCalls`, `web/tools/<id>/<member>`. Null when the items cannot be
 * read or an id or member is not of the grammar: the caller then keeps them as one opaque path, so no unchecked key ever
 * becomes a path.
 */
export function flattenWebItems(items: unknown): [path: string, value: unknown][] | null {
  const raw = webItemsShape(items);
  if (raw === null) return null;
  const out: [string, unknown][] = [['web/dailyCalls', raw.dailyCalls]];
  for (const id of Object.keys(raw.tools)) {
    const entry = raw.tools[id];
    if (!isWebId(id) || !isObject(entry)) return null;
    for (const k of Object.keys(entry)) {
      if (!isWebToolMember(k)) return null;
      out.push([`web/tools/${id}/${k}`, entry[k]]);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// The passkey rule

/** `b` (next) is at most `a` (cur); null is no limit, the widest. */
function noHigher(a: number | null, b: number | null): boolean {
  return (b ?? Number.POSITIVE_INFINITY) <= (a ?? Number.POSITIVE_INFINITY);
}

/** Whether the stored entry `b` (next) is `a` (cur) itself, or differs from it only by being switched off or by a lower
 *  `dailyLimit` or `perMinute`. An entry this code cannot apply must be the same as it was. */
function entryNarrower(a: unknown, b: unknown): boolean {
  if (canonicalJson(a) === canonicalJson(b)) return true;
  if (webToolProblem(a, '') !== null || webToolProblem(b, '') !== null) return false;
  const x = a as WebToolDef;
  const y = b as WebToolDef;
  if (y.enabled && !x.enabled) return false;
  if (!noHigher(x.dailyLimit, y.dailyLimit) || y.perMinute > x.perMinute) return false;
  const core = (t: WebToolDef): string => canonicalJson({ ...t, enabled: null, dailyLimit: null, perMinute: null });
  return core(x) === core(y);
}

/** The ids of the tools Claude can call: valid, not dropped, switched on. */
function liveIds(side: WebSide): Set<string> {
  return new Set((side.view.web?.tools ?? []).filter((t) => t.enabled).map((t) => t.id));
}

/**
 * THE WEB TOOLS' HALF OF THE PASSKEY RULE: whether `next` gives Claude no web tool, and no wider one, that `cur` does not.
 *  1. No tool becomes LIVE that was not, judged on the validated views and even when the web section itself is unchanged:
 *     removing a preset, or restoring a tool's name, frees a name and can wake a web tool that was dropped for it.
 *  2. The stored sections are the same (or both missing), or ALL of: both can be read (two unreadable sections look the same
 *     to this code and may not be the same to another version of it); every stored entry of `next`, dropped ones included,
 *     is in `cur` under the same id, the same or narrower (entryNarrower: only switched off, or a lower `dailyLimit` or
 *     `perMinute`); the daily limit of all together does not rise (a missing section counts as its default,
 *     WEB_DEFAULT_GLOBAL_DAILY).
 * So switching off, removing and lowering a limit are narrow; creating, any other change (of a switched-off tool too, and a
 * shorter `maxChars`), switching on and a higher or removed limit are not. A new key is always 'widen' (planChange: any
 * change that stores a secret is).
 */
export function webNarrower(cur: WebSide, next: WebSide): boolean {
  if (cur.doc === null || next.doc === null) return false;
  const before = liveIds(cur);
  for (const id of liveIds(next)) if (!before.has(id)) return false;
  const section = (d: PanelDoc): string | null => (Object.hasOwn(d.sections, 'web') ? canonicalJson(d.sections.web) : null);
  if (section(cur.doc) === section(next.doc)) return true;
  if (cur.view.web?.failClosed === true || next.view.web?.failClosed === true) return false;
  const a = storedItems(cur.doc);
  const b = storedItems(next.doc);
  if (a === null || b === null) return false;
  for (const id of Object.keys(b.tools)) {
    if (!Object.hasOwn(a.tools, id) || !entryNarrower(a.tools[id], b.tools[id])) return false;
  }
  return noHigher(a.dailyCalls, b.dailyCalls);
}
