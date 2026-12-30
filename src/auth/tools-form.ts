// The tool and preset forms of the owner panel (S3), as settings edits. A form carries ONE tool or ONE preset: it is turned into
// the planner's edit (src/settings/plan.ts tool.set, preset.put, preset.remove), which then checks everything that matters (the
// name rules, the owner-text screen, the preset against its built-in, the section budgets) and decides whether the change needs
// the passkey. This module only converts what was typed into values, and it converts STRICTLY: a value is read by the
// built-in argument's JSON type and anything that does not fit is refused with a reason in plain words; nothing is guessed,
// trimmed into shape or defaulted. The only rewriting is a textarea's CRLF into LF, which a browser introduces by itself.
//
// Form fields (the confirm page posts the same fields again, normalized, so the apply step plans the very same edit):
//   tool-rename     builtin, name
//   tool-describe   builtin, description
//   tool-hide       builtin
//   tool-show       builtin
//   tool-restore    builtin                 (brings back the built-in name and description)
//   preset-put      previous ('' = new), builtin, name, description, and for each fixable argument K of the base:
//                   fix.K  '' (Claude sets it) | 'value' | 'blocked'   and   val.K  the fixed value as text
//   preset-remove   name
// `builtin` is a built-in tool's DEFAULT name. (The confirm page posts the settings revision it planned from as `base`, so a form
// field of that name would collide with it.)
//
// How an argument's value is entered and converted (by the JSON type of the built-in's own schema for it):
//   string                       kept as written, one line (a long one in a text box); never empty; REFUSED (never rewritten) when it
//                                holds a control, format or invisible character, a line or paragraph separator (a long text may
//                                hold line feeds), or starts or ends with whitespace: such a value would be sent but unseen
//   boolean                      a choice, 'true' or 'false'
//   integer, number              typed; a plain decimal number in range, nothing else
//   enum                         one of its values, exactly
//   array of strings             one entry per line (each entry trimmed; empty lines ignored; at least one entry)
//   `account` / `accounts`       a configured account, or several (a list of the configured accounts)
//   anything structured          JSON, in an "advanced" box
import { baseListingJson, blockableKeys, categoryTool, catalogTool, fixableKeys } from '../gateway/tool-catalog';
import type { SettingsEdit } from '../settings/plan';
import {
  TOOL_NAME_RE, isBuiltinToolName, isCategoryToolName, isJsonValue, screenOwnerText, type BuiltinToolName, type CategoryToolName, type JsonValue,
} from '../settings/tools-doc';
import type { ToolArgKind, ToolArgView } from './pages/types';

/** The edit names of the tool and preset forms (the `edit` field of a form posted to /owner/settings/plan). */
export const TOOLS_EDITS = ['tool-rename', 'tool-describe', 'tool-hide', 'tool-show', 'tool-restore', 'preset-put', 'preset-remove'] as const;
export type ToolsEditName = (typeof TOOLS_EDITS)[number];

export function isToolsEdit(edit: string): edit is ToolsEditName {
  return (TOOLS_EDITS as readonly string[]).includes(edit);
}

export const TOOLS_PATH = '/owner/tools';
export const toolPath = (base: string): string => `/owner/tool?base=${encodeURIComponent(base)}`;
export const presetPath = (name: string): string => `/owner/preset?name=${encodeURIComponent(name)}`;
export const NEW_PRESET_PATH = '/owner/preset?new=1';

export const NAME_REASON = 'That name is not allowed. Use 3 to 41 characters: lowercase letters, digits and underscores only, starting with a letter.';
const TOOL_REASON = 'That tool is not one of the built-in tools. Open the Tools page and choose one there.';
const PRESET_BASE_REASON = 'A preset can be based on a mail, calendar or contacts tool only. Start again from the Tools page.';
const PRESET_GONE_REASON = 'That preset does not exist (any more). Open the Tools page to see your presets.';
const DUPLICATE_REASON = 'A field of the form was sent more than once. Nothing was changed. Reload the page and try again.';

/** An account the forms may name: its id (the configured accounts, from the owner's own settings and deployment). */
export interface ToolsFormContext { readonly accounts: readonly string[] }

/**
 * A refused form carries `typed`: the fields as the owner typed them (normalized exactly as an accepted form's are), so the
 * refusal page can show the editor again with them. Absent when the form itself is not to be trusted (a field sent twice, a
 * tool or base that does not exist).
 */
export type ToolsFormResult =
  | { ok: true; edit: SettingsEdit; fields: Record<string, string>; back: string; home: string }
  | { ok: false; reasons: string[]; back: string; typed?: Record<string, string> };

// ---------------------------------------------------------------------------------------------
// The built-in's arguments, from its own schema

/** The part of a JSON Schema node this module reads. */
interface Node {
  type?: unknown; enum?: unknown; items?: unknown; description?: unknown; minimum?: unknown; maximum?: unknown;
  maxLength?: unknown; pattern?: unknown; anyOf?: unknown; oneOf?: unknown; const?: unknown;
}

const isNode = (v: unknown): v is Node => typeof v === 'object' && v !== null && !Array.isArray(v);

/** A long single-line text input becomes a text box above this many characters (or with no limit). */
const SHORT_TEXT_MAX = 200;
/** Each entry of an "array of strings" box, and the JSON box, are bounded (the planner bounds the whole value too). */
const ENTRY_MAX = 1_000;
const JSON_TEXT_MAX = 4_096;

const stringEnum = (s: Node): string[] | null =>
  Array.isArray(s.enum) && s.enum.length > 0 && (s.enum as unknown[]).every((x) => typeof x === 'string') ? (s.enum as string[]) : null;

/** Whether every member of a union is a plain string schema (so the owner can simply type the string). */
function allStrings(list: unknown): boolean {
  return Array.isArray(list) && list.length > 0 && (list as unknown[]).every((m) => isNode(m) && m.type === 'string');
}

/** How `key` of a built-in is entered, from its JSON schema node. */
export function argKind(key: string, s: Node): ToolArgKind {
  if (key === 'account' && s.type === 'string') return 'account';
  if (key === 'accounts' && s.type === 'array') return 'accounts';
  if (stringEnum(s) !== null && (s.type === undefined || s.type === 'string')) return 'enum';
  switch (s.type) {
    case 'boolean': return 'boolean';
    case 'integer': return 'integer';
    case 'number': return 'number';
    case 'string': return (typeof s.maxLength === 'number' && s.maxLength <= SHORT_TEXT_MAX) || (s.maxLength === undefined && typeof s.pattern === 'string') ? 'text' : 'longtext';
    case 'array': return isNode(s.items) && s.items.type === 'string' ? 'lines' : 'json';
    default: break;
  }
  if (allStrings(s.anyOf) || allStrings(s.oneOf)) return 'text';
  return 'json';
}

interface ArgSpec { key: string; required: boolean; node: Node; kind: ToolArgKind }

const argMemo = new Map<string, readonly ArgSpec[]>();

/** The fixable arguments of a category tool, in its schema's order, with how each is entered (memoised per tool). */
function argSpecs(base: CategoryToolName): readonly ArgSpec[] {
  const hit = argMemo.get(base);
  if (hit !== undefined) return hit;
  const tool = categoryTool(base);
  if (tool === undefined) return [];
  const json = baseListingJson(tool);
  const props = isNode(json.properties) ? (json.properties as Record<string, unknown>) : {};
  const required = new Set(Array.isArray(json.required) ? (json.required as unknown[]).filter((x): x is string => typeof x === 'string') : []);
  const blockable = new Set(blockableKeys(base));
  const out = fixableKeys(base).map((key): ArgSpec => {
    const node = isNode(props[key]) ? (props[key] as Node) : {};
    return { key, required: required.has(key) || !blockable.has(key), node, kind: argKind(key, node) };
  });
  argMemo.set(base, out);
  return out;
}

/** The fixed value `v` as the text its input shows (the inverse of the strict conversion below). */
export function valueText(kind: ToolArgKind, v: unknown): string {
  switch (kind) {
    case 'boolean': return v === true ? 'true' : v === false ? 'false' : '';
    case 'integer':
    case 'number': return typeof v === 'number' ? String(v) : '';
    case 'lines':
    case 'accounts': return Array.isArray(v) ? (v as unknown[]).filter((x): x is string => typeof x === 'string').join('\n') : '';
    case 'json': {
      try {
        return JSON.stringify(v) ?? '';
      } catch {
        return '';
      }
    }
    default: return typeof v === 'string' ? v : '';
  }
}

/**
 * The preset form's arguments for a category tool: what each argument is, the tool's own description of it, and how it stands
 * now (`fixed` values and `blocked` keys of an existing preset). `guide`: the "send only to certain people" form (`to` to be
 * fixed, `cc` and `bcc` taken away) for a new preset.
 */
export function toolArgViews(base: CategoryToolName, fixed: Readonly<Record<string, unknown>>, blocked: readonly string[],
  guide: 'send-only-to' | null = null): ToolArgView[] {
  const guided = guide === 'send-only-to' && base === 'mail_send';
  return argSpecs(base).map((a): ToolArgView => {
    const isFixed = Object.hasOwn(fixed, a.key);
    const isBlocked = blocked.includes(a.key) || (guided && !isFixed && (a.key === 'cc' || a.key === 'bcc'));
    const mode = isFixed || (guided && a.key === 'to') ? 'value' : isBlocked ? 'blocked' : 'claude';
    return argView(a, mode, isFixed ? valueText(a.kind, fixed[a.key]) : '');
  });
}

function argView(a: ArgSpec, mode: ToolArgView['mode'], value: string): ToolArgView {
  const n = a.node;
  return {
    key: a.key,
    required: a.required,
    description: typeof n.description === 'string' ? n.description : '',
    kind: a.kind,
    ...(a.kind === 'enum' ? { options: stringEnum(n) ?? [] } : {}),
    ...(typeof n.minimum === 'number' ? { min: n.minimum } : {}),
    ...(typeof n.maximum === 'number' ? { max: n.maximum } : {}),
    ...(typeof n.maxLength === 'number' ? { maxLength: n.maxLength } : {}),
    mode,
    value,
  };
}

/**
 * The preset form's arguments as the owner TYPED them (the `fix.K` and `val.K` fields of a refused form, normalized by this
 * module): the refusal page shows the editor again with these, so nothing typed is lost. A value is shown as typed, converted or
 * not; nothing is stored.
 */
export function toolArgViewsTyped(base: CategoryToolName, fields: Readonly<Record<string, string>>): ToolArgView[] {
  return argSpecs(base).map((a): ToolArgView => {
    const m = Object.hasOwn(fields, `fix.${a.key}`) ? fields[`fix.${a.key}`] : '';
    const mode = m === 'value' ? 'value' : m === 'blocked' ? 'blocked' : 'claude';
    return argView(a, mode, Object.hasOwn(fields, `val.${a.key}`) ? (fields[`val.${a.key}`] ?? '') : '');
  });
}

/**
 * One fixed value as a line of the Tools page and of the confirm page (an argument key is shown separately): a string as
 * written, a number or a yes/no as itself, anything else (a list included) as JSON. A list is NOT joined with commas: the list
 * ["a, b"] (one entry) and ["a","b"] (two) would read the same, and what the passkey approves must tell them apart.
 */
export function fixedValueLine(v: unknown): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  try {
    return JSON.stringify(v) ?? '';
  } catch {
    return '';
  }
}

// ---------------------------------------------------------------------------------------------
// Converting what was typed (strict)

const INTEGER_RE = /^-?(?:0|[1-9][0-9]{0,15})$/;
const NUMBER_RE = /^-?(?:0|[1-9][0-9]{0,15})(?:\.[0-9]{1,15})?$/;

/** A textarea's CRLF (and a lone CR) as LF. The one rewrite the forms make. */
export function lf(s: string): string {
  return s.replace(/\r\n?/g, '\n');
}

type Converted = { ok: true; value: JsonValue } | { ok: false; reason: string };

export const HIDDEN_CHARACTER_REASON = 'the value has a hidden or control character (such as a zero-width space, a tab or a text-direction mark). It would be sent but nobody could see it. Remove it, or retype the value.';
export const EDGE_SPACE_REASON = 'the value starts or ends with a space or an empty line. It would be sent but nobody could see it. Remove it.';

/**
 * Why a fixed TEXT value is refused, or null: any control character (a line feed only where `lineFeed` allows it), format
 * character, invisible or unassigned code point, line or paragraph separator, or a lone surrogate (the owner-text screen's
 * character classes); and leading or trailing whitespace. Refused, never rewritten: a value the owner cannot see is a value the
 * confirm page cannot show.
 */
function fixedTextProblem(s: string, lineFeed: boolean): string | null {
  for (const ch of new Set(s)) {
    if (ch === '\n') {
      if (!lineFeed) return HIDDEN_CHARACTER_REASON;
    } else if (screenOwnerText(`a${ch}a`) === 'character') {
      return HIDDEN_CHARACTER_REASON;
    }
  }
  return s.trim() === s ? null : EDGE_SPACE_REASON;
}

/** The first hidden character problem of any string or key inside a JSON value (a line feed is allowed: JSON shows it as \n). */
function jsonTextProblem(v: unknown, depth = 0): string | null {
  if (typeof v === 'string') return fixedTextProblem(v, true) === HIDDEN_CHARACTER_REASON ? HIDDEN_CHARACTER_REASON : null;
  if (depth > 16 || typeof v !== 'object' || v === null) return null;
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    if (fixedTextProblem(k, true) === HIDDEN_CHARACTER_REASON) return HIDDEN_CHARACTER_REASON;
    const p = jsonTextProblem(x, depth + 1);
    if (p !== null) return p;
  }
  return null;
}

/** The fixed value of one argument from its text (or, for an account list, its entries), by the argument's kind. */
function convert(a: ArgSpec, raw: readonly string[], accounts: ReadonlySet<string>): Converted {
  const k = a.key;
  const bad = (reason: string): Converted => ({ ok: false, reason: `${k}: ${reason}` });
  const text = lf(raw[0] ?? '');
  switch (a.kind) {
    case 'boolean':
      return text === 'true' ? { ok: true, value: true } : text === 'false' ? { ok: true, value: false } : bad('choose yes or no.');
    case 'enum': {
      const options = stringEnum(a.node) ?? [];
      return options.includes(text) ? { ok: true, value: text } : bad('choose one of the listed values.');
    }
    case 'account':
      return accounts.has(text) ? { ok: true, value: text } : bad('choose one of your accounts.');
    case 'accounts': {
      const ids = raw.flatMap((r) => lf(r).split('\n')).filter((x) => x !== '');
      if (ids.length === 0) return bad('tick at least one account.');
      if (new Set(ids).size !== ids.length || ids.some((x) => !accounts.has(x))) return bad('choose from your accounts, each at most once.');
      return { ok: true, value: ids };
    }
    case 'integer':
    case 'number': {
      const t = text.trim();
      if (!(a.kind === 'integer' ? INTEGER_RE : NUMBER_RE).test(t)) return bad(a.kind === 'integer' ? 'enter a whole number, such as 5.' : 'enter a number, such as 2.5.');
      const n = Number(t);
      if (!Number.isFinite(n) || (a.kind === 'integer' && !Number.isSafeInteger(n))) return bad('that number is out of range.');
      if (typeof a.node.minimum === 'number' && n < a.node.minimum) return bad(`enter at least ${a.node.minimum}.`);
      if (typeof a.node.maximum === 'number' && n > a.node.maximum) return bad(`enter at most ${a.node.maximum}.`);
      return { ok: true, value: n };
    }
    case 'lines': {
      const entries = text.split('\n').map((x) => x.trim()).filter((x) => x !== '');
      if (entries.length === 0) return bad('enter at least one entry, one per line.');
      if (entries.some((x) => x.length > ENTRY_MAX)) return bad('an entry is too long. Shorten it.');
      if (entries.some((x) => fixedTextProblem(x, false) !== null)) return bad(HIDDEN_CHARACTER_REASON);
      return { ok: true, value: entries };
    }
    case 'json': {
      const t = text.trim();
      if (t === '') return bad('enter the value as JSON.');
      if (t.length > JSON_TEXT_MAX) return bad('that value is too long. Shorten it.');
      let v: unknown;
      try {
        v = JSON.parse(t) as unknown;
      } catch {
        return bad('that is not valid JSON.');
      }
      if (!isJsonValue(v)) return bad('that is not a plain JSON value.');
      return jsonTextProblem(v) !== null ? bad(HIDDEN_CHARACTER_REASON) : { ok: true, value: v };
    }
    case 'longtext':
    case 'text':
    default: {
      if (text === '') return bad('type a value, or choose another option.');
      const problem = fixedTextProblem(text, a.kind === 'longtext');
      return problem === null ? { ok: true, value: text } : bad(problem);
    }
  }
}

// ---------------------------------------------------------------------------------------------
// The forms

interface Reader {
  /** The one value of a field ('' when absent); a field sent twice marks the form bad. */
  one(name: string): string;
  all(name: string): string[];
  dup: Set<string>;
}

function reader(params: URLSearchParams): Reader {
  const dup = new Set<string>();
  return {
    dup,
    one(name) {
      const all = params.getAll(name);
      if (all.length > 1) dup.add(name);
      return all[0] ?? '';
    },
    all: (name) => params.getAll(name),
  };
}

const fail = (back: string, ...reasons: string[]): ToolsFormResult => ({ ok: false, reasons, back });

/** The preset form: every field read, every argument converted by its kind; the edit and its normalized fields. */
function presetPut(params: URLSearchParams, r: Reader, ctx: ToolsFormContext): ToolsFormResult {
  const base = r.one('builtin');
  const previous = r.one('previous');
  const back = previous !== '' && TOOL_NAME_RE.test(previous) ? presetPath(previous) : isCategoryToolName(base) ? `${NEW_PRESET_PATH}&base=${encodeURIComponent(base)}` : NEW_PRESET_PATH;
  if (!isCategoryToolName(base)) return fail(back, PRESET_BASE_REASON);
  const name = r.one('name').trim();
  const description = lf(r.one('description'));
  const reasons: string[] = [];
  if (!TOOL_NAME_RE.test(name)) reasons.push(NAME_REASON);
  if (previous !== '' && !TOOL_NAME_RE.test(previous)) reasons.push(PRESET_GONE_REASON);
  const specs = argSpecs(base);
  const known = new Set(specs.map((a) => a.key));
  // One preset per form, and only the built-in's own arguments: a stray argument is refused, never ignored.
  for (const key of new Set(params.keys())) {
    const m = /^(?:fix|val)\.(.*)$/.exec(key);
    if (m !== null && !known.has(m[1] ?? '')) reasons.push('The form names an argument this tool does not have. Reload the page and try again.');
  }
  const accounts = new Set(ctx.accounts);
  const fixed: Record<string, JsonValue> = {};
  const blocked: string[] = [];
  const fields: Record<string, string> = { edit: 'preset-put', previous, builtin: base, name, description };
  // What was typed, for the refusal page (the editor shown again): the same fields, and each argument's text as typed.
  const echo: Record<string, string> = { ...fields };
  for (const a of specs) {
    const mode = r.one(`fix.${a.key}`);
    const typed = a.kind === 'accounts' ? r.all(`val.${a.key}`) : [r.one(`val.${a.key}`)];
    const anyTyped = typed.some((t) => lf(t).trim() !== '');
    if (mode === 'value' || mode === 'blocked') echo[`fix.${a.key}`] = mode;
    if (anyTyped) echo[`val.${a.key}`] = a.kind === 'accounts' ? typed.flatMap((t) => lf(t).split('\n')).filter((x) => x !== '').join('\n') : lf(typed[0] ?? '');
    if (mode !== '' && mode !== 'value' && mode !== 'blocked') { reasons.push(`${a.key}: choose who decides this argument.`); continue; }
    if (mode === '') {
      // A value typed for an argument Claude is to set is a contradiction: refused, never quietly dropped.
      if (anyTyped) reasons.push(`${a.key}: you entered a value but chose “Claude sets this”. Choose “Fixed to…”, or clear the value.`);
      continue;
    }
    if (mode === 'blocked') {
      if (a.required) { reasons.push(`${a.key}: the tool needs this argument, so it cannot be taken away. Let Claude set it, or fix it to a value.`); continue; }
      if (anyTyped) { reasons.push(`${a.key}: you entered a value but chose “Claude cannot set this”. Choose “Fixed to…”, or clear the value.`); continue; }
      blocked.push(a.key);
      fields[`fix.${a.key}`] = 'blocked';
      continue;
    }
    const c = convert(a, typed, accounts);
    if (!c.ok) { reasons.push(c.reason); continue; }
    Object.defineProperty(fixed, a.key, { value: c.value, enumerable: true, writable: true, configurable: true });
    fields[`fix.${a.key}`] = 'value';
    fields[`val.${a.key}`] = valueText(a.kind, c.value);
  }
  if (Object.keys(fixed).length + blocked.length === 0) reasons.push('Fix or take away at least one argument, or the preset would be the built-in tool itself.');
  if (r.dup.size > 0) return fail(back, DUPLICATE_REASON);
  if (reasons.length > 0) return { ok: false, reasons: [...new Set(reasons)], back, typed: echo };
  return {
    ok: true,
    edit: { kind: 'preset.put', name, ...(previous !== '' ? { previous } : {}), preset: { base, description, fixed, blocked } },
    fields, back, home: `${TOOLS_PATH}?saved=${encodeURIComponent(name)}`,
  };
}

/**
 * The edit of a tool or preset form posted to the plan or the apply step: null when `edit` is not one of the tool and preset
 * forms. Reads only the fields the edit names (plus, for a preset, its own arguments' fields).
 */
export function parseToolsEdit(edit: string, params: URLSearchParams, ctx: ToolsFormContext): ToolsFormResult | null {
  if (!isToolsEdit(edit)) return null;
  const r = reader(params);
  let out: ToolsFormResult;
  switch (edit) {
    case 'preset-put':
      out = presetPut(params, r, ctx);
      break;
    case 'preset-remove': {
      const name = r.one('name');
      out = TOOL_NAME_RE.test(name)
        ? { ok: true, edit: { kind: 'preset.remove', name }, fields: { edit, name }, back: TOOLS_PATH, home: TOOLS_PATH }
        : fail(TOOLS_PATH, PRESET_GONE_REASON);
      break;
    }
    default: {
      const base = r.one('builtin');
      if (!isBuiltinToolName(base) || catalogTool(base) === undefined) { out = fail(TOOLS_PATH, TOOL_REASON); break; }
      const back = toolPath(base);
      const b: BuiltinToolName = base;
      if (edit === 'tool-rename') {
        const name = r.one('name').trim();
        out = TOOL_NAME_RE.test(name)
          ? { ok: true, edit: { kind: 'tool.set', base: b, name }, fields: { edit, builtin: base, name }, back, home: TOOLS_PATH }
          : { ok: false, reasons: [NAME_REASON], back, typed: { edit, builtin: base, name } };
      } else if (edit === 'tool-describe') {
        const description = lf(r.one('description'));
        out = { ok: true, edit: { kind: 'tool.set', base: b, description }, fields: { edit, builtin: base, description }, back, home: TOOLS_PATH };
      } else if (edit === 'tool-hide') {
        out = { ok: true, edit: { kind: 'tool.set', base: b, hidden: true }, fields: { edit, builtin: base }, back, home: TOOLS_PATH };
      } else if (edit === 'tool-show') {
        out = { ok: true, edit: { kind: 'tool.set', base: b, hidden: false }, fields: { edit, builtin: base }, back, home: TOOLS_PATH };
      } else {
        out = { ok: true, edit: { kind: 'tool.set', base: b, name: null, description: null }, fields: { edit, builtin: base }, back, home: TOOLS_PATH };
      }
    }
  }
  if (r.dup.size > 0) return fail(out.back, DUPLICATE_REASON);
  return out;
}
