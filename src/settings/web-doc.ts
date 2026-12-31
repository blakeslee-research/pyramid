// The `web` section of the settings document (Run 2, S4): the owner defines tools that call another web service with a
// stored key. This module holds the section's types, every bound, the validation of one definition (webToolProblem), the
// structural parse (parseWebSection) and the placeholder scan. Pure: no I/O, no clock, nothing at load beyond constants.
//
// IMPORT RULE. Like ./tools-doc: no other settings module apart from ./canonical and ./tools-doc (src/settings/doc.ts imports
// this one at load), nothing from src/gateway or src/mcp.
//
// STORED AS `sections.web = { minReader: 1, items: WebItems }`; the minReader stays 1 forever.
//
// WHAT A STORED SECTION MEANS:
//  - MISSING: no web tools;
//  - PRESENT BUT UNREADABLE (the shell, a member of `items`, the daily limit, more than WEB_MAX_TOOLS entries, more than
//    MAX_WEB_SECTION_BYTES, `minReader` > 1): FAIL_CLOSED_WEB, no web tools, plus `settings_section_unreadable`;
//  - ONE BAD ENTRY (webToolProblem, an id outside the grammar, a name another tool has) is dropped on its own
//    (`web_tool_dropped`): Claude never sees it, it stays stored and can be removed (web.remove).
//
// SECURITY. The model never supplies the host, scheme, port, method, path template or a header name: all of them are fixed
// here by the owner. A placeholder `{arg}` is always a WHOLE path segment, query value, header value or JSON string value,
// never part of a longer text, never a name, never in the host; each has exactly one declared argument and every argument
// is used exactly once. The key itself is never in the document, only its reference (keyRef).
import { checkWebHost, webHeaderNameProblem, type WebHostProblem } from '../core/owner-host';
import { canonicalJson, utf8Bytes } from './canonical';
import type { SettingsProblem } from './doc';
import {
  isBuiltinToolName, isJsonValue, isPrototypeMemberName, isToolName, screenOwnerText, toolDescriptionProblem,
  type JsonValue, type OwnerTextRefusal,
} from './tools-doc';

export { WEB_DENIED_HEADERS, WEB_DENIED_HEADER_PREFIXES, WEB_DENIED_HOSTS, webHeaderNameProblem } from '../core/owner-host';

// ---------------------------------------------------------------------------------------------
// The two owner choices (each in this ONE place)

/** The methods a web tool may use. */
export const WEB_METHODS = Object.freeze(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const);
export type WebMethod = (typeof WEB_METHODS)[number];
/** Calls a UTC day a new web tool starts with (null would be: no daily limit). */
export const WEB_DEFAULT_DAILY_LIMIT: number | null = 100;
/** Calls a UTC day of all web tools together, until the owner changes it (null would be: no limit). */
export const WEB_DEFAULT_GLOBAL_DAILY: number | null = 1_000;

// ---------------------------------------------------------------------------------------------
// Bounds

/** The `web` section's minReader, forever. */
export const WEB_MIN_READER = 1;
/** UTF-8 bytes of the canonical JSON of the whole section: 96 KiB, also its budget (SECTION_BUDGETS). */
export const MAX_WEB_SECTION_BYTES = 98_304;
export const WEB_MAX_TOOLS = 32;
/** A web tool's id: `w_` and 10 of [a-z0-9]; made by the panel when the new-tool form is rendered, never changed. */
export const WEB_TOOL_ID_RE = /^w_[a-z0-9]{10}$/;
/** The methods that may have a JSON body. */
export const WEB_BODY_METHODS: readonly WebMethod[] = Object.freeze(['POST', 'PUT', 'PATCH'] as const);
/** The methods whose effect is always 'change'. */
export const WEB_CHANGE_METHODS: readonly WebMethod[] = Object.freeze(['PUT', 'PATCH', 'DELETE'] as const);
/** The path template, in characters, and its segments. */
export const WEB_MAX_PATH = 1_024;
export const WEB_MAX_PATH_SEGMENTS = 32;
export const WEB_MAX_QUERY = 16;
export const WEB_MAX_HEADERS = 8;
/** A query name (1 to 100 characters) and a fixed query value (0 to 500). */
export const WEB_MAX_QUERY_NAME = 100;
export const WEB_MAX_QUERY_VALUE = 500;
/** A fixed header value: 1 to 500 printable ASCII characters. */
export const WEB_MAX_HEADER_VALUE = 500;
/** UTF-8 bytes of the canonical JSON of the body template, and how deep its objects and arrays nest (the root is 1). */
export const WEB_MAX_BODY_BYTES = 2_048;
export const WEB_MAX_BODY_DEPTH = 8;
export const WEB_MAX_ARGS = 12;
export const WEB_ARG_KEY_RE = /^[a-z][a-zA-Z0-9_]{0,31}$/;
/** An argument's description: 1 to 200 characters, screened like a tool description. */
export const WEB_MAX_ARG_DESCRIPTION = 200;
export const WEB_TEXT_FORMATS = Object.freeze(['any', 'word', 'digits', 'date'] as const);
export type WebTextFormat = (typeof WEB_TEXT_FORMATS)[number];
export const WEB_DEFAULT_TEXT_LENGTH = 200;
export const WEB_MAX_TEXT_LENGTH = 2_000;
export const WEB_MAX_CHOICES = 50;
export const WEB_MAX_CHOICE = 200;
/** All choices of one argument together, in characters. */
export const WEB_MAX_CHOICE_TOTAL = 1_000;
/** A Basic user name: 1 to 256 printable ASCII characters, no space, no colon. */
export const WEB_USERNAME_RE = /^[!-9;-~]{1,256}$/;
export const WEB_MAX_DAILY_LIMIT = 10_000;
/** The highest daily limit of all web tools together (WEB_MAX_TOOLS tools at WEB_MAX_DAILY_LIMIT each). */
export const WEB_MAX_GLOBAL_DAILY = 320_000;
export const WEB_MIN_PER_MINUTE = 1;
export const WEB_MAX_PER_MINUTE = 60;
export const WEB_DEFAULT_PER_MINUTE = 10;
export const WEB_MIN_MAX_CHARS = 2_000;
export const WEB_MAX_MAX_CHARS = 64_000;
export const WEB_DEFAULT_MAX_CHARS = 20_000;

// ---------------------------------------------------------------------------------------------
// Types

/** How the stored key is sent. `bearer`: Authorization: Bearer <key>. `basic`: Authorization: Basic (username, key).
 *  `header`: a header of this name with the key as its value. `query`: a query pair of this name. `none`: no key. */
export type WebAuth =
  | { kind: 'none' }
  | { kind: 'bearer' }
  | { kind: 'basic'; username: string }
  | { kind: 'header'; name: string }
  | { kind: 'query'; name: string };

/** One value Claude may supply. `key` is the placeholder's name; `description` is what Claude reads about it. */
export type WebArg = { key: string; description: string; required: boolean } & (
  /** Free text up to maxLength; `word`: letters, digits, `-` and `_`; `digits`: 0-9; `date`: YYYY-MM-DD. */
  | { type: 'text'; maxLength: number; format: WebTextFormat }
  | { type: 'choice'; choices: string[] }
  /** Both bounds inclusive; for `integer` both are integers. */
  | { type: 'integer' | 'number'; min: number; max: number }
  | { type: 'boolean' }
);

/** A fixed query pair or header; `value` is literal text, or exactly `{arg}`. */
export interface WebPair { name: string; value: string }

/** One web tool as stored under its id. */
export interface WebToolDef {
  /** The tool name Claude calls (isToolName; no other tool has it). */
  name: string;
  /** The owner's description (toolDescriptionProblem). */
  description: string;
  enabled: boolean;
  /** GET and POST: the owner's choice; PUT, PATCH and DELETE: always 'change'. */
  effect: 'read' | 'change';
  method: WebMethod;
  /** A bare lowercase DNS name (checkWebHost). */
  host: string;
  /** The path template: `/`, or `/seg/{arg}/seg`; literal segments are already percent-encoded and sent as they are. */
  path: string;
  query: WebPair[];
  headers: WebPair[];
  /** The body template: a JSON object or array, or null for no body. A string that is exactly `{arg}` is a placeholder. */
  body: JsonValue;
  args: WebArg[];
  auth: WebAuth;
  /** The sealed key's name (webKeyRefOf in src/core/secrets.ts), or null when `auth.kind` is 'none'. Only the planner sets it. */
  keyRef: string | null;
  /** Calls a UTC day, 0 to 10,000; null: no daily limit of its own. */
  dailyLimit: number | null;
  /** Calls a minute, 1 to 60. */
  perMinute: number;
  /** The characters of an answer Claude gets at most, 2,000 to 64,000. */
  maxChars: number;
}

/** A definition with its id. */
export interface WebTool extends WebToolDef { id: string }

/** The section's items as stored. `dailyCalls`: calls a UTC day of all web tools together, null: no limit. */
export interface WebItems { tools: Record<string, WebToolDef>; dailyCalls: number | null }

/**
 * The validated section (SettingsView.web), deep-frozen. `tools`: every valid tool, switched-off ones INCLUDED, sorted by
 * name; dropped entries are not in it (droppedWebTools in ./validate names them). `failClosed`: the stored section could not be
 * read, or the store was unavailable; then there are no tools.
 */
export interface WebView {
  readonly tools: readonly WebTool[];
  readonly dailyCalls: number | null;
  readonly failClosed: boolean;
}

/** The section's fail-closed default: no web tools. */
export const FAIL_CLOSED_WEB: WebView = Object.freeze({ tools: Object.freeze([]) as readonly WebTool[], dailyCalls: 0, failClosed: true });

/** The members of a WebToolDef a problem may name. For one entry of a list: `query/<n>`, `headers/<n>` (n from 0) and
 *  `args/<key>` (`args/#<n>` when the key itself is wrong). '' is the definition as a whole. */
export type WebField = '' | keyof WebToolDef | `query/${number}` | `headers/${number}` | `args/${string}`;

/** Why a definition is refused (a code, never a value). */
export type WebReason =
  /** Not the expected shape: a missing, extra or wrongly typed member. */
  | 'shape'
  | 'out_of_range' | 'too_many' | 'too_long' | 'duplicate'
  | 'name_invalid' | 'name_taken'
  | WebHostProblem | 'header_invalid' | 'header_denied'
  /** `effect` 'read' with PUT, PATCH or DELETE. */
  | 'effect_method'
  | 'path_invalid'
  /** A character that cannot be sent there (a control character; non-ASCII in a header). */
  | 'character'
  /** `{arg}` inside a longer text, or a brace that is not a placeholder. */
  | 'placeholder_partial'
  /** A placeholder in a query, header or JSON object NAME. */
  | 'placeholder_in_name'
  /** A placeholder without a declared argument (`args/<key>`: the panel offers a row for it). */
  | 'placeholder_undeclared'
  /** The same placeholder twice. */
  | 'placeholder_repeated'
  /** A declared argument no placeholder uses. */
  | 'arg_unused'
  /** An argument that must be required (in the path, or an element of a JSON array) and is not. */
  | 'arg_must_be_required'
  /** A body with GET or DELETE. */
  | 'body_method'
  | 'body_too_deep'
  /** `auth` needs a key and none is stored for this host; or a key reference where none belongs. */
  | 'key_ref'
  /** The owner-text screen (description, an argument's description, a choice). */
  | OwnerTextRefusal;

export interface WebToolProblem { field: WebField; reason: WebReason }

export type WebPlace = 'path' | 'query' | 'header' | 'body';
/** One placeholder of a definition and where it stands. */
export interface WebPlaceholder { key: string; at: WebPlace }

// ---------------------------------------------------------------------------------------------
// Placeholders

/** A whole-value placeholder: exactly `{arg}`. */
const WHOLE_PLACEHOLDER_RE = /^\{([a-z][a-zA-Z0-9_]{0,31})\}$/;
/** Anything that reads like a placeholder inside a longer text (`x{arg}`, `{Arg}`). */
const LOOKS_LIKE_PLACEHOLDER_RE = /\{[A-Za-z_][A-Za-z0-9_]*\}/;
const BRACE_RE = /[{}]/;

/** The argument a template value stands for when it is exactly `{arg}`, else null (then it is literal text). The one
 *  definition of a placeholder: the request builder uses it too. */
export function placeholderKey(value: unknown): string | null {
  return typeof value === 'string' ? WHOLE_PLACEHOLDER_RE.exec(value)?.[1] ?? null : null;
}

/** The segments of a path template (`/v1/{city}` gives `v1`, `{city}`; `/` gives one empty segment). */
export function pathSegments(path: string): string[] {
  return path.slice(1).split('/');
}

/** `element`: the placeholder is an element of a JSON array, so it cannot be left out. */
interface Found extends WebPlaceholder { element: boolean }

function findInBody(v: unknown, element: boolean, depth: number, out: Found[]): void {
  if (depth > WEB_MAX_BODY_DEPTH + 1) return;
  const key = placeholderKey(v);
  if (key !== null) { out.push({ key, at: 'body', element }); return; }
  if (Array.isArray(v)) { for (const x of Array.from(v as unknown[])) findInBody(x, true, depth + 1, out); return; }
  if (isPlain(v)) for (const k of Object.keys(v)) findInBody(v[k], false, depth + 1, out);
}

function findPlaceholders(def: { readonly path?: unknown; readonly query?: unknown; readonly headers?: unknown; readonly body?: unknown }): Found[] {
  const out: Found[] = [];
  const add = (v: unknown, at: WebPlace): void => {
    const key = placeholderKey(v);
    if (key !== null) out.push({ key, at, element: false });
  };
  if (typeof def.path === 'string') for (const s of pathSegments(def.path)) add(s, 'path');
  for (const [list, at] of [[def.query, 'query'], [def.headers, 'header']] as const) {
    if (Array.isArray(list)) for (const p of Array.from(list as unknown[])) if (isPlain(p)) add(p.value, at);
  }
  findInBody(def.body, false, 0, out);
  return out;
}

/** Every placeholder of the definition in the order path, query, headers, body, repeats included. Total: a draft that does
 *  not pass webToolProblem (a placeholder without a row) gives what can be read of it. */
export function placeholdersOf(def: { readonly path?: unknown; readonly query?: unknown; readonly headers?: unknown; readonly body?: unknown }): readonly WebPlaceholder[] {
  return findPlaceholders(def).map(({ key, at }) => ({ key, at }));
}

// ---------------------------------------------------------------------------------------------
// The validation of one definition

function isPlain(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/** Whether `o` has exactly the members `keys` (none undefined, none extra). */
function exactKeys(o: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k) && o[k] !== undefined);
}

function inRange(v: unknown, min: number, max: number): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;
}

/** Whether `v` may be a tool's own daily limit. */
export function isWebDailyLimit(v: unknown): v is number | null {
  return v === null || inRange(v, 0, WEB_MAX_DAILY_LIMIT);
}
/** Whether `v` may be the daily limit of all web tools together. */
export function isWebGlobalDaily(v: unknown): v is number | null {
  return v === null || inRange(v, 0, WEB_MAX_GLOBAL_DAILY);
}
export function isWebId(v: unknown): v is string {
  return typeof v === 'string' && WEB_TOOL_ID_RE.test(v);
}

/** Controls, format characters, lone surrogates, line and paragraph separators. */
const UNSENDABLE_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
/** A literal path segment, already percent-encoded: RFC 3986 pchar, which the URL parser leaves as it is. */
const LITERAL_SEGMENT_RE = /^(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})+$/;
const HEADER_VALUE_RE = /^[\x20-\x7e]+$/;
/** The largest bound of a number argument (beyond it a double is not exact). */
const MAX_NUMBER = Number.MAX_SAFE_INTEGER;
/** The sealed key's name, `tool:<id>:<first 12 hex of sha256(host)>` (webKeyRefOf). */
const KEY_REF_RE = /^tool:(w_[a-z0-9]{10}):[0-9a-f]{12}$/;

/** Whether `ref` has the key-reference form and names the tool `id` (the host part is checked where the key is opened). */
export function webKeyRefNames(ref: unknown, id: string): boolean {
  return typeof ref === 'string' && KEY_REF_RE.exec(ref)?.[1] === id;
}

function pathProblem(path: unknown): WebReason | null {
  if (typeof path !== 'string') return 'shape';
  if (path.length > WEB_MAX_PATH) return 'too_long';
  if (!path.startsWith('/')) return 'path_invalid';
  const segs = pathSegments(path);
  if (segs.length > WEB_MAX_PATH_SEGMENTS) return 'too_many';
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!;
    if (s === '') {
      if (i === segs.length - 1) continue;   // the root, or a trailing slash
      return 'path_invalid';
    }
    if (placeholderKey(s) !== null) continue;
    if (BRACE_RE.test(s)) return 'placeholder_partial';
    if (!LITERAL_SEGMENT_RE.test(s)) return 'path_invalid';
    // `.` and `..`, also written %2e: the URL parser would resolve them.
    if (/^\.{1,2}$/.test(s.replace(/%2e/gi, '.'))) return 'path_invalid';
  }
  return null;
}

function queryNameProblem(name: unknown): WebReason | null {
  if (typeof name !== 'string' || name === '') return 'shape';
  if (name.length > WEB_MAX_QUERY_NAME) return 'too_long';
  if (BRACE_RE.test(name)) return 'placeholder_in_name';
  return UNSENDABLE_RE.test(name) ? 'character' : null;
}

function queryProblem(query: unknown): WebToolProblem | null {
  if (!Array.isArray(query)) return { field: 'query', reason: 'shape' };
  const l = Array.from(query as unknown[]);
  if (l.length > WEB_MAX_QUERY) return { field: 'query', reason: 'too_many' };
  for (let i = 0; i < l.length; i++) {
    const p = l[i];
    const bad = (reason: WebReason): WebToolProblem => ({ field: `query/${i}`, reason });
    if (!isPlain(p) || !exactKeys(p, ['name', 'value']) || typeof p.value !== 'string') return bad('shape');
    const n = queryNameProblem(p.name);
    if (n !== null) return bad(n);
    if (placeholderKey(p.value) !== null) continue;
    if (p.value.length > WEB_MAX_QUERY_VALUE) return bad('too_long');
    if (BRACE_RE.test(p.value)) return bad('placeholder_partial');
    if (UNSENDABLE_RE.test(p.value)) return bad('character');
  }
  return null;
}

function headersProblem(headers: unknown): WebToolProblem | null {
  if (!Array.isArray(headers)) return { field: 'headers', reason: 'shape' };
  const l = Array.from(headers as unknown[]);
  if (l.length > WEB_MAX_HEADERS) return { field: 'headers', reason: 'too_many' };
  const seen = new Set<string>();
  for (let i = 0; i < l.length; i++) {
    const p = l[i];
    const bad = (reason: WebReason): WebToolProblem => ({ field: `headers/${i}`, reason });
    if (!isPlain(p) || !exactKeys(p, ['name', 'value']) || typeof p.name !== 'string' || typeof p.value !== 'string') return bad('shape');
    if (BRACE_RE.test(p.name)) return bad('placeholder_in_name');
    const n = webHeaderNameProblem(p.name);
    if (n !== null) return bad(n);
    if (seen.has(p.name.toLowerCase())) return bad('duplicate');
    seen.add(p.name.toLowerCase());
    if (placeholderKey(p.value) !== null) continue;
    if (p.value === '') return bad('shape');
    if (p.value.length > WEB_MAX_HEADER_VALUE) return bad('too_long');
    if (BRACE_RE.test(p.value)) return bad('placeholder_partial');
    if (!HEADER_VALUE_RE.test(p.value) || p.value.trim() !== p.value) return bad('character');
  }
  return null;
}

/** The names and strings of a body: no placeholder in a name, none inside a longer text. Other braces are literal text (a
 *  GraphQL query). `depth` counts objects and arrays, the root being 1. */
function bodyNodeProblem(v: JsonValue, depth: number): WebReason | null {
  if (typeof v === 'string') {
    return placeholderKey(v) === null && LOOKS_LIKE_PLACEHOLDER_RE.test(v) ? 'placeholder_partial' : null;
  }
  if (v === null || typeof v !== 'object') return null;
  if (depth > WEB_MAX_BODY_DEPTH) return 'body_too_deep';
  for (const k of Object.keys(v)) {
    if (!Array.isArray(v)) {
      if (k === '__proto__') return 'name_invalid';
      if (LOOKS_LIKE_PLACEHOLDER_RE.test(k)) return 'placeholder_in_name';
    }
    const why = bodyNodeProblem((v as Record<string, JsonValue>)[k]!, depth + 1);
    if (why !== null) return why;
  }
  return null;
}

function bodyProblem(body: unknown, method: WebMethod): WebReason | null {
  if (body === null) return null;
  if (!WEB_BODY_METHODS.includes(method)) return 'body_method';
  if (typeof body !== 'object') return 'shape';
  if (!isJsonValue(body)) return 'shape';
  const why = bodyNodeProblem(body, 1);
  if (why !== null) return why;
  return utf8Bytes(canonicalJson(body)) > WEB_MAX_BODY_BYTES ? 'too_long' : null;
}

function argProblem(a: Record<string, unknown>): WebReason | null {
  const base = ['key', 'description', 'required', 'type'];
  if (typeof a.required !== 'boolean') return 'shape';
  if (typeof a.description !== 'string') return 'not_text';
  if (a.description === '') return 'empty';
  if (a.description.length > WEB_MAX_ARG_DESCRIPTION) return 'too_long';
  const screened = screenOwnerText(a.description);
  if (screened !== null) return screened;
  switch (a.type) {
    case 'text':
      if (!exactKeys(a, [...base, 'maxLength', 'format'])) return 'shape';
      if (!(WEB_TEXT_FORMATS as readonly unknown[]).includes(a.format)) return 'shape';
      return inRange(a.maxLength, 1, WEB_MAX_TEXT_LENGTH) ? null : 'out_of_range';
    case 'choice': {
      if (!exactKeys(a, [...base, 'choices']) || !Array.isArray(a.choices)) return 'shape';
      const l = Array.from(a.choices as unknown[]);
      if (l.length < 1) return 'shape';
      if (l.length > WEB_MAX_CHOICES) return 'too_many';
      let total = 0;
      for (const c of l) {
        if (typeof c !== 'string') return 'not_text';
        if (c === '') return 'empty';
        if (c.length > WEB_MAX_CHOICE) return 'too_long';
        if (c.includes('\n')) return 'character';
        const why = screenOwnerText(c);
        if (why !== null) return why;
        total += c.length;
      }
      if (total > WEB_MAX_CHOICE_TOTAL) return 'too_long';
      return new Set(l).size === l.length ? null : 'duplicate';
    }
    case 'integer':
    case 'number': {
      if (!exactKeys(a, [...base, 'min', 'max'])) return 'shape';
      const { min, max } = a;
      if (typeof min !== 'number' || typeof max !== 'number' || !Number.isFinite(min) || !Number.isFinite(max)) return 'shape';
      if (a.type === 'integer' && !(Number.isInteger(min) && Number.isInteger(max))) return 'shape';
      return min <= max && Math.abs(min) <= MAX_NUMBER && Math.abs(max) <= MAX_NUMBER ? null : 'out_of_range';
    }
    case 'boolean':
      return exactKeys(a, base) ? null : 'shape';
    default:
      return 'shape';
  }
}

function argsProblem(args: unknown): WebToolProblem | null {
  if (!Array.isArray(args)) return { field: 'args', reason: 'shape' };
  const l = Array.from(args as unknown[]);
  if (l.length > WEB_MAX_ARGS) return { field: 'args', reason: 'too_many' };
  const seen = new Set<string>();
  for (let i = 0; i < l.length; i++) {
    const a = l[i];
    if (!isPlain(a)) return { field: `args/#${i}`, reason: 'shape' };
    const key = a.key;
    // `idempotencyKey` is the change tools' own retry key; a member of Object.prototype cannot be a schema key safely.
    if (typeof key !== 'string' || !WEB_ARG_KEY_RE.test(key) || isPrototypeMemberName(key) || key === 'idempotencyKey') {
      return { field: `args/#${i}`, reason: 'name_invalid' };
    }
    if (seen.has(key)) return { field: `args/${key}`, reason: 'duplicate' };
    seen.add(key);
    const why = argProblem(a);
    if (why !== null) return { field: `args/${key}`, reason: why };
  }
  return null;
}

/** Whether a choice can be sent at `at` (the same rule the request builder applies to a value). */
function choiceFits(c: string, at: WebPlace): boolean {
  if (at === 'path') return c !== '.' && c !== '..' && !/[\/\\%]/.test(c) && !UNSENDABLE_RE.test(c);
  return at !== 'header' || HEADER_VALUE_RE.test(c);
}

/** One placeholder per argument and one argument per placeholder; required where a value cannot be left out. */
function matchProblem(def: Record<string, unknown>): WebToolProblem | null {
  const args = new Map<string, WebArg>();
  for (const a of def.args as WebArg[]) args.set(a.key, a);
  const used = new Set<string>();
  for (const p of findPlaceholders(def)) {
    const field: WebField = `args/${p.key}`;
    const a = args.get(p.key);
    if (a === undefined) return { field, reason: 'placeholder_undeclared' };
    if (used.has(p.key)) return { field, reason: 'placeholder_repeated' };
    used.add(p.key);
    if (!a.required && (p.at === 'path' || p.element)) return { field, reason: 'arg_must_be_required' };
    if (a.type === 'choice' && !a.choices.every((c) => choiceFits(c, p.at))) return { field, reason: 'character' };
  }
  for (const k of args.keys()) if (!used.has(k)) return { field: `args/${k}`, reason: 'arg_unused' };
  return null;
}

function authProblem(auth: unknown, query: readonly WebPair[], headers: readonly WebPair[]): WebReason | null {
  if (!isPlain(auth)) return 'shape';
  switch (auth.kind) {
    case 'none':
    case 'bearer':
      return exactKeys(auth, ['kind']) ? null : 'shape';
    case 'basic':
      if (!exactKeys(auth, ['kind', 'username']) || typeof auth.username !== 'string') return 'shape';
      return WEB_USERNAME_RE.test(auth.username) ? null : 'name_invalid';
    case 'header': {
      if (!exactKeys(auth, ['kind', 'name'])) return 'shape';
      const why = webHeaderNameProblem(auth.name);
      if (why !== null) return why;
      const name = (auth.name as string).toLowerCase();
      return headers.some((h) => h.name.toLowerCase() === name) ? 'duplicate' : null;
    }
    case 'query': {
      if (!exactKeys(auth, ['kind', 'name'])) return 'shape';
      return queryNameProblem(auth.name) ?? (query.some((q) => q.name === auth.name) ? 'duplicate' : null);
    }
    default:
      return 'shape';
  }
}

const DEF_KEYS: readonly (keyof WebToolDef)[] = Object.freeze([
  'name', 'description', 'enabled', 'effect', 'method', 'host', 'path', 'query', 'headers', 'body', 'args', 'auth', 'keyRef',
  'dailyLimit', 'perMinute', 'maxChars',
] as const);

/** Whether `k` is a member of WebToolDef. */
export function isWebToolMember(k: string): k is keyof WebToolDef {
  return (DEF_KEYS as readonly string[]).includes(k);
}

/**
 * The first thing wrong with a definition, or null when it may be stored and run. `publicHostname`: the gateway's own name
 * (Config.hostname), which a web tool may not call; '' leaves that part out (the read-time validation). Names other tools
 * have are not its business (parseWebSection, applyWebEdit), nor whether the key reference names the tool. Never throws for
 * JSON input; no value is in the answer.
 */
export function webToolProblem(def: unknown, publicHostname: string): WebToolProblem | null {
  if (!isPlain(def)) return { field: '', reason: 'shape' };
  for (const k of DEF_KEYS) if (!Object.hasOwn(def, k) || def[k] === undefined) return { field: k, reason: 'shape' };
  if (Object.keys(def).length !== DEF_KEYS.length) return { field: '', reason: 'shape' };
  if (!isToolName(def.name)) return { field: 'name', reason: 'name_invalid' };
  if (isBuiltinToolName(def.name)) return { field: 'name', reason: 'name_taken' };
  const text = toolDescriptionProblem(def.description);
  if (text !== null) return { field: 'description', reason: text };
  if (typeof def.enabled !== 'boolean') return { field: 'enabled', reason: 'shape' };
  if (def.effect !== 'read' && def.effect !== 'change') return { field: 'effect', reason: 'shape' };
  if (!(WEB_METHODS as readonly unknown[]).includes(def.method)) return { field: 'method', reason: 'shape' };
  const method = def.method as WebMethod;
  if (def.effect === 'read' && WEB_CHANGE_METHODS.includes(method)) return { field: 'effect', reason: 'effect_method' };
  const host = checkWebHost(def.host, publicHostname);
  if (host !== null) return { field: 'host', reason: host };
  const path = pathProblem(def.path);
  if (path !== null) return { field: 'path', reason: path };
  const list = queryProblem(def.query) ?? headersProblem(def.headers);
  if (list !== null) return list;
  const body = bodyProblem(def.body, method);
  if (body !== null) return { field: 'body', reason: body };
  const args = argsProblem(def.args) ?? matchProblem(def);
  if (args !== null) return args;
  const auth = authProblem(def.auth, def.query as WebPair[], def.headers as WebPair[]);
  if (auth !== null) return { field: 'auth', reason: auth };
  const keyless = (def.auth as WebAuth).kind === 'none';
  if (keyless ? def.keyRef !== null : typeof def.keyRef !== 'string' || !KEY_REF_RE.test(def.keyRef)) return { field: 'keyRef', reason: 'key_ref' };
  if (!isWebDailyLimit(def.dailyLimit)) return { field: 'dailyLimit', reason: 'out_of_range' };
  if (!inRange(def.perMinute, WEB_MIN_PER_MINUTE, WEB_MAX_PER_MINUTE)) return { field: 'perMinute', reason: 'out_of_range' };
  if (!inRange(def.maxChars, WEB_MIN_MAX_CHARS, WEB_MAX_MAX_CHARS)) return { field: 'maxChars', reason: 'out_of_range' };
  return null;
}

// ---------------------------------------------------------------------------------------------
// The section

/** The raw `items` as an object of entries by id and the daily limit, or null when the section cannot be read at all. */
export function webItemsShape(items: unknown): { tools: Record<string, unknown>; dailyCalls: number | null } | null {
  if (!isPlain(items) || !exactKeys(items, ['tools', 'dailyCalls']) || !isPlain(items.tools) || !isWebGlobalDaily(items.dailyCalls)) return null;
  return { tools: items.tools, dailyCalls: items.dailyCalls };
}

/** Every name a stored web tool has, dropped entries included, read leniently from raw `items` (whatever they are): the
 *  names no other tool may take. */
export function storedWebNames(items: unknown): Set<string> {
  const out = new Set<string>();
  if (!isPlain(items) || !isPlain(items.tools)) return out;
  for (const id of Object.keys(items.tools)) {
    const e = items.tools[id];
    if (isPlain(e) && typeof e.name === 'string') out.add(e.name);
  }
  return out;
}

function freezeDeep<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const k of Object.keys(v)) freezeDeep((v as Record<string, unknown>)[k]);
  }
  return v;
}

/** An id a problem may show: every id of the grammar, and any other short plain one (so its entry can still be removed). */
const SHOWABLE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * A stored `web` section (the whole shell `sec`, already known to have a readable shell, and its `items`): the view, or null
 * when unreadable (see the header). `reserved`: the names of all other tools (reservedToolNames in ./tools-doc). Each entry
 * that fails is left out with one `web_tool_dropped{section:'web', webTool: <id>, field, reason}`; two web tools with one
 * name are both left out. Problems are pushed only when the section is readable.
 */
export function parseWebSection(sec: unknown, items: unknown, reserved: ReadonlySet<string>, problems: SettingsProblem[]): WebView | null {
  const raw = webItemsShape(items);
  if (raw === null) return null;
  const ids = Object.keys(raw.tools).sort();
  if (ids.length > WEB_MAX_TOOLS || utf8Bytes(canonicalJson(sec)) > MAX_WEB_SECTION_BYTES) return null;
  const drop = (id: string, field: WebField, reason: WebReason): void => {
    problems.push({ code: 'web_tool_dropped', section: 'web', ...(SHOWABLE_ID_RE.test(id) ? { webTool: id } : {}), field, reason });
  };
  const valid: WebTool[] = [];
  for (const id of ids) {
    const e = raw.tools[id];
    if (!isWebId(id)) { drop(id, '', 'name_invalid'); continue; }
    const p = webToolProblem(e, '');
    if (p !== null) { drop(id, p.field, p.reason); continue; }
    const def = e as WebToolDef;
    if (def.keyRef !== null && !webKeyRefNames(def.keyRef, id)) { drop(id, 'keyRef', 'key_ref'); continue; }
    if (reserved.has(def.name)) { drop(id, 'name', 'name_taken'); continue; }
    valid.push({ id, ...(JSON.parse(canonicalJson(def)) as WebToolDef) });
  }
  const count = new Map<string, number>();
  for (const t of valid) count.set(t.name, (count.get(t.name) ?? 0) + 1);
  const tools = valid.filter((t) => {
    if (count.get(t.name) === 1) return true;
    drop(t.id, 'name', 'name_taken');
    return false;
  });
  tools.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return freezeDeep({ tools, dailyCalls: raw.dailyCalls, failClosed: false });
}
