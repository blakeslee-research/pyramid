// The `tools` section of the settings document (Run 2, deploy S3): the owner renames, re-describes or hides a built-in
// tool, and creates PRESET tools (a category tool with some arguments fixed or removed, under its own name and
// description). This module holds the section's types, its bounds, the structural parse, the name rules, the owner-text
// screen and the literal catalogue of the 20 built-in tools. Pure: no I/O, no clock, nothing at load beyond constants.
//
// IMPORT RULE. This module imports no other settings module apart from ./canonical, and nothing from src/gateway or
// src/mcp: src/settings/doc.ts imports it at load (FAIL_CLOSED.tools), and the tool layer (src/gateway/surface.ts) imports
// it as its only settings module.
//
// STORED AS `sections.tools = { minReader: 1, items: ToolsItems }`. The `tools` minReader stays 1 forever: later tool kinds
// get sections of their own.
//
// WHAT A STORED SECTION MEANS (the section rule of src/settings/doc.ts, for tools):
//  - MISSING: the built-in tools exactly as before this section existed (the identity);
//  - PRESENT BUT UNREADABLE (the shell or items fail the structure below, a bound is exceeded, a name collides, or
//    `minReader` > 1): FAIL_CLOSED_TOOLS, every built-in hidden and no preset, plus `settings_section_unreadable`;
//  - a preset whose base is no longer a category tool, or whose fixed or blocked keys no longer fit its base, is dropped on
//    its own (`preset_dropped`, src/settings/validate.ts), so a code change can never hide everything;
//  - S3 fix pass (A-4, B-1): ENTRY DROPS. At read time only, owner text the screen refuses (screenOwnerText) and a name
//    that is a member of Object.prototype (isPrototypeMemberName) never make the whole section unreadable: a built-in
//    override holding one loses its text (its name, description and formerNames; the tool is listed with its default text
//    and keeps its hidden flag; `tool_text_dropped`), and a preset holding one is dropped (`preset_dropped`). Structure,
//    bounds, the name grammar and name collisions are still checked over the WHOLE stored section, dropped entries
//    included, so their names stay reserved. A later tightening of the screen can therefore never hide all 20 tools.
// Validation is total at plan time (the screen refuses there, never drops), so a stored section is valid by construction
// for the code that wrote it.
import { codePointClass, INVISIBLE_CODE_POINT_RANGES } from '../core/content';
import { canonicalJson, utf8Bytes } from './canonical';

/** A JSON value (what a preset may fix an argument to). */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [k: string]: JsonValue };

export type BuiltinToolName = 'account_info' | 'accounts_list' | 'mail_list_folders' | 'mail_search' | 'mail_get' | 'mail_get_attachment'
  | 'mail_update' | 'mail_draft' | 'mail_send' | 'calendar_list_calendars' | 'calendar_list_events' | 'calendar_get_event'
  | 'calendar_create_event' | 'calendar_update_event' | 'calendar_delete_event' | 'calendar_respond' | 'contacts_search'
  | 'contacts_get' | 'contacts_upsert' | 'contacts_delete';
/** The tools a preset may be based on (the 18 category tools). */
export type CategoryToolName = Exclude<BuiltinToolName, 'account_info' | 'accounts_list'>;

/**
 * The owner's changes to one built-in tool. Each member is present only when it differs from the default: `name` is never
 * the tool's own default name, `description` never its default text (the planner removes either instead), `hidden` is
 * only `true`. An entry sets at least one member. `formerNames` (at most 4, newest last) are names the tool had before
 * (never its default name); only the planner writes them, and they only ever produce the `tool_renamed` answer.
 */
export interface BuiltinOverride { name?: string; description?: string; hidden?: true; formerNames?: string[] }
/**
 * A preset: the category tool `base` with the arguments in `fixed` set to those values and the arguments in `blocked`
 * removed (only optional ones), under the preset's own name (its key in `presets`) and the owner's `description`.
 */
export interface PresetDef { base: CategoryToolName; description: string; fixed: Record<string, JsonValue>; blocked: string[]; formerNames?: string[] }
export interface ToolsItems { builtin: Partial<Record<BuiltinToolName, BuiltinOverride>>; presets: Record<string, PresetDef> }

/**
 * The validated `tools` section (SettingsView.tools), deep-frozen. `builtin` and `presets` are null-prototype maps; read
 * them with Object.hasOwn or `?.`. No name in a view is ever a member of Object.prototype (`constructor`, `toString`, ...:
 * isToolName refuses them, and the read-time parse drops an entry holding one), because a tool registry kept in a plain
 * object would take such a name as already registered. `failClosed`: this is FAIL_CLOSED_TOOLS (the stored section was
 * present but unreadable, or the store was unavailable).
 */
export interface ToolsView {
  readonly builtin: Readonly<Partial<Record<BuiltinToolName, Readonly<BuiltinOverride>>>>;
  readonly presets: Readonly<Record<string, Readonly<PresetDef>>>;
  readonly failClosed: boolean;
}

// ---------------------------------------------------------------------------------------------
// The built-in catalogue (a literal: the tool layer's specs are tied to it by a test)

export interface BuiltinToolInfo {
  readonly name: BuiltinToolName;
  readonly category: 'core' | 'mail' | 'calendar' | 'contacts';
  readonly op: 'read' | 'write' | 'send';
  readonly write: boolean;
}

/** The 20 built-in tools in their listing order (the two core tools, then mail, calendar and contacts). */
export const BUILTIN_TOOLS: readonly BuiltinToolInfo[] = Object.freeze([
  { name: 'account_info', category: 'core', op: 'read', write: false },
  { name: 'accounts_list', category: 'core', op: 'read', write: false },
  { name: 'mail_list_folders', category: 'mail', op: 'read', write: false },
  { name: 'mail_search', category: 'mail', op: 'read', write: false },
  { name: 'mail_get', category: 'mail', op: 'read', write: false },
  { name: 'mail_get_attachment', category: 'mail', op: 'read', write: false },
  { name: 'mail_update', category: 'mail', op: 'write', write: true },
  { name: 'mail_draft', category: 'mail', op: 'write', write: true },
  { name: 'mail_send', category: 'mail', op: 'send', write: true },
  { name: 'calendar_list_calendars', category: 'calendar', op: 'read', write: false },
  { name: 'calendar_list_events', category: 'calendar', op: 'read', write: false },
  { name: 'calendar_get_event', category: 'calendar', op: 'read', write: false },
  { name: 'calendar_create_event', category: 'calendar', op: 'write', write: true },
  { name: 'calendar_update_event', category: 'calendar', op: 'write', write: true },
  { name: 'calendar_delete_event', category: 'calendar', op: 'write', write: true },
  { name: 'calendar_respond', category: 'calendar', op: 'write', write: true },
  { name: 'contacts_search', category: 'contacts', op: 'read', write: false },
  { name: 'contacts_get', category: 'contacts', op: 'read', write: false },
  { name: 'contacts_upsert', category: 'contacts', op: 'write', write: true },
  { name: 'contacts_delete', category: 'contacts', op: 'write', write: true },
].map((t) => Object.freeze(t)) as BuiltinToolInfo[]);

export const BUILTIN_TOOL_NAMES: readonly BuiltinToolName[] = Object.freeze(BUILTIN_TOOLS.map((t) => t.name));
export const CATEGORY_TOOL_NAMES: readonly CategoryToolName[] = Object.freeze(
  BUILTIN_TOOLS.filter((t) => t.category !== 'core').map((t) => t.name as CategoryToolName));
const BUILTIN_SET: ReadonlySet<string> = new Set(BUILTIN_TOOL_NAMES);
const CATEGORY_SET: ReadonlySet<string> = new Set(CATEGORY_TOOL_NAMES);

export function isBuiltinToolName(v: unknown): v is BuiltinToolName {
  return typeof v === 'string' && BUILTIN_SET.has(v);
}
export function isCategoryToolName(v: unknown): v is CategoryToolName {
  return typeof v === 'string' && CATEGORY_SET.has(v);
}

// ---------------------------------------------------------------------------------------------
// Bounds

/** The `tools` section's minReader, forever. */
export const TOOLS_MIN_READER = 1;
/** A tool name: an identifier (safe by its grammar; never screened as text). */
export const TOOL_NAME_RE = /^[a-z][a-z0-9_]{2,40}$/;
/** An owner description: 1 to 1,500 UTF-16 units, at most 30 line feeds. */
export const MAX_TOOL_DESCRIPTION = 1_500;
export const MAX_TOOL_DESCRIPTION_LINE_FEEDS = 30;
/** formerNames per entry. */
export const MAX_FORMER_NAMES = 4;
export const MAX_PRESETS = 32;
/** UTF-8 bytes of the canonical JSON of a preset's `fixed`. */
export const MAX_PRESET_FIXED_BYTES = 2_048;
/** UTF-8 bytes of the canonical JSON of the whole section (`{minReader, items}`): 320 KiB, also its budget. */
export const MAX_TOOLS_SECTION_BYTES = 327_680;
/** Keys a preset can never fix or block (the base's own retry key and paging cursor). */
export const UNFIXABLE_KEYS: readonly string[] = Object.freeze(['idempotencyKey', 'cursor']);
/** The grammar of an argument key in `fixed` and `blocked` (whether it is a fixable key of the base is the tool layer's
 *  check, presetProblem in src/gateway/tool-catalog.ts). */
export const ARG_KEY_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const MAX_JSON_DEPTH = 16;

/**
 * Whether `v` is a member of Object.prototype in this runtime (`constructor`, `toString`, `valueOf`, `__proto__`, ...),
 * computed from the runtime, never hand-listed. A tool registry kept in a plain object (the MCP library's) reports such a
 * name as already registered and throws on every request, so no tool, preset or former name may ever be one.
 */
export function isPrototypeMemberName(v: string): boolean {
  return v in Object.prototype;
}

/** The name grammar alone (TOOL_NAME_RE). */
function nameGrammar(v: unknown): v is string {
  return typeof v === 'string' && TOOL_NAME_RE.test(v);
}

/** A tool name: the grammar TOOL_NAME_RE, and never a member of Object.prototype (isPrototypeMemberName). */
export function isToolName(v: unknown): v is string {
  return nameGrammar(v) && !isPrototypeMemberName(v);
}

// ---------------------------------------------------------------------------------------------
// The owner-text screen (descriptions; refused, never rewritten)

/** Why owner text is refused (a code, never the text). */
export type OwnerTextRefusal =
  | 'not_text' | 'empty' | 'too_long' | 'too_many_line_feeds'
  | 'character' | 'bracket' | 'untrusted' | 'mixed_script' | 'whitespace' | 'blank_lines';

/** The refusals of the owner-text screen itself (screenOwnerText), as opposed to the length bounds: at read time these
 *  drop the one entry (A-4), the others make the section unreadable. */
export const SCREEN_REFUSALS: ReadonlySet<OwnerTextRefusal> = new Set<OwnerTextRefusal>(
  ['character', 'bracket', 'untrusted', 'mixed_script', 'whitespace', 'blank_lines']);

// Controls other than \n, format, surrogate (a lone one), private-use, unassigned, line and paragraph separators. Written
// with escapes only: the source never holds an invisible or bidirectional character.
const SCREEN_CLASSES_RE = /(?!\n)[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/u;
const SCREEN_INVISIBLES_RE = new RegExp(`[${codePointClass(INVISIBLE_CODE_POINT_RANGES)}]`, 'u');
/** Characters that render blank but are neither controls nor in the invisible ranges: the Braille blank U+2800 and the
 *  object replacement character U+FFFC; the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0 (also in the ranges). */
const SCREEN_BLANKS_RE = /[\u{2800}\u{FFFC}\u{115F}\u{1160}\u{3164}\u{FFA0}]/u;
/**
 * The envelope brackets, their look-alikes and the note brackets, checked on the text and on its NFKC form: U+27E6 U+27E7
 * (the envelope), U+301A U+301B, U+27EA U+27EB (the notes), U+3018 U+3019 and U+27EC U+27ED (white tortoise shell),
 * U+2045 U+2046 (square with quill), U+2983 U+2984 (white curly), U+2985 U+2986 (white parenthesis; U+FF5F U+FF60 fold to
 * them), U+298B..U+2990 (square with underbar or tick) and U+3016 U+3017 (white lenticular).
 */
const SCREEN_BRACKETS_RE = /[\u{27E6}\u{27E7}\u{301A}\u{301B}\u{27EA}\u{27EB}\u{3018}\u{3019}\u{27EC}\u{27ED}\u{2045}\u{2046}\u{2983}-\u{2986}\u{298B}-\u{2990}\u{3016}\u{3017}\u{FF5F}\u{FF60}]/u;
const BLANK_LINES_RE = /\n{3,}/;
const MARKS_RE = /\p{M}/gu;

/**
 * Look-alikes of the letters of `untrusted` (u, n, t, r, s, e, d), keyed by the LOWERCASE code point (the text is
 * lowercased first, so an uppercase look-alike is listed by its lowercase form: Greek capital Nu, Tau and Epsilon, Cyrillic
 * Te and Ie, Armenian Seh and Tiwn): Cyrillic, Greek, Armenian, the small capitals and a few Latin variants. Escapes only.
 */
const CONFUSABLES: ReadonlyMap<string, string> = (() => {
  const m = new Map<string, string>();
  const add = (to: string, cps: readonly number[]): void => { for (const cp of cps) m.set(String.fromCodePoint(cp), to); };
  add('u', [0x057d, 0x03c5, 0x1d1c, 0x028b, 0xa79f, 0xab4e, 0xab52]);          // Armenian seh, upsilon, small cap U, v-hook ...
  add('n', [0x03bd, 0x03b7, 0x043f, 0x0578, 0x057c, 0x0274]);                  // nu, eta, Cyrillic pe, Armenian vo and ra, small cap N
  add('t', [0x03c4, 0x0442, 0x1d1b]);                                          // tau, Cyrillic te, small cap T
  add('r', [0x0433, 0x0280, 0x1d26, 0x0580, 0xab47]);                          // Cyrillic ghe, small cap R, small cap gamma, Armenian reh
  add('s', [0x0455, 0xa731, 0x057f, 0x0282]);                                  // Cyrillic dze, small cap S, Armenian tiwn, s-hook
  add('e', [0x0435, 0x03b5, 0x1d07, 0x04bd, 0x212e, 0x025b]);                  // Cyrillic ie, epsilon, small cap E, Abkhasian che, estimated
  add('d', [0x0501, 0x1d05, 0x0257]);                                          // Komi de, small cap D, d-hook
  return m;
})();

/** The word `untrusted`, contiguous: matched anywhere, also inside a longer word (`xuntrustedx`). */
const UNTRUSTED_WORD_RE = /untrusted/u;
/**
 * `untrusted` with any run of non-letters (spaces, punctuation, digits, marks) allowed between its letters, matched only
 * where its `u` starts a word (start of text, or after a character that is neither a letter nor a mark): `un trusted`,
 * `u.n.t.r.u.s.t.e.d`, `an u n t r u s t e d note` are refused, while honest text whose letters merely run on across a
 * space (`run trusted code`, `a fun trusted source`, `sun-trusted`) is not. Linear: each separator class is disjoint
 * from the letter that follows it, and the look-behind reads one character.
 */
const UNTRUSTED_SEPARATED_RE = new RegExp(`(?<![\\p{L}\\p{M}])${[...'untrusted'].join('[^\\p{L}]*')}`, 'u');

function foldConfusables(s: string): string {
  let out = '';
  for (const ch of s) out += CONFUSABLES.get(ch) ?? ch;
  return out;
}

/**
 * Whether `s` spells `untrusted`, in any letter case and with look-alike letters (CONFUSABLES): contiguous anywhere (as a
 * word or inside a longer one), or with runs of non-letters between its letters where it starts a word
 * (UNTRUSTED_SEPARATED_RE): checked on the text itself, on its NFKC folding (fullwidth and mathematical letters, the long
 * s) and on its compatibility decomposition without combining marks.
 */
function spellsUntrusted(s: string): boolean {
  for (const form of [s, s.normalize('NFKC'), s.normalize('NFKD').replace(MARKS_RE, '').normalize('NFKC')]) {
    const f = foldConfusables(form.toLowerCase());
    if (UNTRUSTED_WORD_RE.test(f) || UNTRUSTED_SEPARATED_RE.test(f)) return true;
  }
  return false;
}

/** A word: a maximal run of letters (combining marks kept inside it). */
const WORD_RE = /[\p{L}\p{M}]+/gu;
const LATIN_LETTER_RE = /\p{Script=Latin}/u;
/** A letter of a script other than Latin, Common and Inherited, and other than the East Asian scripts written next to
 *  Latin inside one run of letters (Han, Hiragana, Katakana, Hangul, Bopomofo; none of them has a Latin look-alike). */
const OTHER_SCRIPT_LETTER_RE = /(?![\p{Script=Latin}\p{Script=Common}\p{Script=Inherited}\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Bopomofo}])\p{L}/u;

/** Whether some word of `s` mixes Latin letters with letters of another script (see OTHER_SCRIPT_LETTER_RE). Linear. */
function mixesScripts(s: string): boolean {
  for (const m of s.matchAll(WORD_RE)) {
    const w = m[0];
    if (LATIN_LETTER_RE.test(w) && OTHER_SCRIPT_LETTER_RE.test(w)) return true;
  }
  return false;
}

/**
 * The owner-text screen: null when `s` may be shown to the model as owner text, else why not. Refused (never rewritten)
 * when it holds a control character other than \n, a character of the classes Cf, Cs, Co, Cn, Zl or Zp, of
 * INVISIBLE_CODE_POINT_RANGES or a blank-looking one (SCREEN_BLANKS_RE): 'character'; one of the envelope or note brackets
 * or their look-alikes, also after NFKC: 'bracket'; the word `untrusted` in any case, with look-alike letters, inside a
 * longer word, or, starting a word, with non-letters between its letters (`un trusted`, `u.n.t.r.u.s.t.e.d`; not
 * `run trusted`): 'untrusted'; a word mixing
 * Latin letters with letters of another script: 'mixed_script'; leading or trailing whitespace; or a run of 3 or more
 * line feeds. Length bounds are toolDescriptionProblem's. Every check is a linear pass.
 */
export function screenOwnerText(s: unknown): OwnerTextRefusal | null {
  if (typeof s !== 'string') return 'not_text';
  if (SCREEN_CLASSES_RE.test(s) || SCREEN_INVISIBLES_RE.test(s) || SCREEN_BLANKS_RE.test(s)) return 'character';
  if (SCREEN_BRACKETS_RE.test(s) || SCREEN_BRACKETS_RE.test(s.normalize('NFKC'))) return 'bracket';
  if (spellsUntrusted(s)) return 'untrusted';
  if (mixesScripts(s)) return 'mixed_script';
  if (s.trim() !== s) return 'whitespace';
  if (BLANK_LINES_RE.test(s)) return 'blank_lines';
  return null;
}

/** A tool or preset description: 1 to 1,500 UTF-16 units, at most 30 line feeds, and the owner-text screen. */
export function toolDescriptionProblem(s: unknown): OwnerTextRefusal | null {
  if (typeof s !== 'string') return 'not_text';
  if (s.length === 0) return 'empty';
  if (s.length > MAX_TOOL_DESCRIPTION) return 'too_long';
  let lf = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) lf++;
  if (lf > MAX_TOOL_DESCRIPTION_LINE_FEEDS) return 'too_many_line_feeds';
  return screenOwnerText(s);
}

// ---------------------------------------------------------------------------------------------
// The structural parse

function isPlain(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/** A JSON value: null, a boolean, a finite number, a string, an array or a plain object of them (depth at most 16). */
export function isJsonValue(v: unknown, depth = 0): v is JsonValue {
  if (depth > MAX_JSON_DEPTH) return false;
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return true;
  if (typeof v === 'number') return Number.isFinite(v);
  if (Array.isArray(v)) return Array.from(v as unknown[]).every((x) => isJsonValue(x, depth + 1));
  if (isPlain(v)) return Object.keys(v).every((k) => isJsonValue(v[k], depth + 1));
  return false;
}

/** A fresh deep copy of a JSON value (null-prototype objects never leak in; `__proto__` stays an own key). */
function copyJson(v: JsonValue): JsonValue {
  if (Array.isArray(v)) return v.map(copyJson);
  if (v !== null && typeof v === 'object') {
    const out: Record<string, JsonValue> = {};
    for (const k of Object.keys(v)) Object.defineProperty(out, k, { value: copyJson(v[k]!), enumerable: true, writable: true, configurable: true });
    return out;
  }
  return v;
}

function onlyKeys(o: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(o).every((k) => allowed.includes(k));
}

/**
 * One entry's parse in the two modes. STRICT (plan time, and the exported parsers): any failure is null. SOFT (read time,
 * A-4 and B-1): a failure of the owner-text screen (SCREEN_REFUSALS) or a name that is a member of Object.prototype marks
 * the entry `drop` instead, and the parse goes on so the whole section's structure and names are still checked.
 */
interface Parsed<T> { value: T; drop: boolean }

/** A description: null when structurally bad (not text, empty, over a bound), else whether the screen refuses it. */
function descriptionOf(v: unknown, soft: boolean): { refused: boolean } | null {
  const why = toolDescriptionProblem(v);
  if (why === null) return { refused: false };
  return soft && SCREEN_REFUSALS.has(why) ? { refused: true } : null;
}

/** A name: null when it fails the grammar (or `reserved` holds), else whether it is a member of Object.prototype. */
function nameOf(v: unknown, soft: boolean, reserved: (n: string) => boolean): { proto: boolean } | null {
  if (!nameGrammar(v) || reserved(v)) return null;
  if (!isPrototypeMemberName(v)) return { proto: false };
  return soft ? { proto: true } : null;
}

/** A formerNames list: 1 to 4 distinct tool names, none a built-in default name. */
function parseFormer(v: unknown, soft = false): Parsed<string[]> | null {
  if (!Array.isArray(v)) return null;
  const l = Array.from(v as unknown[]);
  if (l.length < 1 || l.length > MAX_FORMER_NAMES) return null;
  let drop = false;
  for (const x of l) {
    const n = nameOf(x, soft, (s) => BUILTIN_SET.has(s));
    if (n === null) return null;
    if (n.proto) drop = true;
  }
  if (new Set(l).size !== l.length) return null;
  return { value: l as string[], drop };
}

function overrideOf(v: unknown, soft: boolean): Parsed<BuiltinOverride> | null {
  if (!isPlain(v) || !onlyKeys(v, ['name', 'description', 'hidden', 'formerNames'])) return null;
  const out: BuiltinOverride = {};
  let drop = false;
  if (v.name !== undefined) {
    const n = nameOf(v.name, soft, (s) => BUILTIN_SET.has(s));   // never its own default, never another's
    if (n === null) return null;
    if (n.proto) drop = true;
    out.name = v.name as string;
  }
  if (v.description !== undefined) {
    const d = descriptionOf(v.description, soft);
    if (d === null) return null;
    if (d.refused) drop = true;
    out.description = v.description as string;
  }
  if (v.hidden !== undefined) {
    if (v.hidden !== true) return null;
    out.hidden = true;
  }
  if (v.formerNames !== undefined) {
    const f = parseFormer(v.formerNames, soft);
    if (f === null) return null;
    if (f.drop) drop = true;
    out.formerNames = [...f.value];
  }
  if (Object.keys(out).length === 0) return null;
  return { value: out, drop };
}

/** One built-in override, or null (see BuiltinOverride). Strict: owner text the screen refuses, or a name that is a
 *  member of Object.prototype, is null. */
export function parseBuiltinOverride(base: BuiltinToolName, v: unknown): BuiltinOverride | null {
  void base;
  return overrideOf(v, false)?.value ?? null;
}

/**
 * The code-independent checks of one preset's fixed and blocked keys: `fixed` a plain object of JSON values whose
 * canonical JSON is at most 2,048 bytes, `blocked` distinct keys, the two disjoint and together at least one key, every key
 * of the argument-key grammar and none of UNFIXABLE_KEYS. Null when they hold, else the offending key ('' for the whole).
 */
export function presetShapeProblem(fixed: unknown, blocked: unknown): { field: string } | null {
  if (!isPlain(fixed) || !Array.isArray(blocked)) return { field: '' };
  const fk = Object.keys(fixed);
  const bl = Array.from(blocked as unknown[]);
  for (const k of fk) {
    if (!ARG_KEY_RE.test(k) || UNFIXABLE_KEYS.includes(k)) return { field: ARG_KEY_RE.test(k) ? k : '' };
    if (!isJsonValue(fixed[k])) return { field: k };
  }
  const seen = new Set<string>();
  for (const k of bl) {
    if (typeof k !== 'string' || !ARG_KEY_RE.test(k) || UNFIXABLE_KEYS.includes(k)) return { field: typeof k === 'string' && ARG_KEY_RE.test(k) ? k : '' };
    if (seen.has(k) || Object.hasOwn(fixed, k)) return { field: k };
    seen.add(k);
  }
  if (fk.length + bl.length === 0) return { field: '' };
  if (utf8Bytes(canonicalJson(fixed)) > MAX_PRESET_FIXED_BYTES) return { field: '' };
  return null;
}

function presetOf(v: unknown, soft: boolean): Parsed<PresetDef> | null {
  if (!isPlain(v) || !onlyKeys(v, ['base', 'description', 'fixed', 'blocked', 'formerNames'])) return null;
  if (!nameGrammar(v.base)) return null;
  let drop = false;
  const d = descriptionOf(v.description, soft);
  if (d === null) return null;
  if (d.refused) drop = true;
  if (presetShapeProblem(v.fixed, v.blocked) !== null) return null;
  const fixed: Record<string, JsonValue> = {};
  for (const k of Object.keys(v.fixed as Record<string, unknown>)) {
    Object.defineProperty(fixed, k, { value: copyJson((v.fixed as Record<string, JsonValue>)[k]!), enumerable: true, writable: true, configurable: true });
  }
  const out: PresetDef = { base: v.base as CategoryToolName, description: v.description as string, fixed, blocked: [...(v.blocked as string[])] };
  if (v.formerNames !== undefined) {
    const f = parseFormer(v.formerNames, soft);
    if (f === null) return null;
    if (f.drop) drop = true;
    out.formerNames = [...f.value];
  }
  return { value: out, drop };
}

/** One preset's structure, or null. `base` need only have the name grammar here: whether it is a category tool, and
 *  whether the keys fit it, is the semantic check (a failure there drops the one preset; a base that is a member of
 *  Object.prototype is never a category tool, so it is dropped there too). Strict: owner text the screen refuses, or a
 *  former name that is a member of Object.prototype, is null. */
export function parsePresetDef(v: unknown): PresetDef | null {
  return presetOf(v, false)?.value ?? null;
}

/** The current name of built-in `base` under `items` (its override's name, else its default). */
function currentOf(items: ToolsItems, base: BuiltinToolName): string {
  const o = Object.hasOwn(items.builtin, base) ? items.builtin[base] : undefined;
  return o?.name ?? base;
}

/**
 * The name rules over a whole section, null when they hold: every current name (the 20 built-ins' current names and every
 * preset's name) is unique; a preset's name is never a built-in default name; formerNames are unique across the section
 * and never a current name.
 */
export function toolsNameProblem(items: ToolsItems): { name: string } | null {
  const current = new Set<string>();
  for (const b of BUILTIN_TOOL_NAMES) {
    const n = currentOf(items, b);
    if (current.has(n)) return { name: n };
    current.add(n);
  }
  for (const n of Object.keys(items.presets)) {
    if (BUILTIN_SET.has(n) || current.has(n)) return { name: n };
    current.add(n);
  }
  const former = new Set<string>();
  const formers: (readonly string[] | undefined)[] = [
    ...BUILTIN_TOOL_NAMES.map((b) => (Object.hasOwn(items.builtin, b) ? items.builtin[b]?.formerNames : undefined)),
    ...Object.keys(items.presets).map((n) => items.presets[n]?.formerNames),
  ];
  for (const l of formers) {
    for (const n of l ?? []) {
      if (former.has(n) || current.has(n)) return { name: n };
      former.add(n);
    }
  }
  return null;
}

/** What the read-time parse dropped per entry (see parseToolsItems): built-ins by their default name, presets by name. */
export interface ToolsDrops { builtins: BuiltinToolName[]; presets: string[] }

/**
 * The structural parse of a `tools` section's `items` (every bound but the section size, which is measured on the whole
 * section; see MAX_TOOLS_SECTION_BYTES): a fresh ToolsItems with null-prototype maps, or null when unreadable.
 *
 * Without `drops` (STRICT: plan time and the tests of the rules) every rule refuses. With `drops` (the READ-TIME parse,
 * src/settings/validate.ts; A-4 and B-1): an entry whose owner text the screen refuses (SCREEN_REFUSALS), or that holds a
 * name that is a member of Object.prototype (its name, a former name, or a preset's own name), is DROPPED on its own and
 * named in `drops`: a built-in override keeps only its hidden flag (the tool is listed with its default text; an entry
 * with nothing left is removed), a preset is left out. The count bound and the name rules (toolsNameProblem) are checked
 * over the whole section BEFORE anything is dropped, so a dropped entry's names stay reserved; any other failure (the
 * shell, a bound, the name grammar, a collision) still makes the whole section unreadable.
 */
export function parseToolsItems(items: unknown, drops?: ToolsDrops): ToolsItems | null {
  const soft = drops !== undefined;
  if (!isPlain(items) || !onlyKeys(items, ['builtin', 'presets']) || !isPlain(items.builtin) || !isPlain(items.presets)) return null;
  const builtin = Object.create(null) as ToolsItems['builtin'];
  const droppedBuiltins: BuiltinToolName[] = [];
  for (const k of Object.keys(items.builtin)) {
    if (!isBuiltinToolName(k)) return null;
    const o = overrideOf(items.builtin[k], soft);
    if (o === null) return null;
    builtin[k] = o.value;
    if (o.drop) droppedBuiltins.push(k);
  }
  const names = Object.keys(items.presets);
  if (names.length > MAX_PRESETS) return null;
  const presets = Object.create(null) as ToolsItems['presets'];
  const droppedPresets: string[] = [];
  for (const n of names) {
    const name = nameOf(n, soft, (s) => BUILTIN_SET.has(s));
    if (name === null) return null;
    const p = presetOf(items.presets[n], soft);
    if (p === null) return null;
    presets[n] = p.value;
    if (name.proto || p.drop) droppedPresets.push(n);
  }
  const out: ToolsItems = { builtin, presets };
  if (toolsNameProblem(out) !== null) return null;
  for (const b of droppedBuiltins) {
    if (out.builtin[b]!.hidden === true) out.builtin[b] = { hidden: true };
    else delete out.builtin[b];
  }
  for (const n of droppedPresets) delete out.presets[n];
  if (drops !== undefined) {
    drops.builtins.push(...droppedBuiltins);
    drops.presets.push(...droppedPresets);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Views

function freezeDeep<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const k of Object.keys(v as Record<string, unknown>)) freezeDeep((v as Record<string, unknown>)[k]);
  }
  return v;
}

/** The deep-frozen view of parsed items (null-prototype maps; the items are not copied again). */
export function toolsViewOf(items: ToolsItems, failClosed = false): ToolsView {
  const builtin = Object.create(null) as Record<string, BuiltinOverride>;
  for (const k of Object.keys(items.builtin)) builtin[k] = items.builtin[k as BuiltinToolName]!;
  const presets = Object.create(null) as Record<string, PresetDef>;
  for (const k of Object.keys(items.presets)) presets[k] = items.presets[k]!;
  return freezeDeep({ builtin, presets, failClosed } as ToolsView);
}

/** The `tools` section's fail-closed default: every built-in hidden, no preset. */
export const FAIL_CLOSED_TOOLS: ToolsView = (() => {
  const builtin = Object.create(null) as ToolsItems['builtin'];
  for (const b of BUILTIN_TOOL_NAMES) builtin[b] = { hidden: true };
  return toolsViewOf({ builtin, presets: Object.create(null) as ToolsItems['presets'] }, true);
})();

/** The current name of built-in `base` (null view: its default name). */
export function currentToolName(view: ToolsView | null, base: BuiltinToolName): string {
  if (view === null) return base;
  const o = Object.hasOwn(view.builtin, base) ? view.builtin[base] : undefined;
  return o?.name ?? base;
}

/** Whether built-in `base` is hidden (null view: never). */
export function isToolHidden(view: ToolsView | null, base: BuiltinToolName): boolean {
  if (view === null) return false;
  const o = Object.hasOwn(view.builtin, base) ? view.builtin[base] : undefined;
  return o?.hidden === true;
}

// ---------------------------------------------------------------------------------------------
// Names other sections may not take (S4)

/**
 * Every name a web tool (the `web` section, ./web-doc) may not have, from the raw `items` of the stored tools section
 * (whatever they are: dropped presets and an unreadable section are read leniently; null or absent = no section): the 20
 * default names, every built-in's own name, every preset's name, and every former name of either (Claude may still call
 * one, and is told the new name). A ToolsItems or a ToolsView works too. Never throws for JSON input.
 */
export function reservedToolNames(items: unknown): Set<string> {
  const out = new Set<string>(BUILTIN_TOOL_NAMES);
  const formers = (e: Record<string, unknown>): void => {
    if (Array.isArray(e.formerNames)) for (const n of Array.from(e.formerNames as unknown[])) if (typeof n === 'string') out.add(n);
  };
  if (!isPlain(items)) return out;
  const { builtin, presets } = items;
  if (isPlain(builtin)) {
    for (const b of Object.keys(builtin)) {
      const e = builtin[b];
      if (!isPlain(e)) continue;
      if (typeof e.name === 'string') out.add(e.name);
      formers(e);
    }
  }
  if (isPlain(presets)) {
    for (const n of Object.keys(presets)) {
      out.add(n);
      const e = presets[n];
      if (isPlain(e)) formers(e);
    }
  }
  return out;
}
